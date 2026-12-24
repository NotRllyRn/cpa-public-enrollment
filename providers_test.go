package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLandingAndProviderRoutes(t *testing.T) {
	a := testApp(t)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != 200 {
		t.Fatalf("landing status: %d", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{`href="/codex/"`, `href="/claude/"`, `href="/kimi/"`, `href="/devin/"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("landing missing %s", want)
		}
	}
	for _, id := range providerOrder {
		rw := httptest.NewRecorder()
		a.ServeHTTP(rw, httptest.NewRequest("GET", "/"+id, nil))
		if rw.Code != http.StatusFound || rw.Header().Get("Location") != "/"+id+"/" {
			t.Fatalf("redirect /%s: %d %q", id, rw.Code, rw.Header().Get("Location"))
		}
		pw := httptest.NewRecorder()
		a.ServeHTTP(pw, httptest.NewRequest("GET", "/"+id+"/", nil))
		if pw.Code != 200 {
			t.Fatalf("page /%s/: %d", id, pw.Code)
		}
		p := providers[id]
		if !strings.Contains(pw.Body.String(), `<h1 id="title">Connect `+p.Name+`</h1>`) {
			t.Fatalf("page /%s/ title mismatch", id)
		}
		if !strings.Contains(pw.Header().Get("Content-Security-Policy"), "connect-src "+p.ConnectSrc+";") {
			t.Fatalf("page /%s/ CSP mismatch: %s", id, pw.Header().Get("Content-Security-Policy"))
		}
	}
}

func TestClaudeEnrollmentFlow(t *testing.T) {
	a := testApp(t)
	var mu sync.Mutex
	var uploaded claudeToken
	var uploadedName string
	var bgErr error
	setErr := func(err error) {
		mu.Lock()
		if bgErr == nil {
			bgErr = err
		}
		mu.Unlock()
	}
	a.device.HTTP = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		switch r.URL.String() {
		case claudeTokenURL:
			var body map[string]string
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &body)
			if body["redirect_uri"] != claudeRedirectURI || body["client_id"] != claudeClientID || body["code"] != "auth-code-123" || body["code_verifier"] == "" {
				err := fmt.Errorf("unexpected claude token request: %v", body)
				setErr(err)
				return nil, err
			}
			return response(`{"access_token":"cl-access","refresh_token":"cl-refresh","expires_in":3600}`), nil
		case claudeProfileURL:
			if r.Header.Get("Authorization") != "Bearer cl-access" {
				err := fmt.Errorf("missing bearer on profile")
				setErr(err)
				return nil, err
			}
			return response(`{"account":{"uuid":"acc-uuid-1","email":"claude@example.com"},"organization":{"uuid":"org-1","name":"Org One"}}`), nil
		default:
			err := fmt.Errorf("unexpected upstream URL: %s", r.URL.String())
			setErr(err)
			return nil, err
		}
	})}
	a.management = NewManagement("https://private.example", "admin-secret")
	gets := 0
	a.management.HTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method == "POST" {
			mu.Lock()
			uploadedName = r.URL.Query().Get("name")
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &uploaded)
			mu.Unlock()
			return response(`{"status":"ok"}`), nil
		}
		gets++
		if gets == 1 {
			return response(`{"files":[]}`), nil
		}
		// Match real CPA v8.0.63 inventory: omits account_uuid, exposes email/label/note.
		mu.Lock()
		name, note := uploadedName, uploaded.Note
		mu.Unlock()
		return response(fmt.Sprintf(`{"files":[{"name":%q,"type":"claude","provider":"claude","email":"claude@example.com","label":"claude@example.com","note":%q,"source":"file","adopted":true}]}`, name, note)), nil
	})

	w := request(a, "/claude/session", map[string]any{}, nil, a.origin)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	c := w.Result().Cookies()[0]
	if c.Name != "__Host-enroll-claude" {
		t.Fatalf("cookie name: %s", c.Name)
	}
	var s flow
	_ = json.Unmarshal(w.Body.Bytes(), &s)

	w = request(a, "/claude/start", map[string]any{"CSRF": s.CSRF, "Consent": true}, c, a.origin)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	_ = json.Unmarshal(w.Body.Bytes(), &s)
	if s.Status != "waiting" || !strings.HasPrefix(s.AuthURL, claudeAuthBaseURL+"?") {
		t.Fatalf("bad claude start: %+v", s)
	}
	u, err := url.Parse(s.AuthURL)
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("redirect_uri") != claudeRedirectURI || u.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("bad claude auth URL: %s", s.AuthURL)
	}
	state := u.Query().Get("state")

	// Wrong state fragment must be rejected without consuming the session.
	w = request(a, "/claude/approved", map[string]any{"CSRF": s.CSRF, "AuthorizationCode": "auth-code-123#wrong-state"}, c, a.origin)
	requireSessionError(t, w, "invalid_code")

	// Correct code#state triggers exchange + CPA import.
	w = request(a, "/claude/approved", map[string]any{"CSRF": s.CSRF, "AuthorizationCode": "auth-code-123#" + state}, c, a.origin)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	_ = a.waitWork(context.Background())
	if bgErr != nil {
		t.Fatal(bgErr)
	}
	w = request(a, "/claude/status", map[string]any{"CSRF": s.CSRF}, c, a.origin)
	_ = json.Unmarshal(w.Body.Bytes(), &s)
	if s.Status != "complete" {
		t.Fatalf("expected complete, got %+v", s)
	}
	if uploaded.Type != "claude" || uploaded.Email != "claude@example.com" || uploaded.AccountUUID != "acc-uuid-1" || len(uploaded.DeviceIDs) != 1 || !strings.HasPrefix(uploaded.Note, "cpa-enroll:v1:") {
		t.Fatalf("unexpected uploaded claude credential: %+v", uploaded)
	}
	entries, _ := os.ReadDir(a.device.Dir)
	if len(entries) != 0 {
		t.Fatalf("pending file not cleaned after adoption: %v", entries)
	}
}

func TestKimiEnrollmentFlow(t *testing.T) {
	a := testApp(t)
	var mu sync.Mutex
	var uploaded kimiToken
	var uploadedName string
	pollCount := 0
	a.device.HTTP = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != kimiTokenURL {
			return nil, fmt.Errorf("unexpected kimi URL: %s", r.URL.String())
		}
		if r.Header.Get("X-Msh-Device-Id") != "0123456789abcdef0123456789abcdef" {
			return nil, fmt.Errorf("missing device id header")
		}
		pollCount++
		if pollCount == 1 {
			// Kimi returns HTTP 200 with {"error":"authorization_pending"} while waiting.
			return response(`{"error":"authorization_pending"}`), nil
		}
		jwtPayload := "eyJzdWIiOiJraW1pLXVzZXItOTkifQ" // {"sub":"kimi-user-99"}
		return response(`{"access_token":"hdr.` + jwtPayload + `.sig","refresh_token":"km-refresh","token_type":"Bearer","expires_in":3600,"scope":"kimi-code"}`), nil
	})}
	a.management = NewManagement("https://private.example", "admin-secret")
	gets := 0
	a.management.HTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method == "POST" {
			mu.Lock()
			uploadedName = r.URL.Query().Get("name")
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &uploaded)
			mu.Unlock()
			return response(`{"status":"ok"}`), nil
		}
		gets++
		if gets == 1 {
			return response(`{"files":[]}`), nil
		}
		// Match real CPA v8.0.63 inventory: omits account_id and device_id, exposes note.
		mu.Lock()
		name, note := uploadedName, uploaded.Note
		mu.Unlock()
		return response(fmt.Sprintf(`{"files":[{"name":%q,"type":"kimi","provider":"kimi","label":"kimi","note":%q,"source":"file","adopted":true}]}`, name, note)), nil
	})

	w := request(a, "/kimi/session", map[string]any{}, nil, a.origin)
	c := w.Result().Cookies()[0]
	var s flow
	_ = json.Unmarshal(w.Body.Bytes(), &s)

	w = request(a, "/kimi/start", map[string]any{"CSRF": s.CSRF, "Consent": true}, c, a.origin)
	_ = json.Unmarshal(w.Body.Bytes(), &s)
	if s.Status != "creating" || s.Lease == "" {
		t.Fatalf("bad kimi start: %+v", s)
	}

	// Untrusted verification URL must be rejected.
	w = request(a, "/kimi/created", map[string]any{
		"CSRF": s.CSRF, "Lease": s.Lease, "ID": "dev-code", "Code": "ABCD-1234",
		"DeviceID": "0123456789abcdef0123456789abcdef", "VerificationURL": "https://evil.example/phish", "Interval": 5,
	}, c, a.origin)
	if w.Code != 400 {
		t.Fatalf("expected 400 for bad verification url, got %d", w.Code)
	}

	w = request(a, "/kimi/created", map[string]any{
		"CSRF": s.CSRF, "Lease": s.Lease, "ID": "dev-code", "Code": "ABCD-1234",
		"DeviceID": "0123456789abcdef0123456789abcdef", "VerificationURL": "https://auth.kimi.com/device?code=ABCD-1234", "Interval": 5,
	}, c, a.origin)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	_ = json.Unmarshal(w.Body.Bytes(), &s)
	if !s.Prefilled || s.Destination != "https://auth.kimi.com/device" {
		t.Fatalf("expected prefilled display destination without query code, got %+v", s)
	}

	// First poll: pending (HTTP 200 authorization_pending) must NOT hold a.adopt.
	a.sessions[c.Value].Until = time.Now().Add(-time.Second)
	a.adopt.Lock()
	w = request(a, "/kimi/poll", map[string]any{"CSRF": s.CSRF}, c, a.origin)
	a.adopt.Unlock()
	if w.Code != 200 {
		t.Fatalf("kimi pending poll should not be blocked by adopt lock: %d %s", w.Code, w.Body.String())
	}
	_ = json.Unmarshal(w.Body.Bytes(), &s)
	if s.Status != "waiting" {
		t.Fatalf("expected waiting on pending, got %+v", s)
	}

	// Second poll: approved -> saving -> complete
	a.sessions[c.Value].Until = time.Now().Add(-time.Second)
	w = request(a, "/kimi/poll", map[string]any{"CSRF": s.CSRF}, c, a.origin)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	_ = a.waitWork(context.Background())
	w = request(a, "/kimi/status", map[string]any{"CSRF": s.CSRF}, c, a.origin)
	_ = json.Unmarshal(w.Body.Bytes(), &s)
	if s.Status != "complete" {
		t.Fatalf("expected complete, got %+v", s)
	}
	if uploaded.Type != "kimi" || !strings.HasPrefix(uploaded.AccessToken, "hdr.") || uploaded.BaseURL != kimiAPIBaseURL || !strings.HasPrefix(uploaded.Note, "cpa-enroll:v1:") {
		t.Fatalf("unexpected uploaded kimi credential: %+v", uploaded)
	}
}

func TestDevinEnrollmentFlow(t *testing.T) {
	a := testApp(t)
	var mu sync.Mutex
	var uploaded devinToken
	var uploadedName string
	var bgErr error
	setErr := func(err error) {
		mu.Lock()
		if bgErr == nil {
			bgErr = err
		}
		mu.Unlock()
	}
	a.device.HTTP = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		switch r.URL.String() {
		case devinTokenURL:
			return response(`{"token":"eyJhbGciOiJIUzI1NiJ9.payload.sig"}`), nil
		case devinSelfURL:
			if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer "+devinTokenPrefix) {
				err := fmt.Errorf("missing devin token prefix in self call: %s", r.Header.Get("Authorization"))
				setErr(err)
				return nil, err
			}
			return response(`{"user_name":"alice","user_id":"usr-42","org_id":"org-9"}`), nil
		default:
			err := fmt.Errorf("unexpected devin URL: %s", r.URL.String())
			setErr(err)
			return nil, err
		}
	})}
	a.management = NewManagement("https://private.example", "admin-secret")
	gets := 0
	a.management.HTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method == "POST" {
			mu.Lock()
			uploadedName = r.URL.Query().Get("name")
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &uploaded)
			mu.Unlock()
			return response(`{"status":"ok"}`), nil
		}
		gets++
		if gets == 1 {
			return response(`{"files":[]}`), nil
		}
		// Match real CPA v8.0.63 inventory: omits user_id and user_name, exposes note.
		mu.Lock()
		name, note := uploadedName, uploaded.Note
		mu.Unlock()
		return response(fmt.Sprintf(`{"files":[{"name":%q,"type":"devin","provider":"devin","label":"devin","note":%q,"source":"file","adopted":true}]}`, name, note)), nil
	})

	w := request(a, "/devin/session", map[string]any{}, nil, a.origin)
	c := w.Result().Cookies()[0]
	var s flow
	_ = json.Unmarshal(w.Body.Bytes(), &s)

	w = request(a, "/devin/start", map[string]any{"CSRF": s.CSRF, "Consent": true}, c, a.origin)
	_ = json.Unmarshal(w.Body.Bytes(), &s)
	if s.Status != "waiting" || !strings.Contains(s.AuthURL, "cli_pkce_marker=1") {
		t.Fatalf("bad devin start: %+v", s)
	}

	w = request(a, "/devin/approved", map[string]any{"CSRF": s.CSRF, "AuthorizationCode": "devin-code-xyz"}, c, a.origin)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	_ = a.waitWork(context.Background())
	if bgErr != nil {
		t.Fatal(bgErr)
	}
	w = request(a, "/devin/status", map[string]any{"CSRF": s.CSRF}, c, a.origin)
	_ = json.Unmarshal(w.Body.Bytes(), &s)
	if s.Status != "complete" {
		t.Fatalf("expected complete, got %+v", s)
	}
	if uploaded.Type != "devin" || !strings.HasPrefix(uploaded.SessionToken, devinTokenPrefix) || uploaded.UserID != "usr-42" || uploaded.BaseURL != devinServerBaseURL || !strings.HasPrefix(uploaded.Note, "cpa-enroll:v1:") {
		t.Fatalf("unexpected uploaded devin credential: %+v", uploaded)
	}
	if a.sessions[c.Value].Email != "" {
		t.Fatalf("devin username must not be emitted as notification email: %q", a.sessions[c.Value].Email)
	}
}

func TestProviderSessionsAndPendingAreIsolated(t *testing.T) {
	a := testApp(t)
	wCodex := request(a, "/codex/session", map[string]any{}, nil, a.origin)
	cCodex := wCodex.Result().Cookies()[0]
	wClaude := request(a, "/claude/session", map[string]any{}, cCodex, a.origin)
	if wClaude.Code != 200 {
		t.Fatalf("claude session should not collide with codex cookie: %d %s", wClaude.Code, wClaude.Body.String())
	}
	cClaude := wClaude.Result().Cookies()[0]
	if cCodex.Name == cClaude.Name {
		t.Fatal("providers shared cookie name")
	}
	codexFile := "codex-device-" + pendingOwner(cCodex.Value) + "-" + nonce() + ".pending"
	claudeFile := "claude-enroll-" + pendingOwner(cClaude.Value) + "-" + nonce() + ".pending"
	for _, n := range []string{codexFile, claudeFile} {
		if err := os.WriteFile(filepath.Join(a.device.Dir, n), []byte(`{"type":"claude","email":"a@b.c"}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var sClaude flow
	_ = json.Unmarshal(wClaude.Body.Bytes(), &sClaude)
	a.sessions[cClaude.Value].Status = "error"
	wReset := request(a, "/claude/restart", map[string]any{"CSRF": sClaude.CSRF}, cClaude, a.origin)
	if wReset.Code != 200 {
		t.Fatalf("claude reset failed: %d %s", wReset.Code, wReset.Body.String())
	}
	if _, err := os.Stat(filepath.Join(a.device.Dir, claudeFile)); !os.IsNotExist(err) {
		t.Fatal("claude pending file not removed")
	}
	if _, err := os.Stat(filepath.Join(a.device.Dir, codexFile)); err != nil {
		t.Fatal("codex pending file removed by claude reset")
	}
}

func TestIdleSessionFloodEvictsIdleAndProtectsVisitors(t *testing.T) {
	a := testApp(t)
	now := time.Now()
	for i := 0; i < 2048; i++ {
		a.sessions[fmt.Sprintf("idle-%d", i)] = &flow{
			Provider: "codex", Status: "idle",
			Created: now.Add(-time.Duration(2048-i) * time.Second),
			Expires: now.Add(15 * time.Minute),
		}
	}
	w := request(a, "/claude/session", map[string]any{}, nil, a.origin)
	if w.Code != 200 {
		t.Fatalf("expected idle eviction to allow new session, got %d %s", w.Code, w.Body.String())
	}
	if _, stillOldest := a.sessions["idle-0"]; stillOldest {
		t.Fatal("oldest idle session was not evicted")
	}
}

func TestKimiDuplicateUsesVerifiedAccountIdentity(t *testing.T) {
	jwtPayload := "eyJzdWIiOiJraW1pLXVzZXItNDIifQ" // {"sub":"kimi-user-42"}
	id1 := kimiAccountID("hdr." + jwtPayload + ".sig1")
	id2 := kimiAccountID("hdr." + jwtPayload + ".sig2")
	if id1 != "kimi-sub-kimi-user-42" || id1 != id2 {
		t.Fatalf("expected stable kimi sub identity, got %q and %q", id1, id2)
	}
	if kimiAccountID("opaque-non-jwt-token") != "" {
		t.Fatal("opaque non-JWT kimi token must not fabricate a rotating account ID")
	}
	// Case-sensitive opaque Kimi subjects must produce distinct tags.
	if enrollmentTag("kimi", "kimi-sub-AbC") == enrollmentTag("kimi", "kimi-sub-abc") {
		t.Fatal("case-sensitive Kimi subjects collided")
	}
	tag := enrollmentTag("kimi", id1)
	// Real CPA v8.0.63 inventory omits account_id and device_id, exposing note.
	cred := enrollmentCredential{credentialIdentity: credentialIdentity{Type: "kimi", Provider: "kimi", Label: "kimi", Note: tag}}
	if !sameCredential("kimi", id2, "", enrollmentTag("kimi", id2), cred) {
		t.Fatal("same kimi account with different device_id was not detected as duplicate via CPA note tag")
	}
	// Truncated/malformed tag prefix or client-generated device_id must NOT satisfy identity checks.
	for _, bad := range []enrollmentCredential{
		{credentialIdentity: credentialIdentity{Type: "kimi", Note: "cpa-enroll:v1:"}},
		{credentialIdentity: credentialIdentity{Type: "kimi", Note: "cpa-enroll:v1:deadbeef"}},
		{credentialIdentity: credentialIdentity{Type: "kimi", DeviceID: "client-device-123"}},
	} {
		if hasInventoryIdentity("kimi", bad) {
			t.Fatalf("accepted invalid kimi inventory identity: %+v", bad)
		}
	}
	// Legacy inventory fixture with kimi-sub account_id still matches.
	legacy := enrollmentCredential{credentialIdentity: credentialIdentity{Type: "kimi", Account: id1, DeviceID: "old-device"}}
	if !sameCredential("kimi", id2, "", "", legacy) {
		t.Fatal("same kimi account with legacy account_id was not detected as duplicate")
	}
}

func TestDevinMissingProfileRoutesToOperatorReview(t *testing.T) {
	a := testApp(t)
	a.device.HTTP = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() == devinTokenURL {
			return response(`{"token":"eyJhbGciOiJIUzI1NiJ9.payload.sig"}`), nil
		}
		return &http.Response{StatusCode: 503, Body: http.NoBody, Header: make(http.Header)}, nil
	})}
	uploads := 0
	a.management = NewManagement("https://private.example", "admin-secret")
	a.management.HTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		uploads++
		return response(`{"files":[]}`), nil
	})
	w := request(a, "/devin/session", map[string]any{}, nil, a.origin)
	c := w.Result().Cookies()[0]
	var s flow
	_ = json.Unmarshal(w.Body.Bytes(), &s)
	_ = request(a, "/devin/start", map[string]any{"CSRF": s.CSRF, "Consent": true}, c, a.origin)
	w = request(a, "/devin/approved", map[string]any{"CSRF": s.CSRF, "AuthorizationCode": "code-1"}, c, a.origin)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	_ = a.waitWork(context.Background())
	w = request(a, "/devin/status", map[string]any{"CSRF": s.CSRF}, c, a.origin)
	_ = json.Unmarshal(w.Body.Bytes(), &s)
	if s.Status != "operator-review" || uploads != 0 {
		t.Fatalf("expected operator-review with 0 uploads, got %+v uploads=%d", s, uploads)
	}
}

func TestPendingAndUploadFilenamesAreIsolated(t *testing.T) {
	// Even if a misconfigured state_dir contained an uploaded CPA credential file,
	// pending cleanup and adoption removal must never touch it.
	a := testApp(t)
	adoptedFile := "kimi-cpa-" + nonce() + ".json"
	if err := os.WriteFile(filepath.Join(a.device.Dir, adoptedFile), []byte(`{"type":"kimi"}`), 0600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	_ = os.Chtimes(filepath.Join(a.device.Dir, adoptedFile), old, old)
	if err := a.device.cleanupPending(time.Now(), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(a.device.Dir, adoptedFile)); err != nil {
		t.Fatalf("pending cleanup deleted uploaded CPA filename: %v", err)
	}
	// Pending duplicate check ignores unrelated corrupt provider files and uploaded CPA files.
	corruptClaude := "claude-enroll-" + nonce() + ".pending"
	if err := os.WriteFile(filepath.Join(a.device.Dir, corruptClaude), []byte(`not-json`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := a.device.checkPendingFor("kimi", "", "kimi-sub-1", "", enrollmentTag("kimi", "kimi-sub-1")); err != nil {
		t.Fatalf("corrupt claude pending file blocked kimi: %v", err)
	}
	// Legacy .json files (whether from v0.2 or an overlapping CPA auth directory)
	// are NEVER auto-deleted and do NOT globally fail cleanup for unrelated providers.
	legacyCodex := "codex-device-" + nonce() + ".json"
	if err := os.WriteFile(filepath.Join(a.device.Dir, legacyCodex), []byte(`{"type":"codex"}`), 0600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(filepath.Join(a.device.Dir, legacyCodex), old, old)
	if err := a.device.cleanupPending(time.Now(), ""); err != nil {
		t.Fatalf("legacy .json file should be preserved without failing cleanup: %v", err)
	}
	if _, err := os.Stat(filepath.Join(a.device.Dir, legacyCodex)); err != nil {
		t.Fatalf("cleanup deleted legacy .json file: %v", err)
	}
}

func TestIncomparableLegacyInventoryFailsClosedAndUUIDMatchesClaude(t *testing.T) {
	// Legacy email-only Claude record is incomparable when incoming Claude lacks email.
	legacyClaude := enrollmentCredential{credentialIdentity: credentialIdentity{Type: "claude", Provider: "claude", Email: "old@example.com"}}
	if comparableInventoryIdentity("claude", "uuid-1", "", enrollmentTag("claude", "uuid-1"), legacyClaude) {
		t.Fatal("treated email-only legacy Claude inventory as comparable without incoming email")
	}
	// Matching Claude UUID suffices independently of email.
	uuidClaude := enrollmentCredential{credentialIdentity: credentialIdentity{Type: "claude", Provider: "claude", AccountUUID: "uuid-1", Email: "old@example.com"}}
	if !sameCredential("claude", "uuid-1", "", enrollmentTag("claude", "uuid-1"), uuidClaude) {
		t.Fatal("same Claude AccountUUID failed to match without email")
	}
	// Legacy label-only Devin record (which may contain email in CPA) is incomparable
	// when it does not positively match the incoming username.
	legacyDevin := enrollmentCredential{credentialIdentity: credentialIdentity{Type: "devin", Provider: "devin", Label: "Devin (alice)"}}
	if comparableInventoryIdentity("devin", "usr-1", "", enrollmentTag("devin", "usr-1"), legacyDevin) {
		t.Fatal("treated label-only legacy Devin inventory as comparable without incoming username")
	}
	legacyDevinEmail := enrollmentCredential{credentialIdentity: credentialIdentity{Type: "devin", Provider: "devin", Label: "alice@example.com"}}
	if comparableInventoryIdentity("devin", "usr-1", "alice", enrollmentTag("devin", "usr-1"), legacyDevinEmail) {
		t.Fatal("treated email-labeled Devin inventory as comparable against username")
	}
	// CPA kimi.com alias must match provider "kimi".
	kimiAlias := enrollmentCredential{credentialIdentity: credentialIdentity{Type: "kimi.com", Provider: "kimi.com", Note: enrollmentTag("kimi", "kimi-sub-42")}}
	if !sameCredential("kimi", "kimi-sub-42", "", enrollmentTag("kimi", "kimi-sub-42"), kimiAlias) {
		t.Fatal("kimi.com alias bypassed kimi duplicate check")
	}
	// Pending checks enforce comparability and stop blocking on expired legacy .json files.
	a := testApp(t)
	legacyClaudePending := filepath.Join(a.device.Dir, "claude-enroll-"+nonce()+".json")
	if err := os.WriteFile(legacyClaudePending, []byte(`{"type":"claude","email":"old@example.com"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := a.device.checkPendingFor("claude", "", "uuid-1", "", enrollmentTag("claude", "uuid-1")); err == nil {
		t.Fatal("incomparable recent legacy Claude pending file was ignored")
	}
	old := time.Now().Add(-pendingTTL - time.Second)
	_ = os.Chtimes(legacyClaudePending, old, old)
	if err := a.device.checkPendingFor("claude", "", "uuid-1", "", enrollmentTag("claude", "uuid-1")); err != nil {
		t.Fatalf("expired legacy .json pending file permanently blocked saves: %v", err)
	}
}

func TestKimiPollExpiryDeferredAndSlotHeldThroughAdoption(t *testing.T) {
	a := testApp(t)
	pollEntered := make(chan struct{})
	pollRelease := make(chan struct{})
	jwtPayload := "eyJzdWIiOiJraW1pLXVzZXItODgifQ"
	a.device.HTTP = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		close(pollEntered)
		<-pollRelease
		return response(`{"access_token":"hdr.` + jwtPayload + `.sig","refresh_token":"km-refresh","token_type":"Bearer","expires_in":3600}`), nil
	})}
	var uploadedName, uploadedNote string
	var mu sync.Mutex
	gets := 0
	a.management = NewManagement("https://private.example", "admin-secret")
	a.management.HTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method == "POST" {
			var tok kimiToken
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &tok)
			mu.Lock()
			uploadedName, uploadedNote = r.URL.Query().Get("name"), tok.Note
			mu.Unlock()
			return response(`{"status":"ok"}`), nil
		}
		gets++
		if gets == 1 {
			return response(`{"files":[]}`), nil
		}
		mu.Lock()
		n, note := uploadedName, uploadedNote
		mu.Unlock()
		return response(fmt.Sprintf(`{"files":[{"name":%q,"type":"kimi","provider":"kimi","label":"kimi","note":%q,"source":"file","adopted":true}]}`, n, note)), nil
	})
	w := request(a, "/kimi/session", map[string]any{}, nil, a.origin)
	c := w.Result().Cookies()[0]
	var s flow
	_ = json.Unmarshal(w.Body.Bytes(), &s)
	w = request(a, "/kimi/start", map[string]any{"CSRF": s.CSRF, "Consent": true}, c, a.origin)
	_ = json.Unmarshal(w.Body.Bytes(), &s)
	w = request(a, "/kimi/created", map[string]any{
		"CSRF": s.CSRF, "Lease": s.Lease, "ID": "dev-code", "Code": "EXP-1",
		"DeviceID": "0123456789abcdef0123456789abcdef", "VerificationURI": "https://auth.kimi.com/device", "Interval": 5,
	}, c, a.origin)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	a.sessions[c.Value].Until = time.Now().Add(-time.Second)
	// Hold a.adopt so the commit goroutine blocks inside commitWithAdopt.
	a.adopt.Lock()
	pollDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		pollDone <- request(a, "/kimi/poll", map[string]any{"CSRF": s.CSRF}, c, a.origin)
	}()
	<-pollEntered
	// Force expiry + pruning while Kimi poll is in-flight: must NOT discard the lease!
	a.mu.Lock()
	a.sessions[c.Value].Expires = time.Now().Add(-time.Second)
	a.pruneSessions(time.Now())
	statusDuringPoll := a.sessions[c.Value].Status
	a.mu.Unlock()
	if statusDuringPoll != "waiting" {
		a.adopt.Unlock()
		close(pollRelease)
		t.Fatalf("active kimi poll expired prematurely: %s", statusDuringPoll)
	}
	close(pollRelease)
	resp := <-pollDone
	if resp.Code != 200 || !strings.Contains(resp.Body.String(), `"status":"saving"`) {
		a.adopt.Unlock()
		t.Fatalf("expected saving after in-flight kimi approval, got %d %s", resp.Code, resp.Body.String())
	}
	// While adoption is blocked, the poll slot must remain occupied.
	if len(a.pollSlots) != 1 {
		a.adopt.Unlock()
		t.Fatalf("expected poll slot held during adoption, got %d", len(a.pollSlots))
	}
	a.adopt.Unlock()
	_ = a.waitWork(context.Background())
	if len(a.pollSlots) != 0 {
		t.Fatalf("poll slot leaked after adoption: %d", len(a.pollSlots))
	}
	w = request(a, "/kimi/status", map[string]any{"CSRF": s.CSRF}, c, a.origin)
	if !strings.Contains(w.Body.String(), `"status":"complete"`) {
		t.Fatalf("expected complete, got %s", w.Body.String())
	}
}

func TestLegacyUntaggedInventoryAndDevinGenericLabel(t *testing.T) {
	// Generic "devin" label must not match username "Devin", and untagged legacy Kimi/Devin fail closed.
	genericDevin := enrollmentCredential{credentialIdentity: credentialIdentity{Type: "devin", Provider: "devin", Label: "devin"}}
	if sameCredential("devin", "usr-1", "Devin", enrollmentTag("devin", "usr-1"), genericDevin) {
		t.Fatal("generic provider label matched Devin username")
	}
	if hasInventoryIdentity("devin", genericDevin) {
		t.Fatal("generic devin label counted as member identity")
	}
	genericKimi := enrollmentCredential{credentialIdentity: credentialIdentity{Type: "kimi", Provider: "kimi", Label: "kimi"}}
	if hasInventoryIdentity("kimi", genericKimi) {
		t.Fatal("generic kimi label counted as member identity")
	}
	// Conflicting tags take precedence over matching label/email.
	otherTag := enrollmentCredential{credentialIdentity: credentialIdentity{Type: "devin", Provider: "devin", Label: "Devin (alice)", Note: enrollmentTag("devin", "usr-other")}}
	if sameCredential("devin", "usr-1", "alice", enrollmentTag("devin", "usr-1"), otherTag) {
		t.Fatal("conflicting enrollment tag was ignored")
	}
}

func TestOriginAndCPAURLValidation(t *testing.T) {
	for _, bad := range []string{"https://", "https://example.com:", "https://example.com:443", "https://example.com:0443", "https://example.com:99999", "https://[::01]", "https://127.1", "https://127.0x", "https://2130706433", "https://example.com?", "https://example.com#", "https://Example.com"} {
		if validatePublicOrigin(bad) == nil {
			t.Fatalf("accepted invalid public origin %q", bad)
		}
	}
	for _, good := range []string{"https://enroll.example.com", "https://enroll.example.com:8443", "https://[::1]:8443"} {
		if err := validatePublicOrigin(good); err != nil {
			t.Fatalf("rejected valid public origin %q: %v", good, err)
		}
	}
	for _, bad := range []string{"http://127.0.0.1:8317#", "http://127.0.0.1:8317?", "http://:8317", "http://127.0.0.1:99999"} {
		if validateCPAURL(bad) == nil {
			t.Fatalf("accepted invalid cpa_url %q", bad)
		}
	}
	for _, good := range []string{"http://127.0.0.1:8317", "http://127.0.0.1:8317/", "https://cpa.internal:8443"} {
		if err := validateCPAURL(good); err != nil {
			t.Fatalf("rejected valid cpa_url %q: %v", good, err)
		}
	}
}

func TestKimiManualVerificationURIAndRetryAfterAndDenied(t *testing.T) {
	a := testApp(t)
	calls := 0
	a.device.HTTP = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			res := response(`{"error":"slow_down"}`)
			res.StatusCode = 429
			res.Header.Set("Retry-After", "18")
			return res, nil
		}
		return response(`{"error":"access_denied"}`), nil
	})}
	w := request(a, "/kimi/session", map[string]any{}, nil, a.origin)
	c := w.Result().Cookies()[0]
	var s flow
	_ = json.Unmarshal(w.Body.Bytes(), &s)
	w = request(a, "/kimi/start", map[string]any{"CSRF": s.CSRF, "Consent": true}, c, a.origin)
	_ = json.Unmarshal(w.Body.Bytes(), &s)
	w = request(a, "/kimi/created", map[string]any{
		"CSRF": s.CSRF, "Lease": s.Lease, "ID": "dev-1", "Code": "MANU-1234",
		"DeviceID": "0123456789abcdef0123456789abcdef", "VerificationURI": "https://auth.kimi.com/device", "Interval": 5,
	}, c, a.origin)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	_ = json.Unmarshal(w.Body.Bytes(), &s)
	if s.Prefilled || s.AuthURL != "https://auth.kimi.com/device" || s.Destination != "https://auth.kimi.com/device" {
		t.Fatalf("manual verification URI mishandled: %+v", s)
	}
	a.sessions[c.Value].Until = time.Now().Add(-time.Second)
	w = request(a, "/kimi/poll", map[string]any{"CSRF": s.CSRF}, c, a.origin)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	_ = json.Unmarshal(w.Body.Bytes(), &s)
	if d := time.Until(s.Until); d < 15*time.Second {
		t.Fatalf("expected Retry-After >=18s honored, got %v", d)
	}
	a.sessions[c.Value].Until = time.Now().Add(-time.Second)
	w = request(a, "/kimi/poll", map[string]any{"CSRF": s.CSRF}, c, a.origin)
	var denied flow
	_ = json.Unmarshal(w.Body.Bytes(), &denied)
	if denied.Status != "error" || !strings.Contains(denied.Message, "denied") || denied.Destination != "" || denied.AuthURL != "" || denied.Code != "" {
		t.Fatalf("expected denied error with cleared transient fields, got %+v", denied)
	}
}

func TestAdoptionVerificationRequiresProviderAndIdentity(t *testing.T) {
	cred := enrolledCredential{
		Provider: "kimi",
		Account:  "kimi-sub-1",
		Tag:      enrollmentTag("kimi", "kimi-sub-1"),
	}
	wrongProvider := enrollmentCredential{Name: "kimi-cpa-abc.json", Source: "file", Adopted: true, credentialIdentity: credentialIdentity{Type: "claude", Note: cred.Tag}}
	if adoptedCredentialMatches("kimi", "kimi-cpa-abc.json", cred, wrongProvider) {
		t.Fatal("accepted adoption with wrong provider")
	}
	wrongTag := enrollmentCredential{Name: "kimi-cpa-abc.json", Source: "file", Adopted: true, credentialIdentity: credentialIdentity{Type: "kimi", Note: enrollmentTag("kimi", "other-user")}}
	if adoptedCredentialMatches("kimi", "kimi-cpa-abc.json", cred, wrongTag) {
		t.Fatal("accepted adoption with conflicting identity tag")
	}
	missingTag := enrollmentCredential{Name: "kimi-cpa-abc.json", Source: "file", Adopted: true, credentialIdentity: credentialIdentity{Type: "kimi"}}
	if adoptedCredentialMatches("kimi", "kimi-cpa-abc.json", cred, missingTag) {
		t.Fatal("accepted adoption without positive identity evidence")
	}
	valid := enrollmentCredential{Name: "kimi-cpa-abc.json", Source: "file", Adopted: true, credentialIdentity: credentialIdentity{Type: "kimi", Note: cred.Tag}}
	if !adoptedCredentialMatches("kimi", "kimi-cpa-abc.json", cred, valid) {
		t.Fatal("rejected valid adoption")
	}
}

func TestLandingPageOperatorPlaceholderOnePass(t *testing.T) {
	htmlOut := landingPage("{{PROVIDER_LINKS}}")
	if !strings.Contains(htmlOut, `href="/codex/"`) || !strings.Contains(htmlOut, `href="/devin/"`) {
		t.Fatal("operator name consumed {{PROVIDER_LINKS}} placeholder")
	}
}

func TestRateLimitCapDoesNotWipeActiveBudgets(t *testing.T) {
	a := testApp(t)
	now := time.Now()
	a.mu.Lock()
	for i := 0; i < 4096; i++ {
		a.allowRate(fmt.Sprintf("k-%d", i), now, 1, time.Minute)
	}
	if a.allowRate("k-0", now, 1, time.Minute) {
		a.mu.Unlock()
		t.Fatal("existing active key budget was wiped")
	}
	if a.allowRate("brand-new-key", now, 1, time.Minute) {
		a.mu.Unlock()
		t.Fatal("new key admitted over hard cap")
	}
	a.mu.Unlock()
}

func TestRestartDoesNotDeleteOtherProviderSessionOrEvictOnCleanupFailure(t *testing.T) {
	a := testApp(t)
	wCodex := request(a, "/codex/session", map[string]any{}, nil, a.origin)
	cCodex := wCodex.Result().Cookies()[0]
	// Forge a Claude cookie carrying Codex's session ID: must NOT delete Codex's session.
	forgedClaude := &http.Cookie{Name: providers["claude"].CookieName, Value: cCodex.Value}
	w := request(a, "/claude/restart", map[string]any{}, forgedClaude, a.origin)
	if w.Code != 200 {
		t.Fatalf("claude restart: %d %s", w.Code, w.Body.String())
	}
	if a.sessions[cCodex.Value] == nil {
		t.Fatal("mismatched provider restart deleted codex session")
	}
}

func TestStalePollLeaseTerminalizesOnStatusAndNotifiesWebhook(t *testing.T) {
	a := testApp(t)
	a.webhook = &webhook{queue: make(chan notification, 4)}
	c, s := bootstrap(t, a)
	a.sessions[c.Value].Status = "waiting"
	a.sessions[c.Value].Lease = "active-lease"
	a.sessions[c.Value].PollUntil = time.Now().Add(-time.Second)
	a.sessions[c.Value].Until = time.Now().Add(time.Minute)

	w := request(a, "/status", map[string]any{"CSRF": s.CSRF}, c, a.origin)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	var got flow
	_ = json.Unmarshal(w.Body.Bytes(), &got)
	if got.Status != "error" || got.Lease != "" {
		t.Fatalf("expected error on expired poll lease via /status, got %+v", got)
	}
	select {
	case n := <-a.webhook.queue:
		if n.Status != "error" {
			t.Fatalf("unexpected webhook notification: %+v", n)
		}
	case <-time.After(time.Second):
		t.Fatal("missing webhook notification for expired poll lease")
	}
}
