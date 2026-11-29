package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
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
	var uploaded claudeToken
	var uploadedName string
	a.device.HTTP = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		switch r.URL.String() {
		case claudeTokenURL:
			var body map[string]string
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &body)
			if body["redirect_uri"] != claudeRedirectURI || body["client_id"] != claudeClientID || body["code"] != "auth-code-123" || body["code_verifier"] == "" {
				t.Fatalf("unexpected claude token request: %v", body)
			}
			return response(`{"access_token":"cl-access","refresh_token":"cl-refresh","expires_in":3600}`), nil
		case claudeProfileURL:
			if r.Header.Get("Authorization") != "Bearer cl-access" {
				t.Fatalf("missing bearer on profile")
			}
			return response(`{"account":{"uuid":"acc-uuid-1","email":"claude@example.com"},"organization":{"uuid":"org-1","name":"Org One"}}`), nil
		default:
			t.Fatalf("unexpected upstream URL: %s", r.URL.String())
			return nil, nil
		}
	})}
	a.management = NewManagement("https://private.example", "admin-secret")
	gets := 0
	a.management.HTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method == "POST" {
			uploadedName = r.URL.Query().Get("name")
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &uploaded)
			return response(`{"status":"ok"}`), nil
		}
		gets++
		if gets == 1 {
			return response(`{"files":[]}`), nil
		}
		return response(fmt.Sprintf(`{"files":[{"name":%q,"type":"claude","account_uuid":"acc-uuid-1","email":"claude@example.com","source":"file","adopted":true}]}`, uploadedName)), nil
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
	a.wg.Wait()
	w = request(a, "/claude/status", map[string]any{"CSRF": s.CSRF}, c, a.origin)
	_ = json.Unmarshal(w.Body.Bytes(), &s)
	if s.Status != "complete" {
		t.Fatalf("expected complete, got %+v", s)
	}
	if uploaded.Type != "claude" || uploaded.Email != "claude@example.com" || uploaded.AccountUUID != "acc-uuid-1" || len(uploaded.DeviceIDs) != 1 {
		t.Fatalf("unexpected uploaded claude credential: %+v", uploaded)
	}
	entries, _ := os.ReadDir(a.device.Dir)
	if len(entries) != 0 {
		t.Fatalf("pending file not cleaned after adoption: %v", entries)
	}
}

func TestKimiEnrollmentFlow(t *testing.T) {
	a := testApp(t)
	var uploaded kimiToken
	var uploadedName string
	pollCount := 0
	a.device.HTTP = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != kimiTokenURL {
			t.Fatalf("unexpected kimi URL: %s", r.URL.String())
		}
		if r.Header.Get("X-Msh-Device-Id") != "0123456789abcdef0123456789abcdef" {
			t.Fatalf("missing device id header")
		}
		pollCount++
		if pollCount == 1 {
			// Kimi returns HTTP 200 with {"error":"authorization_pending"} while waiting.
			return response(`{"error":"authorization_pending"}`), nil
		}
		return response(`{"access_token":"km-access","refresh_token":"km-refresh","token_type":"Bearer","expires_in":3600,"scope":"kimi-code"}`), nil
	})}
	a.management = NewManagement("https://private.example", "admin-secret")
	gets := 0
	a.management.HTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method == "POST" {
			uploadedName = r.URL.Query().Get("name")
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &uploaded)
			return response(`{"status":"ok"}`), nil
		}
		gets++
		if gets == 1 {
			return response(`{"files":[]}`), nil
		}
		return response(fmt.Sprintf(`{"files":[{"name":%q,"type":"kimi","device_id":"0123456789abcdef0123456789abcdef","source":"file","adopted":true}]}`, uploadedName)), nil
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
	a.wg.Wait()
	w = request(a, "/kimi/status", map[string]any{"CSRF": s.CSRF}, c, a.origin)
	_ = json.Unmarshal(w.Body.Bytes(), &s)
	if s.Status != "complete" {
		t.Fatalf("expected complete, got %+v", s)
	}
	if uploaded.Type != "kimi" || uploaded.AccessToken != "km-access" || uploaded.BaseURL != kimiAPIBaseURL {
		t.Fatalf("unexpected uploaded kimi credential: %+v", uploaded)
	}
}

func TestDevinEnrollmentFlow(t *testing.T) {
	a := testApp(t)
	var uploaded devinToken
	var uploadedName string
	a.device.HTTP = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		switch r.URL.String() {
		case devinTokenURL:
			return response(`{"token":"eyJhbGciOiJIUzI1NiJ9.payload.sig"}`), nil
		case devinSelfURL:
			if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer "+devinTokenPrefix) {
				t.Fatalf("missing devin token prefix in self call: %s", r.Header.Get("Authorization"))
			}
			return response(`{"user_name":"alice","user_id":"usr-42","org_id":"org-9"}`), nil
		default:
			t.Fatalf("unexpected devin URL: %s", r.URL.String())
			return nil, nil
		}
	})}
	a.management = NewManagement("https://private.example", "admin-secret")
	gets := 0
	a.management.HTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method == "POST" {
			uploadedName = r.URL.Query().Get("name")
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &uploaded)
			return response(`{"status":"ok"}`), nil
		}
		gets++
		if gets == 1 {
			return response(`{"files":[]}`), nil
		}
		return response(fmt.Sprintf(`{"files":[{"name":%q,"type":"devin","user_id":"usr-42","user_name":"alice","source":"file","adopted":true}]}`, uploadedName)), nil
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
	a.wg.Wait()
	w = request(a, "/devin/status", map[string]any{"CSRF": s.CSRF}, c, a.origin)
	_ = json.Unmarshal(w.Body.Bytes(), &s)
	if s.Status != "complete" {
		t.Fatalf("expected complete, got %+v", s)
	}
	if uploaded.Type != "devin" || !strings.HasPrefix(uploaded.SessionToken, devinTokenPrefix) || uploaded.UserID != "usr-42" || uploaded.BaseURL != devinServerBaseURL {
		t.Fatalf("unexpected uploaded devin credential: %+v", uploaded)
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
	codexFile := "codex-device-" + pendingOwner(cCodex.Value) + "-" + nonce() + ".json"
	claudeFile := "claude-enroll-" + pendingOwner(cClaude.Value) + "-" + nonce() + ".json"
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
	id1 := kimiAccountID("hdr."+jwtPayload+".sig1", "refresh-1")
	id2 := kimiAccountID("hdr."+jwtPayload+".sig2", "refresh-2")
	if id1 != "kimi-sub-kimi-user-42" || id1 != id2 {
		t.Fatalf("expected stable kimi sub identity, got %q and %q", id1, id2)
	}
	cred := enrollmentCredential{credentialIdentity: credentialIdentity{Type: "kimi", Account: id1, DeviceID: "old-device"}}
	if !sameCredential("kimi", id2, "", cred) {
		t.Fatal("same kimi account with different device_id was not detected as duplicate")
	}
}
