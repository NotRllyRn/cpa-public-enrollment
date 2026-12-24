package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func (a *app) inventory(ctx context.Context) ([]enrollmentCredential, error) {
	return a.inventoryFor(ctx, "codex")
}

func (a *app) inventoryFor(ctx context.Context, provider string) ([]enrollmentCredential, error) {
	var v struct {
		Files *[]enrollmentCredential `json:"files"`
	}
	if err := a.management.Call(ctx, "GET", "/credentials", nil, &v); err != nil {
		return nil, err
	}
	if v.Files == nil {
		return nil, diagnostic("inventory response is missing the files list")
	}
	for _, c := range *v.Files {
		if c.matchesProvider(provider) && !hasInventoryIdentity(provider, c) {
			return nil, diagnostic("inventory contains a " + providerOrDefault(provider).Name + " credential without a member identity; duplicate checking is unsafe")
		}
	}
	return *v.Files, nil
}

func (a *app) state(s *flow, status string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s.Status = status
	if status != "saving" && status != "verifying" {
		s.Finished = time.Now()
		a.notify(s, "enrollment")
	}
}

func (a *app) fail(s *flow, status, operation string, err error) {
	message := operation + ": " + safeReason(err) + "."
	log.Print(message)
	a.mu.Lock()
	defer a.mu.Unlock()
	s.Message = message
	s.Status = status
	s.Finished = time.Now()
	a.notify(s, "enrollment")
}

type enrolledCredential struct {
	Provider    string
	Account     string
	MatchEmail  string
	NotifyEmail string
	Tag         string
	Payload     any
}

// commitCredential persists a recovery file, checks duplicates, uploads once to CPA,
// and waits for CPA adoption. Caller must hold a.adopt.
func (a *app) commitCredential(ctx context.Context, s *flow, cred enrolledCredential) {
	p := providerOrDefault(cred.Provider)
	a.mu.Lock()
	s.Email = cred.NotifyEmail
	a.mu.Unlock()
	if err := a.device.cleanupPending(time.Now(), ""); err != nil {
		a.fail(s, "operator-review", "Cleaning expired pending credentials failed", err)
		return
	}
	// Check before persisting: a blocked retry must not leave another token.
	if err := a.device.checkPendingFor(p.ID, "", cred.Account, cred.MatchEmail, cred.Tag); err != nil {
		a.fail(s, "operator-review", "Checking pending enrollments failed", err)
		return
	}
	pendingFile := p.FilePrefix + "-" + nonce() + ".pending"
	if s.Owner != "" {
		pendingFile = p.FilePrefix + "-" + s.Owner + "-" + nonce() + ".pending"
	}
	uploadName := p.ID + "-cpa-" + nonce() + ".json"
	if err := a.device.persistJSON(pendingFile, cred.Payload); err != nil {
		// Preserve evidence: the code was consumed, and a partial secret file may exist.
		a.fail(s, "operator-review", "Saving local recovery credentials failed", err)
		return
	}
	// Pending files are recovery evidence, never a replay queue.
	files, err := a.inventoryFor(ctx, p.ID)
	if err != nil {
		a.fail(s, "operator-review", "Checking CPA inventory before upload failed", err)
		return
	}
	if err := a.device.checkPendingFor(p.ID, pendingFile, cred.Account, cred.MatchEmail, cred.Tag); err != nil {
		a.fail(s, "operator-review", "Checking pending enrollments failed", err)
		return
	}
	for _, c := range files {
		if c.Path != "" && sameDirectory(filepath.Dir(c.Path), a.device.Dir) {
			a.fail(s, "operator-review", "Verifying storage isolation failed", diagnostic("state_dir overlaps CPA's credential directory; configure a dedicated private state_dir"))
			return
		}
		if !comparableInventoryIdentity(p.ID, cred.Account, cred.MatchEmail, cred.Tag, c) {
			a.fail(s, "operator-review", "Checking CPA inventory before upload failed", diagnostic("inventory contains a "+p.Name+" credential whose identity cannot be compared safely; duplicate checking is unsafe"))
			return
		}
		if sameCredential(p.ID, cred.Account, cred.MatchEmail, cred.Tag, c) || c.Name == uploadName || c.ID == uploadName {
			a.state(s, "duplicate")
			return
		}
	}
	uploadErr := a.management.Call(ctx, "POST", "/credentials?name="+url.QueryEscape(uploadName), cred.Payload, nil)
	a.state(s, "verifying")
	var inventoryErr error
	for ctx.Err() == nil {
		files, err = a.inventoryFor(ctx, p.ID)
		inventoryErr = err
		if err == nil {
			for _, c := range files {
				if adoptedCredentialMatches(p.ID, uploadName, cred, c) {
					if err := os.Remove(filepath.Join(a.device.Dir, pendingFile)); err != nil {
						a.fail(s, "operator-review", "CPA adopted the account but removing local recovery credentials failed", err)
					} else {
						a.state(s, "complete")
					}
					return
				}
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
		}
	}
	if inventoryErr != nil && uploadErr != nil {
		a.fail(s, "operator-review", "Credential upload failed", diagnostic(safeReason(uploadErr)+"; checking CPA inventory after upload also failed: "+safeReason(inventoryErr)))
	} else if inventoryErr != nil {
		a.fail(s, "operator-review", "Checking CPA inventory after upload failed", inventoryErr)
	} else if uploadErr != nil {
		a.fail(s, "operator-review", "Credential upload failed and CPA adoption was not confirmed", uploadErr)
	} else {
		a.fail(s, "operator-review", "Confirming CPA adoption failed", diagnostic("CPA did not report the uploaded credential as adopted before the deadline"))
	}
}

func sameDirectory(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	ia, errA := os.Stat(a)
	ib, errB := os.Stat(b)
	if errA == nil && errB == nil {
		return os.SameFile(ia, ib)
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

func adoptedCredentialMatches(provider, uploadName string, cred enrolledCredential, c enrollmentCredential) bool {
	if c.Name != uploadName || c.Source != "file" || !c.Adopted || !c.matchesProvider(provider) {
		return false
	}
	if provider == "codex" {
		return sameMember(c.account(), c.Email, cred.Account, cred.MatchEmail)
	}
	noteTag := extractEnrollmentTag(c.Note)
	if cred.Tag != "" && noteTag != "" && noteTag != cred.Tag {
		return false
	}
	tagMatch := cred.Tag != "" && noteTag == cred.Tag
	switch provider {
	case "claude":
		if cred.Account != "" && c.AccountUUID != "" && c.AccountUUID != cred.Account {
			return false
		}
		if cred.MatchEmail != "" && strings.TrimSpace(c.Email) != "" && !strings.EqualFold(strings.TrimSpace(c.Email), strings.TrimSpace(cred.MatchEmail)) {
			return false
		}
		emailMatch := cred.MatchEmail != "" && strings.EqualFold(strings.TrimSpace(c.Email), strings.TrimSpace(cred.MatchEmail))
		uuidMatch := cred.Account != "" && c.AccountUUID == cred.Account
		return tagMatch || emailMatch || uuidMatch
	case "kimi":
		if cred.Account != "" && c.Account != "" && c.Account != cred.Account {
			return false
		}
		return tagMatch || (strings.HasPrefix(cred.Account, "kimi-sub-") && c.Account == cred.Account)
	case "devin":
		if cred.Account != "" && c.UserID != "" && c.UserID != cred.Account {
			return false
		}
		if cred.MatchEmail != "" && strings.TrimSpace(c.UserName) != "" && !strings.EqualFold(strings.TrimSpace(c.UserName), strings.TrimSpace(cred.MatchEmail)) {
			return false
		}
		userMatch := cred.Account != "" && c.UserID == cred.Account
		nameMatch := cred.MatchEmail != "" && strings.EqualFold(strings.TrimSpace(c.UserName), strings.TrimSpace(cred.MatchEmail))
		return tagMatch || userMatch || nameMatch
	default:
		return tagMatch
	}
}

// commitWithAdopt shares the caller's single 90s admission deadline across
// lock acquisition, persistence, upload, and adoption so total lifetime stays
// strictly within the 105s native quiesce budget.
func (a *app) commitWithAdopt(ctx context.Context, s *flow, cred enrolledCredential) {
	if !a.adopt.LockContext(ctx) {
		a.fail(s, "operator-review", "Waiting to save credential failed", ctx.Err())
		return
	}
	defer a.adopt.Unlock()
	a.commitCredential(ctx, s, cred)
}

// save is used by direct callers/tests that already hold a.adopt.
func (a *app) save(s *flow, code, verifier string) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	defer a.adopt.Unlock()
	t, ok := a.fetchCodexToken(ctx, s, code, verifier)
	if !ok {
		return
	}
	a.commitCredential(ctx, s, enrolledCredential{
		Provider:    "codex",
		Account:     t.Account,
		MatchEmail:  t.Email,
		NotifyEmail: t.Email,
		Payload:     t,
	})
}

func (a *app) fetchCodexToken(ctx context.Context, s *flow, code, verifier string) (*nativeToken, bool) {
	var t nativeToken
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {clientID}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {"https://auth.openai.com/deviceauth/callback"}}
	status, err := a.device.request(ctx, exchangeEndpoint, "application/x-www-form-urlencoded", []byte(form.Encode()), &t)
	if err != nil {
		a.fail(s, "error", "Token exchange failed", err)
		return nil, false
	}
	if status != 200 {
		a.fail(s, "error", "Token exchange failed", httpFailure(status))
		return nil, false
	}
	if t.identity() != nil {
		a.fail(s, "error", "Token exchange failed", diagnostic("response is missing valid token or member identity fields"))
		return nil, false
	}
	return &t, true
}

func (a *app) exchangeCodex(ctx context.Context, s *flow, code, verifier string) {
	t, ok := a.fetchCodexToken(ctx, s, code, verifier)
	if !ok {
		return
	}
	a.commitWithAdopt(ctx, s, enrolledCredential{
		Provider:    "codex",
		Account:     t.Account,
		MatchEmail:  t.Email,
		NotifyEmail: t.Email,
		Payload:     t,
	})
}

func (a *app) exchangeClaude(ctx context.Context, s *flow, code, state, verifier string) {
	reqBody, _ := json.Marshal(struct {
		GrantType    string `json:"grant_type"`
		Code         string `json:"code"`
		RedirectURI  string `json:"redirect_uri"`
		ClientID     string `json:"client_id"`
		CodeVerifier string `json:"code_verifier"`
		State        string `json:"state"`
	}{
		GrantType:    "authorization_code",
		Code:         code,
		RedirectURI:  claudeRedirectURI,
		ClientID:     claudeClientID,
		CodeVerifier: verifier,
		State:        state,
	})
	headers := map[string]string{
		"Accept":     "application/json, text/plain, */*",
		"User-Agent": "axios/1.15.2",
	}
	var resp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
		Account      struct {
			UUID         string `json:"uuid"`
			EmailAddress string `json:"email_address"`
		} `json:"account"`
		Organization struct {
			UUID string `json:"uuid"`
			Name string `json:"name"`
		} `json:"organization"`
	}
	status, _, err := a.device.doRequest(ctx, "POST", claudeTokenURL, "application/json", headers, reqBody, &resp)
	if err != nil {
		a.fail(s, "error", "Token exchange failed", err)
		return
	}
	if status != 200 {
		a.fail(s, "error", "Token exchange failed", httpFailure(status))
		return
	}
	if resp.AccessToken == "" || resp.RefreshToken == "" || resp.ExpiresIn <= 0 || resp.ExpiresIn > 31536000 {
		a.fail(s, "error", "Token exchange failed", diagnostic("response is missing valid Claude token fields"))
		return
	}
	email := strings.TrimSpace(resp.Account.EmailAddress)
	accountUUID := strings.TrimSpace(resp.Account.UUID)
	orgUUID := strings.TrimSpace(resp.Organization.UUID)
	orgName := strings.TrimSpace(resp.Organization.Name)
	if email == "" || accountUUID == "" {
		var profile struct {
			Account struct {
				UUID  string `json:"uuid"`
				Email string `json:"email"`
			} `json:"account"`
			Organization struct {
				UUID string `json:"uuid"`
				Name string `json:"name"`
			} `json:"organization"`
		}
		pHeaders := map[string]string{
			"Accept":        "application/json, text/plain, */*",
			"User-Agent":    "axios/1.15.2",
			"Authorization": "Bearer " + resp.AccessToken,
			"Cache-Control": "no-cache",
		}
		if pStatus, _, pErr := a.device.doRequest(ctx, "GET", claudeProfileURL, "", pHeaders, nil, &profile); pErr == nil && pStatus == 200 {
			if v := strings.TrimSpace(profile.Account.Email); v != "" {
				email = v
			}
			if v := strings.TrimSpace(profile.Account.UUID); v != "" {
				accountUUID = v
			}
			if v := strings.TrimSpace(profile.Organization.UUID); v != "" {
				orgUUID = v
			}
			if v := strings.TrimSpace(profile.Organization.Name); v != "" {
				orgName = v
			}
		}
	}
	if accountUUID == "" {
		a.fail(s, "operator-review", "Verifying Claude account identity failed", diagnostic("response is missing a stable Claude account UUID; duplicate checking is unsafe"))
		return
	}
	tag := enrollmentTag("claude", accountUUID)
	now := time.Now().UTC()
	tok := claudeToken{
		AccessToken:      resp.AccessToken,
		RefreshToken:     resp.RefreshToken,
		LastRefresh:      now.Format(time.RFC3339),
		Email:            email,
		AccountUUID:      accountUUID,
		OrganizationUUID: orgUUID,
		OrganizationName: orgName,
		DeviceIDs:        []string{nonce()},
		Note:             tag,
		Type:             "claude",
		Expired:          now.Add(time.Duration(resp.ExpiresIn) * time.Second).Format(time.RFC3339),
	}
	a.commitWithAdopt(ctx, s, enrolledCredential{
		Provider:    "claude",
		Account:     accountUUID,
		MatchEmail:  email,
		NotifyEmail: email,
		Tag:         tag,
		Payload:     &tok,
	})
}

func kimiAccountID(accessToken string) string {
	if parts := strings.Split(accessToken, "."); len(parts) == 3 {
		if raw, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
			var claims struct {
				Sub    string `json:"sub"`
				UserID string `json:"user_id"`
				UID    string `json:"uid"`
			}
			if json.Unmarshal(raw, &claims) == nil {
				for _, v := range []string{claims.Sub, claims.UserID, claims.UID} {
					if s := strings.TrimSpace(v); s != "" {
						return "kimi-sub-" + s
					}
				}
			}
		}
	}
	return ""
}

type kimiPollResult struct {
	Pending    bool
	SlowDown   bool
	RetryAfter int
	Expired    bool
	Denied     bool
	Token      *kimiToken
}

func (d *Device) pollKimiOnce(ctx context.Context, deviceCode, deviceID string) (kimiPollResult, error) {
	form := url.Values{
		"client_id":   {kimiClientID},
		"device_code": {deviceCode},
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
	}
	headers := map[string]string{
		"X-Msh-Platform":  "cpa-public-enrollment",
		"X-Msh-Device-Id": deviceID,
	}
	var resp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int64  `json:"expires_in"`
		Scope        string `json:"scope"`
		Error        string `json:"error"`
	}
	status, hdr, err := d.doRequest(ctx, "POST", kimiTokenURL, "application/x-www-form-urlencoded", headers, []byte(form.Encode()), &resp)
	if err != nil {
		return kimiPollResult{}, err
	}
	retryAfter := parseRetryAfter(hdr, time.Now())
	// Kimi can return OAuth error strings (e.g. authorization_pending) with HTTP 200 or 400.
	switch resp.Error {
	case "authorization_pending":
		return kimiPollResult{Pending: true, RetryAfter: retryAfter}, nil
	case "slow_down":
		return kimiPollResult{Pending: true, SlowDown: true, RetryAfter: retryAfter}, nil
	case "expired_token":
		return kimiPollResult{Expired: true}, nil
	case "access_denied":
		return kimiPollResult{Denied: true}, nil
	}
	if status == 429 {
		return kimiPollResult{Pending: true, SlowDown: true, RetryAfter: retryAfter}, nil
	}
	if status == 200 {
		if resp.AccessToken == "" || resp.RefreshToken == "" {
			return kimiPollResult{}, diagnostic("Kimi token response is missing required token fields")
		}
		tokType := resp.TokenType
		if tokType == "" {
			tokType = "Bearer"
		}
		expired := ""
		if resp.ExpiresIn > 0 && resp.ExpiresIn <= 31536000 {
			expired = time.Now().UTC().Add(time.Duration(resp.ExpiresIn) * time.Second).Format(time.RFC3339)
		}
		acctID := kimiAccountID(resp.AccessToken)
		if acctID == "" {
			return kimiPollResult{}, diagnostic("Kimi token did not include a verifiable account identifier; duplicate checking is unsafe")
		}
		return kimiPollResult{Token: &kimiToken{
			AccessToken:  resp.AccessToken,
			RefreshToken: resp.RefreshToken,
			TokenType:    tokType,
			Scope:        resp.Scope,
			AccountID:    acctID,
			DeviceID:     deviceID,
			Note:         enrollmentTag("kimi", acctID),
			Expired:      expired,
			Type:         "kimi",
			Domain:       "kimi.com",
			BaseURL:      kimiAPIBaseURL,
		}}, nil
	}
	return kimiPollResult{}, httpFailure(status)
}

func (a *app) exchangeDevin(ctx context.Context, s *flow, code, verifier string) {
	reqBody, _ := json.Marshal(map[string]string{
		"code":          strings.TrimSpace(code),
		"code_verifier": strings.TrimSpace(verifier),
	})
	var resp struct {
		Token string `json:"token"`
	}
	status, _, err := a.device.doRequest(ctx, "POST", devinTokenURL, "application/json", nil, reqBody, &resp)
	if err != nil {
		a.fail(s, "error", "Token exchange failed", err)
		return
	}
	if status != 200 {
		a.fail(s, "error", "Token exchange failed", httpFailure(status))
		return
	}
	rawToken := strings.TrimSpace(resp.Token)
	if rawToken == "" {
		a.fail(s, "error", "Token exchange failed", diagnostic("response is missing Devin session token"))
		return
	}
	sessionToken := rawToken
	if !strings.HasPrefix(sessionToken, devinTokenPrefix) && strings.HasPrefix(sessionToken, "eyJ") {
		sessionToken = devinTokenPrefix + sessionToken
	}
	var self struct {
		UserName string `json:"user_name"`
		UserID   string `json:"user_id"`
		OrgID    string `json:"org_id"`
	}
	pHeaders := map[string]string{"Authorization": "Bearer " + sessionToken}
	if pStatus, _, pErr := a.device.doRequest(ctx, "GET", devinSelfURL, "", pHeaders, nil, &self); pErr != nil || pStatus != 200 {
		self.UserName, self.UserID, self.OrgID = "", "", ""
	}
	userID := strings.TrimSpace(self.UserID)
	userName := strings.TrimSpace(self.UserName)
	if userID == "" {
		a.fail(s, "operator-review", "Verifying Devin account identity failed", diagnostic("Devin profile lookup did not return a stable user ID; duplicate checking is unsafe"))
		return
	}
	tag := enrollmentTag("devin", userID)
	tok := devinToken{
		Type:         "devin",
		APIKey:       sessionToken,
		SessionToken: sessionToken,
		UserName:     userName,
		UserID:       userID,
		OrgID:        strings.TrimSpace(self.OrgID),
		Note:         tag,
		BaseURL:      devinServerBaseURL,
		AuthKind:     "oauth",
	}
	a.commitWithAdopt(ctx, s, enrolledCredential{
		Provider:    "devin",
		Account:     userID,
		MatchEmail:  userName,
		NotifyEmail: "",
		Tag:         tag,
		Payload:     &tok,
	})
}
