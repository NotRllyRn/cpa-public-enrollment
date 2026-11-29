package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
	if provider == "codex" {
		for _, c := range *v.Files {
			if (c.Type == "codex" || c.Provider == "codex") && (c.account() == "" || strings.TrimSpace(c.Email) == "") {
				return nil, diagnostic("inventory contains a Codex credential without a member identity; duplicate checking is unsafe")
			}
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

// commitCredential persists a recovery file, checks duplicates, uploads once to CPA,
// and waits for CPA adoption. Caller must hold a.adopt.
func (a *app) commitCredential(ctx context.Context, s *flow, provider, account, email string, payload any) {
	p := providerOrDefault(provider)
	a.mu.Lock()
	s.Email = email
	a.mu.Unlock()
	if err := a.device.cleanupPending(time.Now(), ""); err != nil {
		a.fail(s, "operator-review", "Cleaning expired pending credentials failed", err)
		return
	}
	// Check before persisting: a blocked retry must not leave another token.
	if err := a.device.checkPendingFor(p.ID, "", account, email); err != nil {
		a.fail(s, "operator-review", "Checking pending enrollments failed", err)
		return
	}
	name := p.FilePrefix + "-" + nonce() + ".json"
	if s.Owner != "" {
		name = p.FilePrefix + "-" + s.Owner + "-" + nonce() + ".json"
	}
	if err := a.device.persistJSON(name, payload); err != nil {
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
	if err := a.device.checkPendingFor(p.ID, name, account, email); err != nil {
		a.fail(s, "operator-review", "Checking pending enrollments failed", err)
		return
	}
	for _, c := range files {
		if sameCredential(p.ID, account, email, c) || c.Name == name || c.ID == name {
			a.state(s, "duplicate")
			return
		}
	}
	uploadErr := a.management.Call(ctx, "POST", "/credentials?name="+url.QueryEscape(name), payload, nil)
	a.state(s, "verifying")
	var inventoryErr error
	for ctx.Err() == nil {
		files, err = a.inventoryFor(ctx, p.ID)
		inventoryErr = err
		if err == nil {
			for _, c := range files {
				adoptedMatch := c.Name == name && c.Source == "file" && c.Adopted
				if adoptedMatch && (p.ID != "codex" || sameMember(c.account(), c.Email, account, email)) {
					if err := os.Remove(filepath.Join(a.device.Dir, name)); err != nil {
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

// commitWithAdopt acquires a.adopt only after upstream token exchange succeeded,
// preventing unapproved requests from holding the global adoption lock.
func (a *app) commitWithAdopt(ctx context.Context, s *flow, provider, account, email string, payload any) {
	a.adopt.Lock()
	defer a.adopt.Unlock()
	a.commitCredential(ctx, s, provider, account, email, payload)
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
	a.commitCredential(ctx, s, "codex", t.Account, t.Email, t)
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

func (a *app) exchangeCodex(ctx context.Context, s *flow, code, verifier string, releaseSlot func()) {
	t, ok := a.fetchCodexToken(ctx, s, code, verifier)
	releaseSlot()
	if !ok {
		return
	}
	a.commitWithAdopt(ctx, s, "codex", t.Account, t.Email, t)
}

func (a *app) exchangeClaude(ctx context.Context, s *flow, code, state, verifier string, releaseSlot func()) {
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
	status, err := a.device.doRequest(ctx, "POST", claudeTokenURL, "application/json", headers, reqBody, &resp)
	if err != nil {
		releaseSlot()
		a.fail(s, "error", "Token exchange failed", err)
		return
	}
	if status != 200 {
		releaseSlot()
		a.fail(s, "error", "Token exchange failed", httpFailure(status))
		return
	}
	if resp.AccessToken == "" || resp.RefreshToken == "" || resp.ExpiresIn <= 0 || resp.ExpiresIn > 31536000 {
		releaseSlot()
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
		if pStatus, pErr := a.device.doRequest(ctx, "GET", claudeProfileURL, "", pHeaders, nil, &profile); pErr == nil && pStatus == 200 {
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
	releaseSlot()
	if email == "" && accountUUID == "" {
		a.fail(s, "error", "Token exchange failed", diagnostic("response is missing Claude account identity"))
		return
	}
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
		Type:             "claude",
		Expired:          now.Add(time.Duration(resp.ExpiresIn) * time.Second).Format(time.RFC3339),
	}
	a.commitWithAdopt(ctx, s, "claude", accountUUID, email, &tok)
}

func kimiAccountID(accessToken, refreshToken string) string {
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
	sum := sha256.Sum256([]byte(refreshToken))
	return "kimi-tok-" + hex.EncodeToString(sum[:16])
}

type kimiPollResult struct {
	Pending  bool
	SlowDown bool
	Expired  bool
	Token    *kimiToken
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
	status, err := d.doRequest(ctx, "POST", kimiTokenURL, "application/x-www-form-urlencoded", headers, []byte(form.Encode()), &resp)
	if err != nil {
		return kimiPollResult{}, err
	}
	// Kimi can return OAuth error strings (e.g. authorization_pending) with HTTP 200 or 400.
	switch resp.Error {
	case "authorization_pending":
		return kimiPollResult{Pending: true}, nil
	case "slow_down":
		return kimiPollResult{Pending: true, SlowDown: true}, nil
	case "expired_token", "access_denied":
		return kimiPollResult{Expired: true}, nil
	}
	if status == 429 {
		return kimiPollResult{Pending: true, SlowDown: true}, nil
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
		return kimiPollResult{Token: &kimiToken{
			AccessToken:  resp.AccessToken,
			RefreshToken: resp.RefreshToken,
			TokenType:    tokType,
			Scope:        resp.Scope,
			AccountID:    kimiAccountID(resp.AccessToken, resp.RefreshToken),
			DeviceID:     deviceID,
			Expired:      expired,
			Type:         "kimi",
			Domain:       "kimi.com",
			BaseURL:      kimiAPIBaseURL,
		}}, nil
	}
	return kimiPollResult{}, httpFailure(status)
}

func (a *app) exchangeDevin(ctx context.Context, s *flow, code, verifier string, releaseSlot func()) {
	reqBody, _ := json.Marshal(map[string]string{
		"code":          strings.TrimSpace(code),
		"code_verifier": strings.TrimSpace(verifier),
	})
	var resp struct {
		Token string `json:"token"`
	}
	status, err := a.device.doRequest(ctx, "POST", devinTokenURL, "application/json", nil, reqBody, &resp)
	if err != nil {
		releaseSlot()
		a.fail(s, "error", "Token exchange failed", err)
		return
	}
	if status != 200 {
		releaseSlot()
		a.fail(s, "error", "Token exchange failed", httpFailure(status))
		return
	}
	rawToken := strings.TrimSpace(resp.Token)
	if rawToken == "" {
		releaseSlot()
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
	if pStatus, pErr := a.device.doRequest(ctx, "GET", devinSelfURL, "", pHeaders, nil, &self); pErr != nil || pStatus != 200 {
		// Profile enrichment is best-effort, matching CPA's Devin auth record.
		self.UserName, self.UserID, self.OrgID = "", "", ""
	}
	releaseSlot()
	tok := devinToken{
		Type:         "devin",
		APIKey:       sessionToken,
		SessionToken: sessionToken,
		UserName:     strings.TrimSpace(self.UserName),
		UserID:       strings.TrimSpace(self.UserID),
		OrgID:        strings.TrimSpace(self.OrgID),
		BaseURL:      devinServerBaseURL,
		AuthKind:     "oauth",
	}
	a.commitWithAdopt(ctx, s, "devin", tok.UserID, tok.UserName, &tok)
}
