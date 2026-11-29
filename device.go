package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const clientID = "app_EMoamEEZ73f0CkXaXp7hrann"
const exchangeEndpoint = "https://auth.openai.com/oauth/token"

var errDevice = errors.New("device enrollment unavailable")

type Device struct {
	HTTP *http.Client
	Dir  string
}

func newDevice(dir string) *Device {
	return &Device{Dir: dir, HTTP: &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

var allowedUpstreamEndpoints = map[string]string{
	exchangeEndpoint: "OpenAI token service",
	claudeTokenURL:   "Anthropic token service",
	claudeProfileURL: "Anthropic profile service",
	kimiTokenURL:     "Kimi token service",
	devinTokenURL:    "Devin token service",
	devinSelfURL:     "Devin profile service",
}

func (d *Device) request(ctx context.Context, endpoint, content string, body []byte, out any) (int, error) {
	return d.doRequest(ctx, "POST", endpoint, content, nil, body, out)
}

func (d *Device) doRequest(ctx context.Context, method, endpoint, content string, headers map[string]string, body []byte, out any) (int, error) {
	serviceName, ok := allowedUpstreamEndpoints[endpoint]
	if !ok {
		return 0, errDevice
	}
	var reader io.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return 0, errDevice
	}
	if content != "" {
		req.Header.Set("Content-Type", content)
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	// Enforce redirect refusal even if a caller supplies a custom transport.
	client := *d.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client.Timeout = 20 * time.Second
	res, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return 0, diagnostic(safeReason(ctx.Err()))
		}
		return 0, diagnostic(serviceName + " could not be reached")
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, (1<<20)+1))
	if err != nil {
		return res.StatusCode, diagnostic("could not read token response")
	}
	if len(raw) > 1<<20 {
		return res.StatusCode, diagnostic("token response exceeded the size limit")
	}
	if res.StatusCode != http.StatusOK {
		if out != nil && len(raw) > 0 {
			_ = json.Unmarshal(raw, out)
		}
		return res.StatusCode, nil
	}
	if out != nil {
		if json.Unmarshal(raw, out) != nil {
			return res.StatusCode, diagnostic("token service returned invalid JSON")
		}
	}
	return res.StatusCode, nil
}

type nativeToken struct {
	Access      string `json:"access_token"`
	Refresh     string `json:"refresh_token"`
	ID          string `json:"id_token"`
	Account     string `json:"account_id"`
	Email       string `json:"email"`
	Plan        string `json:"plan_type"`
	Type        string `json:"type"`
	Expired     string `json:"expired"`
	LastRefresh string `json:"last_refresh"`
	Expires     int64  `json:"expires_in,omitempty"`
}

func (t *nativeToken) identity() error {
	parts := strings.Split(t.ID, ".")
	if len(parts) != 3 {
		return errDevice
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return errDevice
	}
	var c struct {
		Email string `json:"email"`
		Auth  struct {
			Account string `json:"chatgpt_account_id"`
			Plan    string `json:"chatgpt_plan_type"`
		} `json:"https://api.openai.com/auth"`
	}
	if json.Unmarshal(raw, &c) != nil || c.Email == "" || c.Auth.Account == "" || t.Access == "" || t.Refresh == "" || t.Expires <= 0 || t.Expires > 31536000 {
		return errDevice
	}
	t.Account = c.Auth.Account
	t.Email = c.Email
	t.Plan = c.Auth.Plan
	if t.Plan == "" {
		t.Plan = "free"
	}
	t.Type = "codex"
	t.LastRefresh = time.Now().UTC().Format(time.RFC3339)
	t.Expired = time.Now().Add(time.Duration(t.Expires) * time.Second).UTC().Format(time.RFC3339)
	t.Expires = 0
	return nil
}

type claudeToken struct {
	IDToken          string   `json:"id_token"`
	AccessToken      string   `json:"access_token"`
	RefreshToken     string   `json:"refresh_token"`
	LastRefresh      string   `json:"last_refresh"`
	Email            string   `json:"email"`
	AccountUUID      string   `json:"account_uuid,omitempty"`
	OrganizationUUID string   `json:"organization_uuid,omitempty"`
	OrganizationName string   `json:"organization_name,omitempty"`
	DeviceIDs        []string `json:"claude_device_ids,omitempty"`
	Type             string   `json:"type"`
	Expired          string   `json:"expired"`
}

type kimiToken struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	Scope        string `json:"scope,omitempty"`
	AccountID    string `json:"account_id,omitempty"`
	DeviceID     string `json:"device_id,omitempty"`
	Expired      string `json:"expired,omitempty"`
	Type         string `json:"type"`
	Domain       string `json:"domain,omitempty"`
	BaseURL      string `json:"base_url,omitempty"`
}

type devinToken struct {
	Type         string `json:"type"`
	APIKey       string `json:"api_key"`
	SessionToken string `json:"session_token"`
	UserName     string `json:"user_name,omitempty"`
	UserID       string `json:"user_id,omitempty"`
	OrgID        string `json:"org_id,omitempty"`
	BaseURL      string `json:"base_url,omitempty"`
	AuthKind     string `json:"auth_kind"`
}

type credentialIdentity struct {
	Provider    string `json:"provider"`
	Type        string `json:"type"`
	Account     string `json:"account_id"`
	AccountUUID string `json:"account_uuid"`
	DeviceID    string `json:"device_id"`
	UserID      string `json:"user_id"`
	UserName    string `json:"user_name"`
	Email       string `json:"email"`
	Label       string `json:"label"`
}

// CPA v8 runtime inventory, not a token verification result.
type enrollmentCredential struct {
	Name    string `json:"name"`
	ID      string `json:"id"`
	Source  string `json:"source"`
	Adopted bool   `json:"adopted"`
	credentialIdentity
	Claims struct {
		Account string `json:"chatgpt_account_id"`
		Auth    struct {
			Account string `json:"chatgpt_account_id"`
		} `json:"https://api.openai.com/auth"`
	} `json:"id_token"`
}

// Account IDs can identify a shared workspace, not an individual member.
func sameMember(account, email, otherAccount, otherEmail string) bool {
	return account != "" && account == otherAccount && strings.TrimSpace(email) != "" && strings.EqualFold(strings.TrimSpace(email), strings.TrimSpace(otherEmail))
}

func (c credentialIdentity) kind() string {
	if c.Type != "" {
		return c.Type
	}
	return c.Provider
}

func (c credentialIdentity) matchesProvider(provider string) bool {
	k := c.kind()
	if k == provider {
		return true
	}
	return provider == "codex" && k == ""
}

func (c enrollmentCredential) account() string {
	if c.Account != "" {
		return c.Account
	}
	if c.Claims.Account != "" {
		return c.Claims.Account
	}
	return c.Claims.Auth.Account
}

func sameCredential(provider, account, email string, c enrollmentCredential) bool {
	if !c.matchesProvider(provider) {
		return false
	}
	switch provider {
	case "claude":
		if account != "" && c.AccountUUID != "" {
			return account == c.AccountUUID && (email == "" || strings.EqualFold(strings.TrimSpace(email), strings.TrimSpace(c.Email)))
		}
		return strings.TrimSpace(email) != "" && strings.EqualFold(strings.TrimSpace(email), strings.TrimSpace(c.Email))
	case "kimi":
		// Match provider-verified Kimi account identity (JWT sub or refresh-token digest)
		// so changing client-generated device_id cannot bypass duplicate detection.
		return account != "" && (account == c.Account || account == c.DeviceID)
	case "devin":
		if account != "" && c.UserID != "" {
			return account == c.UserID
		}
		if name := strings.TrimSpace(email); name != "" {
			if strings.EqualFold(name, strings.TrimSpace(c.UserName)) {
				return true
			}
			// CPA v8 inventory exposes Devin credentials via label ("Devin (<user>)" or "Devin (<user> - <email>)").
			if strings.HasPrefix(c.Label, "Devin ("+name+")") || strings.HasPrefix(c.Label, "Devin ("+name+" - ") {
				return true
			}
		}
		return false
	default:
		return sameMember(account, email, c.account(), c.Email)
	}
}
func (d *Device) prepare() error {
	if d.Dir == "" {
		return errDevice
	}
	if err := os.MkdirAll(d.Dir, 0700); err != nil {
		return errDevice
	}
	info, err := os.Lstat(d.Dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errDevice
	}
	f, err := os.CreateTemp(d.Dir, ".probe-")
	if err != nil {
		return errDevice
	}
	name := f.Name()
	err = f.Sync()
	closeErr := f.Close()
	removeErr := os.Remove(name)
	if err != nil || closeErr != nil || removeErr != nil {
		return errDevice
	}
	return nil
}

// Never retry a write, even after restart. Pending files are recovery evidence, not a replay queue.
func (d *Device) persist(name string, t *nativeToken) error {
	return d.persistJSON(name, t)
}

func (d *Device) persistJSON(name string, payload any) (result error) {
	defer func() {
		if result != nil {
			result = diagnostic("local credential write or sync failed: " + safeReason(result))
		}
	}()
	if d.Dir == "" {
		return diagnostic("recovery directory is not configured")
	}
	if err := os.MkdirAll(d.Dir, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(d.Dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return diagnostic("recovery directory is not private or is not a directory")
	}
	f, err := os.OpenFile(filepath.Join(d.Dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	err = json.NewEncoder(f).Encode(payload)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	dir, err := os.Open(d.Dir)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return err
	}
	return nil
}
func (d *Device) checkPending(name, account, email string) error {
	return d.checkPendingFor("codex", name, account, email)
}

func (d *Device) checkPendingFor(provider, name, account, email string) error {
	entries, err := os.ReadDir(d.Dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return diagnostic("could not list pending credentials: " + safeReason(err))
	}
	for _, entry := range entries {
		if entry.Name() == name || strings.HasPrefix(entry.Name(), ".probe-") {
			continue
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return diagnostic("pending credential is a symbolic link; duplicate checking is unsafe")
		}
		if entry.IsDir() {
			return diagnostic("unexpected directory in pending credentials; duplicate checking is unsafe")
		}
		f, err := os.Open(filepath.Join(d.Dir, entry.Name()))
		if os.IsNotExist(err) {
			continue // A successful reconciliation may remove a pending file.
		}
		if err != nil {
			return diagnostic("could not read an existing pending credential: " + safeReason(err))
		}
		var id credentialIdentity
		err = json.NewDecoder(io.LimitReader(f, 1<<20)).Decode(&id)
		_ = f.Close()
		if err != nil {
			return diagnostic("an existing pending credential has unreadable or incomplete member identity; duplicate checking is unsafe")
		}
		cred := enrollmentCredential{credentialIdentity: id}
		recProvider := cred.kind()
		if recProvider == "" {
			recProvider = "codex"
		}
		if recProvider != provider {
			continue
		}
		if provider == "codex" && (cred.account() == "" || strings.TrimSpace(cred.Email) == "") {
			return diagnostic("an existing pending credential has unreadable or incomplete member identity; duplicate checking is unsafe")
		}
		if sameCredential(provider, account, email, cred) {
			return diagnostic("an earlier pending enrollment exists for this member; reset its original session or wait up to 10 minutes before retrying; local cleanup does not undo a CPA import")
		}
	}
	return nil
}
