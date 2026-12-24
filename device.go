package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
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
	status, _, err := d.doRequest(ctx, "POST", endpoint, content, nil, body, out)
	return status, err
}

func parseRetryAfter(h http.Header, now time.Time) int {
	raw := strings.TrimSpace(h.Get("Retry-After"))
	if raw == "" {
		return 0
	}
	const maxRetryAfter = 86400
	if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
		if secs > maxRetryAfter {
			return maxRetryAfter
		}
		return secs
	}
	if at, err := http.ParseTime(raw); err == nil {
		if secs := int(at.Sub(now).Seconds() + 0.999); secs > 0 {
			if secs > maxRetryAfter {
				return maxRetryAfter
			}
			return secs
		}
	}
	return 0
}

func (d *Device) doRequest(ctx context.Context, method, endpoint, content string, headers map[string]string, body []byte, out any) (int, http.Header, error) {
	serviceName, ok := allowedUpstreamEndpoints[endpoint]
	if !ok || d == nil || d.HTTP == nil {
		return 0, nil, errDevice
	}
	var reader io.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return 0, nil, errDevice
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
			return 0, nil, diagnostic(safeReason(ctx.Err()))
		}
		return 0, nil, diagnostic(serviceName + " could not be reached")
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, (1<<20)+1))
	if err != nil {
		return res.StatusCode, res.Header, diagnostic("could not read token response")
	}
	if len(raw) > 1<<20 {
		return res.StatusCode, res.Header, diagnostic("token response exceeded the size limit")
	}
	if res.StatusCode != http.StatusOK {
		if out != nil && len(raw) > 0 {
			_ = json.Unmarshal(raw, out)
		}
		return res.StatusCode, res.Header, nil
	}
	if out != nil {
		if json.Unmarshal(raw, out) != nil {
			return res.StatusCode, res.Header, diagnostic("token service returned invalid JSON")
		}
	}
	return res.StatusCode, res.Header, nil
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
	Note             string   `json:"note,omitempty"`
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
	Note         string `json:"note,omitempty"`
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
	Note         string `json:"note,omitempty"`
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
	Note        string `json:"note"`
}

const enrollmentTagPrefix = "cpa-enroll:v1:"

// enrollmentTag produces a deterministic, privacy-preserving marker stored in
// CPA's inventory-visible "note" field so duplicate detection and adoption
// checks remain accurate when CPA v8 omits provider-specific ID fields.
// Case is preserved so case-sensitive opaque provider IDs cannot collide.
func enrollmentTag(provider, identity string) string {
	id := strings.TrimSpace(identity)
	if provider == "" || id == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(provider + "\x00" + id))
	return enrollmentTagPrefix + hex.EncodeToString(sum[:16])
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// extractEnrollmentTag returns the complete validated cpa-enroll:v1:<32-hex> tag
// from note, or "" if absent or malformed.
func extractEnrollmentTag(note string) string {
	idx := strings.Index(note, enrollmentTagPrefix)
	if idx < 0 {
		return ""
	}
	start := idx + len(enrollmentTagPrefix)
	if len(note) < start+32 {
		return ""
	}
	hexPart := note[start : start+32]
	if !isLowerHex(hexPart) {
		return ""
	}
	if len(note) > start+32 && isLowerHex(note[start+32:start+33]) {
		return ""
	}
	return enrollmentTagPrefix + hexPart
}

// CPA v8 runtime inventory, not a token verification result.
type enrollmentCredential struct {
	Name    string `json:"name"`
	ID      string `json:"id"`
	Path    string `json:"path"`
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
	k := strings.ToLower(strings.TrimSpace(c.kind()))
	if k == provider {
		return true
	}
	if provider == "kimi" && k == "kimi.com" {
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

func nonGenericLabel(provider, label string) string {
	l := strings.TrimSpace(label)
	if l == "" || strings.EqualFold(l, provider) {
		return ""
	}
	return l
}

func hasInventoryIdentity(provider string, c enrollmentCredential) bool {
	switch provider {
	case "codex":
		return c.account() != "" && strings.TrimSpace(c.Email) != ""
	case "claude":
		return extractEnrollmentTag(c.Note) != "" || c.AccountUUID != "" || strings.TrimSpace(c.Email) != "" || nonGenericLabel("claude", c.Label) != ""
	case "kimi":
		return extractEnrollmentTag(c.Note) != "" || strings.HasPrefix(c.Account, "kimi-sub-")
	case "devin":
		return extractEnrollmentTag(c.Note) != "" || c.UserID != "" || strings.TrimSpace(c.UserName) != "" || nonGenericLabel("devin", c.Label) != ""
	default:
		return true
	}
}

func comparableInventoryIdentity(provider, account, email, tag string, c enrollmentCredential) bool {
	if !c.matchesProvider(provider) {
		return true
	}
	if tag != "" && extractEnrollmentTag(c.Note) != "" {
		return true
	}
	switch provider {
	case "codex":
		return c.account() != "" && strings.TrimSpace(c.Email) != ""
	case "claude":
		if account != "" && c.AccountUUID != "" {
			return true
		}
		return strings.TrimSpace(email) != "" && (strings.TrimSpace(c.Email) != "" || nonGenericLabel("claude", c.Label) != "")
	case "kimi":
		return strings.HasPrefix(account, "kimi-sub-") && strings.HasPrefix(c.Account, "kimi-sub-")
	case "devin":
		if account != "" && c.UserID != "" {
			return true
		}
		if strings.TrimSpace(email) != "" && strings.TrimSpace(c.UserName) != "" {
			return true
		}
		// Untagged label-only Devin records may store an email rather than user_name;
		// only treat them as comparable when they positively match this username.
		return sameCredential("devin", account, email, tag, c)
	default:
		return true
	}
}

func sameCredential(provider, account, email, tag string, c enrollmentCredential) bool {
	if !c.matchesProvider(provider) {
		return false
	}
	// When both records carry validated enrollment tags, the tag is authoritative.
	if noteTag := extractEnrollmentTag(c.Note); tag != "" && noteTag != "" {
		return noteTag == tag
	}
	switch provider {
	case "claude":
		if account != "" && c.AccountUUID != "" {
			return account == c.AccountUUID
		}
		if e := strings.TrimSpace(email); e != "" {
			if strings.EqualFold(e, strings.TrimSpace(c.Email)) {
				return true
			}
			if lbl := nonGenericLabel("claude", c.Label); lbl != "" && strings.EqualFold(e, lbl) {
				return true
			}
		}
		return false
	case "kimi":
		return strings.HasPrefix(account, "kimi-sub-") && account == c.Account
	case "devin":
		if account != "" && c.UserID != "" {
			return account == c.UserID
		}
		if name := strings.TrimSpace(email); name != "" {
			if strings.EqualFold(name, strings.TrimSpace(c.UserName)) {
				return true
			}
			if lbl := nonGenericLabel("devin", c.Label); lbl != "" {
				if strings.EqualFold(name, lbl) || strings.HasPrefix(lbl, "Devin ("+name+")") || strings.HasPrefix(lbl, "Devin ("+name+" - ") {
					return true
				}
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
	return d.checkPendingFor("codex", name, account, email, "")
}

func (d *Device) checkPendingFor(provider, name, account, email, tag string) error {
	entries, err := os.ReadDir(d.Dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return diagnostic("could not list pending credentials: " + safeReason(err))
	}
	wantPrefix := providerOrDefault(provider).FilePrefix + "-"
	now := time.Now()
	for _, entry := range entries {
		en := entry.Name()
		if en == name || strings.HasPrefix(en, ".probe-") || uploadedCredentialName(en) {
			continue
		}
		if pfx, ok := pendingPrefix(en); ok {
			if pfx != wantPrefix {
				continue
			}
		} else if provider != "codex" {
			continue
		}
		fullPath := filepath.Join(d.Dir, en)
		info, err := os.Lstat(fullPath)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return diagnostic("could not inspect an existing pending credential: " + safeReason(err))
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return diagnostic("pending credential is a symbolic link; duplicate checking is unsafe")
		}
		if info.IsDir() {
			return diagnostic("unexpected directory in pending credentials; duplicate checking is unsafe")
		}
		if !info.Mode().IsRegular() {
			return diagnostic("unexpected non-regular file in pending credentials; duplicate checking is unsafe")
		}
		// Legacy .json pending files are never auto-deleted (for storage-overlap
		// safety), so stop blocking on them once their 10-minute pending window passes.
		if strings.HasSuffix(en, ".json") && !now.Before(info.ModTime().Add(pendingTTL)) {
			continue
		}
		f, err := os.Open(fullPath)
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
		if !cred.matchesProvider(provider) {
			continue
		}
		if provider == "codex" && (cred.account() == "" || strings.TrimSpace(cred.Email) == "") {
			return diagnostic("an existing pending credential has unreadable or incomplete member identity; duplicate checking is unsafe")
		}
		if !comparableInventoryIdentity(provider, account, email, tag, cred) {
			return diagnostic("an existing pending credential has unreadable or incomplete member identity; duplicate checking is unsafe")
		}
		if sameCredential(provider, account, email, tag, cred) {
			return diagnostic("an earlier pending enrollment exists for this member; reset its original session or wait up to 10 minutes before retrying; local cleanup does not undo a CPA import")
		}
	}
	return nil
}
