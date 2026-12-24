package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

const (
	modeDeviceBrowser = "device-browser"
	modeDeviceHybrid  = "device-hybrid"
	modePKCEPaste     = "pkce-paste"
)

const (
	claudeClientID    = "9d1c250a-e61b-44d9-88ed-5944d1962f5e"
	claudeAuthBaseURL = "https://claude.ai/oauth/authorize"
	claudeRedirectURI = "https://platform.claude.com/oauth/code/callback"
	claudeTokenURL    = "https://platform.claude.com/v1/oauth/token"
	claudeProfileURL  = "https://api.anthropic.com/api/oauth/profile"
	claudeScope       = "org:create_api_key user:profile user:inference user:sessions:claude_code user:mcp_servers user:file_upload"

	kimiClientID   = "17e5f671-d194-4dfb-9706-5516cb48c098"
	kimiTokenURL   = "https://auth.kimi.com/api/oauth/token"
	kimiAPIBaseURL = "https://api.kimi.com/coding"

	devinAppBaseURL    = "https://app.devin.ai"
	devinTokenURL      = "https://api.devin.ai/auth/cli/token"
	devinSelfURL       = "https://api.devin.ai/v3/self"
	devinServerBaseURL = "https://server.codeium.com"
	devinTokenPrefix   = "devin-session-token$"
)

type providerSpec struct {
	ID          string
	Name        string
	Vendor      string
	LegalVendor string
	Mode        string
	Summary     string
	CookieName  string
	ConnectSrc  string
	Destination string
	RevokeHint  string
	FilePrefix  string
	ApproveStep string
	PasteHint   string
}

var providerOrder = []string{"codex", "claude", "kimi", "devin"}

var providers = map[string]providerSpec{
	"codex": {
		ID:          "codex",
		Name:        "Codex",
		Vendor:      "OpenAI",
		LegalVendor: "OpenAI",
		Mode:        modeDeviceBrowser,
		Summary:     "Sign in with a device code on OpenAI’s website.",
		CookieName:  "__Host-enroll",
		ConnectSrc:  "'self' https://auth.openai.com",
		Destination: "https://auth.openai.com/codex/device",
		RevokeHint:  "Manage connected access in your OpenAI account",
		FilePrefix:  "codex-device",
		ApproveStep: "2. Approve at OpenAI",
	},
	"claude": {
		ID:          "claude",
		Name:        "Claude Code",
		Vendor:      "Anthropic",
		LegalVendor: "Anthropic",
		Mode:        modePKCEPaste,
		Summary:     "Sign in on claude.ai and paste the confirmation code.",
		CookieName:  "__Host-enroll-claude",
		ConnectSrc:  "'self'",
		Destination: "https://claude.ai/oauth/authorize",
		RevokeHint:  "Manage connected access in your Anthropic / Claude account",
		FilePrefix:  "claude-enroll",
		ApproveStep: "2. Approve at Anthropic",
		PasteHint:   "After selecting Authorize on claude.ai, Anthropic displays a confirmation code. Copy all of it (including the # part if shown), not the webpage URL.",
	},
	"kimi": {
		ID:          "kimi",
		Name:        "Kimi Code",
		Vendor:      "Kimi",
		LegalVendor: "Moonshot AI",
		Mode:        modeDeviceHybrid,
		Summary:     "Sign in with a device code on Kimi’s website.",
		CookieName:  "__Host-enroll-kimi",
		ConnectSrc:  "'self' https://auth.kimi.com",
		Destination: "https://auth.kimi.com",
		RevokeHint:  "Manage connected sessions in your Kimi account",
		FilePrefix:  "kimi-enroll",
		ApproveStep: "2. Approve at Kimi",
	},
	"devin": {
		ID:          "devin",
		Name:        "Devin",
		Vendor:      "Devin",
		LegalVendor: "Devin",
		Mode:        modePKCEPaste,
		Summary:     "Sign in on app.devin.ai and paste the confirmation code.",
		CookieName:  "__Host-enroll-devin",
		ConnectSrc:  "'self'",
		Destination: "https://app.devin.ai/auth/cli/continue",
		RevokeHint:  "Manage connected sessions in your Devin account settings",
		FilePrefix:  "devin-enroll",
		ApproveStep: "2. Approve at Devin",
		PasteHint:   "After approving CLI access on app.devin.ai, Devin displays a one-time code. Copy that code only, not the webpage URL.",
	},
}

func providerByID(id string) (providerSpec, bool) {
	p, ok := providers[id]
	return p, ok
}

func providerOrDefault(id string) providerSpec {
	if p, ok := providers[id]; ok {
		return p
	}
	return providers["codex"]
}

// parseAPIRoute maps /<provider>/<action> to (provider, "/<action>") and keeps
// legacy bare /<action> routes mapped to codex.
func parseAPIRoute(path string) (providerSpec, string, bool) {
	trimmed := strings.TrimPrefix(path, "/")
	if trimmed == "" || strings.Contains(trimmed, "..") {
		return providerSpec{}, "", false
	}
	if i := strings.IndexByte(trimmed, '/'); i >= 0 {
		prefix := trimmed[:i]
		rest := trimmed[i:]
		if p, ok := providers[prefix]; ok && rest != "/" && !strings.Contains(rest[1:], "/") {
			return p, rest, true
		}
		return providerSpec{}, "", false
	}
	return providers["codex"], "/" + trimmed, true
}

func newPKCE() (verifier, challenge, state string) {
	var vb [32]byte
	if _, err := rand.Read(vb[:]); err != nil {
		panic("random source unavailable")
	}
	verifier = base64.RawURLEncoding.EncodeToString(vb[:])
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	var sb [32]byte
	if _, err := rand.Read(sb[:]); err != nil {
		panic("random source unavailable")
	}
	state = hex.EncodeToString(sb[:])
	return verifier, challenge, state
}

func claudeAuthURL(challenge, state string) string {
	params := url.Values{
		"code":                  {"true"},
		"client_id":             {claudeClientID},
		"response_type":         {"code"},
		"redirect_uri":          {claudeRedirectURI},
		"scope":                 {claudeScope},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {state},
	}
	return claudeAuthBaseURL + "?" + params.Encode()
}

func devinAuthURL(challenge, state string) string {
	parts := []string{
		"state=" + url.QueryEscape(state),
		"prompt=select_account",
		"code_challenge=" + url.QueryEscape(challenge),
		"code_challenge_method=S256",
		"cli_pkce_marker=1",
	}
	return devinAppBaseURL + "/auth/cli/continue?" + strings.Join(parts, "&")
}

// parseClaudeCode accepts either "<code>#<state>" (as shown on platform.claude.com/oauth/code/callback)
// or a bare "<code>". When a state fragment is present it must match expectedState.
func parseClaudeCode(raw, expectedState string) (code, state string, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 4096 {
		return "", "", false
	}
	if i := strings.IndexByte(s, '#'); i >= 0 {
		code = strings.TrimSpace(s[:i])
		state = strings.TrimSpace(s[i+1:])
		if code == "" || state == "" || state != expectedState {
			return "", "", false
		}
		return code, state, true
	}
	return s, expectedState, true
}

func validKimiVerificationURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.User != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "auth.kimi.com" || host == "kimi.com" || host == "www.kimi.com"
}

func displayOriginPath(raw, fallback string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fallback
	}
	if u.Path == "" || u.Path == "/" {
		return u.Scheme + "://" + u.Host
	}
	return u.Scheme + "://" + u.Host + u.Path
}

func validateHostPort(host string, forbidPort int) error {
	if host == "" || strings.HasSuffix(host, ":") {
		return diagnostic("invalid host or port")
	}
	hostname := host
	portStr := ""
	if h, p, err := net.SplitHostPort(host); err == nil {
		hostname, portStr = h, p
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != p || (forbidPort > 0 && n == forbidPort) {
			return diagnostic("invalid or noncanonical port")
		}
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		hostname = host[1 : len(host)-1]
	} else if strings.Contains(host, ":") {
		return diagnostic("invalid host or port")
	}
	if hostname == "" {
		return diagnostic("empty hostname")
	}
	if addr, err := netip.ParseAddr(hostname); err == nil {
		if addr.Zone() != "" || addr.String() != hostname {
			return diagnostic("noncanonical IP address")
		}
		if addr.Is6() && portStr == "" && (!strings.HasPrefix(host, "[") || !strings.HasSuffix(host, "]")) {
			return diagnostic("invalid IPv6 host")
		}
	} else {
		// Reject shorthand/numeric IPv4 forms (e.g. 127.1, 0177.0.0.1, 2130706433)
		// that browsers canonicalize differently from Go's url.Parse.
		trimmed := strings.TrimSuffix(hostname, ".")
		lastLabel := trimmed
		if dot := strings.LastIndexByte(trimmed, '.'); dot >= 0 {
			lastLabel = trimmed[dot+1:]
		}
		if isNumericLabel(lastLabel) {
			return diagnostic("noncanonical numeric IP host")
		}
	}
	return nil
}

func isNumericLabel(s string) bool {
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		if len(s) == 2 {
			return false
		}
		for i := 2; i < len(s); i++ {
			c := s[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
		return true
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func validatePublicOrigin(raw string) error {
	if strings.ContainsAny(raw, "?#") {
		return diagnostic("public_origin must be an exact HTTPS origin without trailing slash")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.String() != raw {
		return diagnostic("public_origin must be an exact HTTPS origin without trailing slash")
	}
	if strings.ToLower(u.Host) != u.Host {
		return diagnostic("public_origin must be a canonical lowercase HTTPS origin without default port")
	}
	if validateHostPort(u.Host, 443) != nil {
		return diagnostic("public_origin must have a valid canonical hostname and port")
	}
	return nil
}

func validateCPAURL(raw string) error {
	if strings.ContainsAny(raw, "?#") {
		return diagnostic("cpa_url must be a private management origin")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return diagnostic("cpa_url must be a private management origin")
	}
	if validateHostPort(u.Host, 0) != nil {
		return diagnostic("cpa_url must have a valid hostname and port")
	}
	return nil
}
