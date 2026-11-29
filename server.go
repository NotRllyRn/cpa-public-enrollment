package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"
)

func nonce() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("random source unavailable")
	}
	return hex.EncodeToString(b[:])
}

const sessionGrace = 5 * time.Minute

// Retention never extends authorization. In-flight saves keep their identity
// until they publish a result; terminal results then remain visible for 5 minutes.
func (s *flow) retainedUntil() time.Time {
	if !s.Finished.IsZero() {
		return s.Finished.Add(sessionGrace)
	}
	return s.Expires.Add(sessionGrace)
}
func (s *flow) expire(now time.Time) {
	if !now.Before(s.Expires) && (s.Status == "idle" || s.Status == "creating" || s.Status == "waiting") {
		s.Status = "expired"
		s.ID, s.Code, s.Lease, s.AuthURL, s.Verifier, s.State, s.DeviceID = "", "", "", "", "", "", ""
	}
}
func (a *app) pruneSessions(now time.Time) {
	for id, s := range a.sessions {
		active := s.Status == "creating" || s.Status == "waiting"
		s.expire(now)
		if active && s.Status == "expired" {
			a.notify(s, "enrollment")
		}
		if s.Status != "saving" && s.Status != "verifying" && !now.Before(s.retainedUntil()) {
			delete(a.sessions, id)
		}
	}
}
func (a *app) newSession(w http.ResponseWriter, now time.Time, p providerSpec) *flow {
	id := nonce()
	s := &flow{Provider: p.ID, Owner: pendingOwner(id), CSRF: nonce(), Status: "idle", Expires: now.Add(15 * time.Minute)}
	a.sessions[id] = s
	// Server-owned retention lets a surviving cookie explain lost state after
	// expiry or replacement instead of silently starting another enrollment.
	http.SetCookie(w, &http.Cookie{Name: p.CookieName, Value: id, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	return s
}
func sessionError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": message}})
}

const lostSessionMessage = "Your sign-in session is unavailable. Reset to clear its local pending credentials and review access. This does not revoke access or undo a CPA import."

type flow struct {
	Provider    string    `json:"provider,omitempty"`
	Email       string    `json:"-"`
	Reported    bool      `json:"-"`
	Owner       string    `json:"-"`
	Verifier    string    `json:"-"`
	State       string    `json:"-"`
	DeviceID    string    `json:"-"`
	CSRF        string    `json:"csrf"`
	Status      string    `json:"status"`
	Message     string    `json:"message,omitempty"`
	ID          string    `json:"device_auth_id,omitempty"`
	Code        string    `json:"user_code,omitempty"`
	AuthURL     string    `json:"auth_url,omitempty"`
	Destination string    `json:"destination,omitempty"`
	Lease       string    `json:"lease,omitempty"`
	Until       time.Time `json:"until"`
	PollUntil   time.Time `json:"poll_until"`
	Expires     time.Time `json:"expires"`
	Interval    int       `json:"interval"`
	Finished    time.Time `json:"-"`
}

func (s *flow) pollDeadline() time.Time {
	if s.PollUntil.IsZero() {
		return s.Until
	}
	return s.PollUntil
}

type app struct {
	lastClientReport time.Time
	webhook          *webhook
	closing          bool
	mu               sync.Mutex
	sessions         map[string]*flow
	origin           string
	operatorName     string
	device           *Device
	management       *Management
	adopt            sync.Mutex
	wg               sync.WaitGroup
	saveDone         <-chan struct{}
}

func setSecurityHeaders(w http.ResponseWriter, connectSrc string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src "+connectSrc+"; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
}

func (a *app) serveStatic(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, landingPage(a.operatorName))
		return
	case "/enroll.css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		io.WriteString(w, stylesheet)
		return
	case "/app.js":
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		io.WriteString(w, script)
		return
	}
	trimmed := strings.TrimPrefix(r.URL.Path, "/")
	if p, ok := providerByID(trimmed); ok {
		http.Redirect(w, r, "/"+p.ID+"/", http.StatusFound)
		return
	}
	if strings.HasSuffix(trimmed, "/") {
		if p, ok := providerByID(strings.TrimSuffix(trimmed, "/")); ok {
			setSecurityHeaders(w, p.ConnectSrc)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, providerPage(p, a.operatorName))
			return
		}
	}
	sessionError(w, 404, "not_found", "Unknown page.")
}

// launchSave starts a bounded save goroutine. Caller holds a.mu and a.adopt.
func (a *app) launchSave(s *flow, fn func(context.Context)) {
	s.Status = "saving"
	s.ID, s.Code, s.Lease, s.AuthURL, s.Verifier, s.State, s.DeviceID = "", "", "", "", "", "", ""
	s.PollUntil = time.Time{}
	a.wg.Add(1)
	done := make(chan struct{})
	a.saveDone = done
	go func() {
		defer a.wg.Done()
		defer close(done)
		a.runSave(fn)
	}()
}

// handleKimiPoll performs one server-side Kimi device-token check under a.adopt
// and a.wg/saveDone so issued tokens are never dropped and shutdown waits cleanly.
// Caller holds a.mu; this function always releases a.mu before returning.
func (a *app) handleKimiPoll(w http.ResponseWriter, r *http.Request, s *flow, now time.Time) {
	if !a.adopt.TryLock() {
		a.mu.Unlock()
		sessionError(w, 503, "save_busy", "Another save is in progress. Retrying approval delivery shortly.")
		return
	}
	lease := nonce()
	deviceCode := s.ID
	deviceID := s.DeviceID
	s.Lease = lease
	s.Until = now.Add(time.Duration(s.Interval) * time.Second)
	s.PollUntil = now.Add(20 * time.Second)
	a.wg.Add(1)
	done := make(chan struct{})
	a.saveDone = done
	a.mu.Unlock()

	pollCtx, cancel := context.WithTimeout(r.Context(), 7*time.Second)
	res, err := a.device.pollKimiOnce(pollCtx, deviceCode, deviceID)
	cancel()

	a.mu.Lock()
	release := func() {
		a.adopt.Unlock()
		close(done)
		a.wg.Done()
	}
	if s.Status != "waiting" || s.Lease != lease {
		out := *s
		out.Lease = ""
		a.mu.Unlock()
		release()
		respond(w, out)
		return
	}
	after := time.Now()
	if err != nil {
		s.Status = "error"
		s.Message = "Checking Kimi device approval failed: " + safeReason(err) + "."
		s.Finished = after
		s.ID, s.Code, s.Lease, s.DeviceID, s.AuthURL = "", "", "", "", ""
		s.PollUntil = time.Time{}
		a.notify(s, "enrollment")
		out := *s
		out.Lease = ""
		a.mu.Unlock()
		release()
		respond(w, out)
		return
	}
	if res.Expired {
		s.Status = "expired"
		s.ID, s.Code, s.Lease, s.DeviceID, s.AuthURL = "", "", "", "", ""
		s.PollUntil = time.Time{}
		a.notify(s, "enrollment")
		out := *s
		out.Lease = ""
		a.mu.Unlock()
		release()
		respond(w, out)
		return
	}
	if res.Pending {
		if res.SlowDown {
			s.Interval += 5
		}
		s.Until = after.Add(time.Duration(s.Interval) * time.Second)
		s.Lease = ""
		s.PollUntil = time.Time{}
		out := *s
		out.Lease = ""
		a.mu.Unlock()
		release()
		respond(w, out)
		return
	}
	if res.Token != nil {
		s.Status = "saving"
		s.ID, s.Code, s.Lease, s.DeviceID, s.AuthURL = "", "", "", "", ""
		s.PollUntil = time.Time{}
		tok := res.Token
		go func() {
			defer a.wg.Done()
			defer close(done)
			a.runSave(func(ctx context.Context) { a.commitCredential(ctx, s, "kimi", tok.DeviceID, "", tok) })
		}()
		out := *s
		out.Lease = ""
		a.mu.Unlock()
		respond(w, out)
		return
	}
	s.Lease = ""
	s.PollUntil = time.Time{}
	out := *s
	a.mu.Unlock()
	release()
	respond(w, out)
}

func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w, "'self'")
	a.mu.Lock()
	closing := a.closing
	a.mu.Unlock()
	if closing {
		sessionError(w, 503, "service_updating", "Service is updating. Check sign-in status shortly; do not start another sign-in while saving.")
		return
	}
	if r.Method == "GET" {
		a.serveStatic(w, r)
		return
	}
	if r.Method != "POST" || r.Header.Get("Origin") != a.origin {
		sessionError(w, 403, "forbidden", "Request origin is not allowed.")
		return
	}
	p, action, ok := parseAPIRoute(r.URL.Path)
	if !ok {
		sessionError(w, 404, "not_found", "Unknown sign-in endpoint.")
		return
	}
	setSecurityHeaders(w, p.ConnectSrc)
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if media != "application/json" {
		sessionError(w, 415, "invalid_request", "JSON required.")
		return
	}
	var in struct {
		CSRF, Lease, ID, Code, AuthorizationCode, Verifier string
		VerificationURL, DeviceID                          string
		Interval                                           int
		Stage                                              string
		Consent                                            bool
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF {
		sessionError(w, 400, "invalid_request", "Invalid request.")
		return
	}
	if in.Interval < 0 || int64(in.Interval) > int64((1<<63-1)/time.Second) {
		sessionError(w, 400, "invalid_request", "Invalid sign-in check interval.")
		return
	}
	a.mu.Lock()
	if a.closing {
		a.mu.Unlock()
		sessionError(w, 503, "service_updating", "Service is updating. Check sign-in status shortly; do not start another sign-in while saving.")
		return
	}
	now := time.Now()
	a.pruneSessions(now)
	cookie, _ := r.Cookie(p.CookieName)
	var s *flow
	if cookie != nil {
		if existing := a.sessions[cookie.Value]; existing != nil && (existing.Provider == "" || existing.Provider == p.ID) {
			s = existing
		}
	}
	if action == "/restart" {
		// Missing state cannot validate the old CSRF. Exact Origin + JSON still
		// protect this explicit recovery action; it never imports credentials.
		if s != nil {
			if in.CSRF != s.CSRF {
				a.mu.Unlock()
				sessionError(w, 409, "session_changed", "Another tab changed the sign-in session. Checking its current status.")
				return
			}
			if s.Status != "expired" && s.Status != "error" && s.Status != "operator-review" && s.Status != "duplicate" {
				a.mu.Unlock()
				sessionError(w, 409, "session_active", "This sign-in cannot be reset. Check its status; contact the operator if review is needed.")
				return
			}
		}
		if s == nil && len(a.sessions) >= 2048 {
			a.mu.Unlock()
			sessionError(w, 503, "busy", "Service is busy. Try again shortly.")
			return
		}
		// Never wait for adoption while holding mu: save publishes under mu.
		if !a.adopt.TryLock() {
			a.mu.Unlock()
			sessionError(w, 409, "save_busy", "A save is still running. Check status before resetting.")
			return
		}
		owner := ""
		if cookie != nil {
			owner = pendingOwner(cookie.Value)
		}
		var err error
		if owner != "" {
			err = a.device.cleanupPendingPrefix(now, owner, p.FilePrefix)
		}
		a.adopt.Unlock()
		if err != nil {
			a.mu.Unlock()
			sessionError(w, 500, "cleanup_failed", "Could not clear local pending credentials. Ask the operator to check storage before retrying.")
			return
		}
		if cookie != nil {
			delete(a.sessions, cookie.Value)
		}
		s = a.newSession(w, now, p)
	} else if action == "/session" {
		if s == nil {
			if cookie != nil {
				a.mu.Unlock()
				sessionError(w, 409, "session_lost", lostSessionMessage)
				return
			}
			if len(a.sessions) >= 2048 {
				a.mu.Unlock()
				sessionError(w, 503, "busy", "Service is busy. Try again shortly.")
				return
			}
			s = a.newSession(w, now, p)
		}
	} else {
		if s == nil {
			a.mu.Unlock()
			sessionError(w, 409, "session_lost", lostSessionMessage)
			return
		}
		if in.CSRF != s.CSRF {
			a.mu.Unlock()
			sessionError(w, 409, "session_changed", "Another tab changed the sign-in session. Checking its current status.")
			return
		}
		if !now.Before(s.Expires) && (action == "/start" || action == "/created" || action == "/poll" || action == "/approved") {
			a.mu.Unlock()
			sessionError(w, 409, "session_expired", "The sign-in authorization window has ended. Check its status before starting again.")
			return
		}
		switch action {
		case "/start":
			if !in.Consent {
				a.mu.Unlock()
				sessionError(w, 400, "consent_required", "Consent required.")
				return
			}
			if p.Mode == modePKCEPaste {
				if s.Status == "idle" {
					verifier, challenge, state := newPKCE()
					s.Verifier = verifier
					s.State = state
					if p.ID == "claude" {
						s.AuthURL = claudeAuthURL(challenge, state)
					} else {
						s.AuthURL = devinAuthURL(challenge, state)
					}
					s.Destination = p.Destination
					s.Status = "waiting"
				} else {
					out := *s
					out.Lease = ""
					a.mu.Unlock()
					respond(w, out)
					return
				}
			} else if s.Status == "idle" || (s.Status == "creating" && now.After(s.Until)) {
				s.Status = "creating"
				s.Lease = nonce()
				s.Until = now.Add(45 * time.Second)
			} else {
				status := s.Status
				a.mu.Unlock()
				respond(w, map[string]any{"status": status})
				return
			}
		case "/created":
			if p.Mode == modePKCEPaste {
				a.mu.Unlock()
				sessionError(w, 409, "stale_reservation", "This provider does not use device-code creation.")
				return
			}
			if s.Status == "waiting" && in.ID == s.ID && in.Code == s.Code {
				out := *s
				out.Lease = ""
				a.mu.Unlock()
				respond(w, out)
				return
			}
			if s.Status != "creating" || in.Lease != s.Lease || now.After(s.Until) || in.ID == "" || in.Code == "" || len(in.ID) > 1024 || len(in.Code) > 128 {
				a.mu.Unlock()
				sessionError(w, 409, "stale_reservation", "Another tab or an expired reservation changed this sign-in. Check its status.")
				return
			}
			if p.Mode == modeDeviceHybrid {
				if len(in.DeviceID) < 8 || len(in.DeviceID) > 128 {
					a.mu.Unlock()
					sessionError(w, 400, "invalid_request", "Invalid device identifier.")
					return
				}
				dest := strings.TrimSpace(in.VerificationURL)
				if dest != "" && !validKimiVerificationURL(dest) {
					a.mu.Unlock()
					sessionError(w, 400, "invalid_request", "Invalid verification URL.")
					return
				}
				s.DeviceID = in.DeviceID
				if dest != "" {
					s.AuthURL = dest
					s.Destination = dest
				} else {
					s.Destination = p.Destination
				}
			}
			s.ID = in.ID
			s.Code = in.Code
			s.Status = "waiting"
			s.Lease = ""
			s.Interval = in.Interval
			if s.Interval < 3 {
				s.Interval = 3
			}
			if p.Mode == modeDeviceHybrid && s.Interval < 5 {
				s.Interval = 5
			}
			s.Until = now.Add(time.Duration(s.Interval) * time.Second)
		case "/poll":
			if p.Mode == modePKCEPaste {
				out := *s
				out.Lease = ""
				a.mu.Unlock()
				respond(w, out)
				return
			}
			if s.Status != "waiting" || now.Before(s.Until) || s.Lease != "" {
				if s.Status == "waiting" && s.Lease != "" && now.After(s.PollUntil) {
					s.Status = "error"
					s.Message = "The last sign-in check could not be confirmed. Reset before trying again."
					s.Finished = now
					s.ID, s.Code, s.Lease, s.DeviceID = "", "", "", ""
					s.PollUntil = time.Time{}
				}
				out := *s
				out.Lease = ""
				a.mu.Unlock()
				respond(w, out)
				return
			}
			if p.Mode == modeDeviceHybrid {
				a.handleKimiPoll(w, r, s, now)
				return
			}
			s.Lease = nonce()
			s.Until = now.Add(time.Duration(s.Interval) * time.Second)
			s.PollUntil = now.Add(20 * time.Second)
		case "/pending":
			if s.Status != "waiting" || s.Lease == "" || in.Lease != s.Lease || now.After(s.PollUntil) {
				a.mu.Unlock()
				sessionError(w, 409, "stale_approval", "This sign-in check is no longer current.")
				return
			}
			if in.Interval > s.Interval {
				s.Interval = in.Interval
			}
			s.Until = now.Add(time.Duration(s.Interval) * time.Second)
			s.Lease = ""
			s.PollUntil = time.Time{}
		case "/approved":
			if s.Status == "saving" || s.Status == "verifying" || s.Status == "complete" || s.Status == "operator-review" || s.Status == "duplicate" {
				out := *s
				out.Lease = ""
				a.mu.Unlock()
				respond(w, out)
				return
			}
			if p.Mode == modePKCEPaste {
				if s.Status != "waiting" || s.Verifier == "" || s.State == "" || strings.TrimSpace(in.AuthorizationCode) == "" {
					a.mu.Unlock()
					sessionError(w, 409, "stale_approval", "This approval is no longer current. Check sign-in status before taking further action.")
					return
				}
				rawCode := strings.TrimSpace(in.AuthorizationCode)
				code, state := rawCode, s.State
				if p.ID == "claude" {
					var valid bool
					code, state, valid = parseClaudeCode(rawCode, s.State)
					if !valid {
						a.mu.Unlock()
						sessionError(w, 400, "invalid_code", "The pasted code is invalid or does not match this sign-in session.")
						return
					}
				} else if len(code) > 4096 {
					a.mu.Unlock()
					sessionError(w, 400, "invalid_code", "The pasted code is invalid.")
					return
				}
				if !a.adopt.TryLock() {
					a.mu.Unlock()
					sessionError(w, 503, "save_busy", "Another save is in progress. Retrying approval delivery shortly.")
					return
				}
				verifier := s.Verifier
				if p.ID == "claude" {
					a.launchSave(s, func(ctx context.Context) { a.exchangeClaude(ctx, s, code, state, verifier) })
				} else {
					a.launchSave(s, func(ctx context.Context) { a.exchangeDevin(ctx, s, code, verifier) })
				}
			} else if p.Mode == modeDeviceBrowser {
				if s.Status != "waiting" || s.Lease == "" || in.Lease != s.Lease || now.After(s.pollDeadline()) || in.AuthorizationCode == "" || in.Verifier == "" {
					a.mu.Unlock()
					sessionError(w, 409, "stale_approval", "This approval is no longer current. Check sign-in status before taking further action.")
					return
				}
				if !a.adopt.TryLock() {
					a.mu.Unlock()
					sessionError(w, 503, "save_busy", "Another save is in progress. Retrying approval delivery shortly.")
					return
				}
				code, verifier := in.AuthorizationCode, in.Verifier
				a.launchSave(s, func(ctx context.Context) { a.exchangeCodex(ctx, s, code, verifier) })
			} else {
				a.mu.Unlock()
				sessionError(w, 409, "stale_approval", "This approval is no longer current.")
				return
			}
		case "/client-failure":
			valid := (in.Stage == "creation" && s.Status == "creating") || (in.Stage == "poll" && s.Status == "waiting")
			if !valid || s.Lease == "" || in.Lease != s.Lease || now.After(s.pollDeadline()) {
				a.mu.Unlock()
				sessionError(w, 409, "stale_report", "Failure report is no longer current.")
				return
			}
			s.Status = "error"
			s.Message = "Browser reported a device " + in.Stage + " failure."
			s.Finished = now
			s.ID, s.Code, s.Lease, s.DeviceID = "", "", "", ""
			a.notify(s, "client_failure")
		case "/status":
		default:
			a.mu.Unlock()
			sessionError(w, 404, "not_found", "Unknown sign-in endpoint.")
			return
		}
	}
	// Never hand another tab a live lease via status/resume.
	out := *s
	if action != "/start" && action != "/poll" {
		out.Lease = ""
	}
	a.mu.Unlock()
	respond(w, out)
}
func respond(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
