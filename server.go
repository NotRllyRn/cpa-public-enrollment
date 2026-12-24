package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net"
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

func newHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}

func (a *app) startCleanupLoop(ctx context.Context) {
	a.mu.Lock()
	a.trackWork()
	a.mu.Unlock()
	go func() {
		defer a.finishWork()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				a.cleanupPending(now)
				a.mu.Lock()
				a.pruneSessions(now)
				a.mu.Unlock()
			}
		}
	}()
}

// adoptMutex is a channel-backed mutex that supports context-bounded LockContext
// while remaining zero-value usable and drop-in compatible with sync.Mutex.
type adoptMutex struct {
	once sync.Once
	ch   chan struct{}
}

func (m *adoptMutex) init() {
	m.once.Do(func() {
		m.ch = make(chan struct{}, 1)
		m.ch <- struct{}{}
	})
}

func (m *adoptMutex) Lock() {
	m.init()
	<-m.ch
}

func (m *adoptMutex) TryLock() bool {
	m.init()
	select {
	case <-m.ch:
		return true
	default:
		return false
	}
}

func (m *adoptMutex) LockContext(ctx context.Context) bool {
	m.init()
	select {
	case <-m.ch:
		return true
	case <-ctx.Done():
		return false
	}
}

func (m *adoptMutex) Unlock() {
	m.init()
	m.ch <- struct{}{}
}

// trackWork records an active background task under a.mu.
func (a *app) trackWork() {
	a.activeWork++
	if a.workIdle == nil {
		a.workIdle = make(chan struct{})
	}
}

func (a *app) finishWork() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.activeWork > 0 {
		a.activeWork--
	}
	if a.activeWork == 0 && a.workIdle != nil {
		close(a.workIdle)
		a.workIdle = nil
	}
}

// waitWork waits until all tracked background work completes or ctx expires.
// Safe across timed-out quiesce and subsequent rollback/reopen cycles.
func (a *app) waitWork(ctx context.Context) error {
	for {
		a.mu.Lock()
		if a.activeWork == 0 {
			a.mu.Unlock()
			return nil
		}
		ch := a.workIdle
		a.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (s *flow) clearTransient() {
	s.ID, s.Code, s.Lease, s.AuthURL, s.Destination, s.Verifier, s.State, s.DeviceID = "", "", "", "", "", "", "", ""
	s.Prefilled = false
	s.PollUntil = time.Time{}
}

// Retention never extends authorization. In-flight saves keep their identity
// until they publish a result; terminal results then remain visible for 5 minutes.
func (s *flow) retainedUntil() time.Time {
	if !s.Finished.IsZero() {
		return s.Finished.Add(sessionGrace)
	}
	return s.Expires.Add(sessionGrace)
}
func (s *flow) expire(now time.Time) {
	if s.Polling {
		return
	}
	if !now.Before(s.Expires) && (s.Status == "idle" || s.Status == "creating" || s.Status == "waiting") {
		s.Status = "expired"
		s.clearTransient()
	}
}
func (a *app) expireStalePollLease(s *flow, now time.Time) {
	if !s.Polling && s.Status == "waiting" && s.Lease != "" && !s.PollUntil.IsZero() && now.After(s.PollUntil) {
		s.Status = "error"
		s.Message = "The last sign-in check could not be confirmed. Reset before trying again."
		s.Finished = now
		s.clearTransient()
		a.notify(s, "enrollment")
	}
}
func (a *app) pruneSessions(now time.Time) {
	for id, s := range a.sessions {
		active := s.Status == "creating" || s.Status == "waiting"
		s.expire(now)
		if active && s.Status == "expired" {
			a.notify(s, "enrollment")
		}
		a.expireStalePollLease(s, now)
		if !s.Resetting && !s.Polling && s.Status != "saving" && s.Status != "verifying" && !now.Before(s.retainedUntil()) {
			delete(a.sessions, id)
		}
	}
}

func (a *app) hasIdleSession() bool {
	for _, s := range a.sessions {
		if s.Status == "idle" && !s.Resetting {
			return true
		}
	}
	return false
}

// evictIdleSession reclaims the oldest idle (unstarted) session when the map is
// full so anonymous /session floods cannot lock out active visitors.
// Caller holds a.mu.
func (a *app) evictIdleSession() bool {
	var oldestID string
	var oldestAt time.Time
	for id, s := range a.sessions {
		if s.Status != "idle" || s.Resetting {
			continue
		}
		if oldestID == "" || s.Created.Before(oldestAt) {
			oldestID = id
			oldestAt = s.Created
		}
	}
	if oldestID == "" {
		return false
	}
	delete(a.sessions, oldestID)
	return true
}

func (a *app) newSession(w http.ResponseWriter, now time.Time, p providerSpec) *flow {
	id := nonce()
	s := &flow{Provider: p.ID, Owner: pendingOwner(id), CSRF: nonce(), Status: "idle", Created: now, Expires: now.Add(15 * time.Minute)}
	a.sessions[id] = s
	// Server-owned retention lets a surviving cookie explain lost state after
	// expiry or replacement instead of silently starting another enrollment.
	http.SetCookie(w, &http.Cookie{Name: p.CookieName, Value: id, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	return s
}

func clientKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

// allowRate enforces a bounded per-key sliding-window rate limit. Caller holds a.mu.
func (a *app) allowRate(key string, now time.Time, limit int, window time.Duration) bool {
	if key == "" {
		return true
	}
	if a.rateLimits == nil {
		a.rateLimits = make(map[string][]time.Time)
	}
	cutoff := now.Add(-window)
	if len(a.rateLimits) >= 4096 {
		for k, times := range a.rateLimits {
			kept := times[:0]
			for _, t := range times {
				if t.After(cutoff) {
					kept = append(kept, t)
				}
			}
			if len(kept) == 0 {
				delete(a.rateLimits, k)
			} else {
				a.rateLimits[k] = kept
			}
		}
		if len(a.rateLimits) >= 4096 {
			if _, exists := a.rateLimits[key]; !exists {
				// Hard cap fallback: reject new keys instead of wiping active budgets.
				return false
			}
		}
	}
	times := a.rateLimits[key]
	kept := times[:0]
	for _, t := range times {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= limit {
		a.rateLimits[key] = kept
		return false
	}
	a.rateLimits[key] = append(kept, now)
	return true
}

func acquireSlot(ch *chan struct{}, capacity int) (func(), bool) {
	if *ch == nil {
		*ch = make(chan struct{}, capacity)
	}
	select {
	case *ch <- struct{}{}:
		var once sync.Once
		c := *ch
		return func() { once.Do(func() { <-c }) }, true
	default:
		return nil, false
	}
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
	Resetting   bool      `json:"-"`
	Polling     bool      `json:"-"`
	Owner       string    `json:"-"`
	Verifier    string    `json:"-"`
	State       string    `json:"-"`
	DeviceID    string    `json:"-"`
	Created     time.Time `json:"-"`
	CSRF        string    `json:"csrf"`
	Status      string    `json:"status"`
	Message     string    `json:"message,omitempty"`
	ID          string    `json:"device_auth_id,omitempty"`
	Code        string    `json:"user_code,omitempty"`
	AuthURL     string    `json:"auth_url,omitempty"`
	Prefilled   bool      `json:"prefilled"`
	Destination string    `json:"destination,omitempty"`
	Lease       string    `json:"lease,omitempty"`
	Until       time.Time `json:"until"`
	PollUntil   time.Time `json:"poll_until"`
	Expires     time.Time `json:"expires"`
	ServerNow   time.Time `json:"now,omitempty"`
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
	rateLimits       map[string][]time.Time
	pollSlots        chan struct{}
	exchangeSlots    chan struct{}
	origin           string
	operatorName     string
	device           *Device
	management       *Management
	adopt            adoptMutex
	activeWork       int
	workIdle         chan struct{}
}

func snapshotFlow(s *flow, now time.Time, includeLease bool) flow {
	out := *s
	out.ServerNow = now.UTC()
	if !includeLease {
		out.Lease = ""
	}
	return out
}

func setSecurityHeaders(w http.ResponseWriter, connectSrc string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src "+connectSrc+"; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
}

func (a *app) serveStatic(w http.ResponseWriter, r *http.Request) {
	writeBody := func(body string) {
		if r.Method != http.MethodHead {
			_, _ = io.WriteString(w, body)
		}
	}
	switch r.URL.Path {
	case "/":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		writeBody(landingPage(a.operatorName))
		return
	case "/enroll.css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		writeBody(stylesheet)
		return
	case "/app.js":
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		writeBody(script)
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
			writeBody(providerPage(p, a.operatorName))
			return
		}
	}
	sessionError(w, 404, "not_found", "Unknown page.")
}

// launchExchange runs an upstream token exchange and serialized adoption under a
// single 90s admission deadline (staying within the 105s native quiesce budget)
// and a bounded slot held through adoption. Caller holds a.mu.
func (a *app) launchExchange(s *flow, releaseSlot func(), fn func(context.Context)) {
	s.Status = "saving"
	s.clearTransient()
	a.trackWork()
	go func() {
		defer a.finishWork()
		defer releaseSlot()
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		fn(ctx)
	}()
}

// handleKimiPoll performs one server-side Kimi device-token check without holding
// a.adopt, using a bounded poll slot (held through adoption if approved) and
// tracked work so unapproved polls never block saves and quiesce drains cleanly.
// Caller holds a.mu; this function always releases a.mu before returning.
func (a *app) handleKimiPoll(w http.ResponseWriter, _ *http.Request, s *flow, now time.Time) {
	releaseSlot, ok := acquireSlot(&a.pollSlots, 4)
	if !ok {
		a.mu.Unlock()
		sessionError(w, 503, "save_busy", "Another sign-in check is in progress. Retrying shortly.")
		return
	}
	if !a.allowRate("poll:"+s.Owner, now, 15, time.Minute) {
		releaseSlot()
		a.mu.Unlock()
		sessionError(w, 429, "rate_limited", "Too many sign-in checks. Wait a moment and try again.")
		return
	}
	lease := nonce()
	deviceCode := s.ID
	deviceID := s.DeviceID
	s.Lease = lease
	s.Polling = true
	s.Until = now.Add(time.Duration(s.Interval) * time.Second)
	s.PollUntil = now.Add(20 * time.Second)
	a.trackWork()
	a.mu.Unlock()

	// Single 90s admission budget covering both the 7s upstream poll and any
	// subsequent CPA adoption, so total duration stays inside 105s native quiesce.
	saveCtx, cancelSave := context.WithTimeout(context.Background(), 90*time.Second)
	pollCtx, cancelPoll := context.WithTimeout(saveCtx, 7*time.Second)
	res, err := a.device.pollKimiOnce(pollCtx, deviceCode, deviceID)
	cancelPoll()

	a.mu.Lock()
	s.Polling = false
	after := time.Now()
	finishPoll := func(status, message string, notify bool) {
		cancelSave()
		if status != "" {
			s.Status = status
			s.Message = message
			s.Finished = after
			s.clearTransient()
			if notify {
				a.notify(s, "enrollment")
			}
		} else {
			s.Lease = ""
			s.PollUntil = time.Time{}
		}
		out := snapshotFlow(s, after, false)
		a.mu.Unlock()
		releaseSlot()
		a.finishWork()
		respond(w, out)
	}
	if s.Status != "waiting" || s.Lease != lease {
		cancelSave()
		out := snapshotFlow(s, after, false)
		a.mu.Unlock()
		releaseSlot()
		a.finishWork()
		respond(w, out)
		return
	}
	if err != nil {
		finishPoll("error", "Checking Kimi device approval failed: "+safeReason(err)+".", true)
		return
	}
	if res.Token != nil {
		// Approval succeeded; keep poll slot, shared 90s deadline, and tracked work through adoption.
		s.Status = "saving"
		s.clearTransient()
		tok := res.Token
		go func() {
			defer cancelSave()
			defer a.finishWork()
			defer releaseSlot()
			a.commitWithAdopt(saveCtx, s, enrolledCredential{
				Provider:    "kimi",
				Account:     tok.AccountID,
				MatchEmail:  "",
				NotifyEmail: "",
				Tag:         tok.Note,
				Payload:     tok,
			})
		}()
		out := snapshotFlow(s, after, false)
		a.mu.Unlock()
		respond(w, out)
		return
	}
	if res.Denied {
		finishPoll("error", "Sign-in was denied on Kimi.", true)
		return
	}
	if res.Expired || !after.Before(s.Expires) {
		finishPoll("expired", "", true)
		return
	}
	if res.Pending {
		if res.SlowDown {
			s.Interval += 5
		}
		delay := s.Interval
		if res.RetryAfter > delay {
			delay = res.RetryAfter
		}
		s.Until = after.Add(time.Duration(delay) * time.Second)
	}
	finishPoll("", "", false)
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
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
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
		VerificationURL, VerificationURI, DeviceID         string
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
			if s.Resetting {
				a.mu.Unlock()
				sessionError(w, 409, "session_active", "A session reset is already in progress.")
				return
			}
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
			s.Resetting = true
		} else {
			if !a.allowRate("sess:"+clientKey(r), now, 60, time.Minute) {
				a.mu.Unlock()
				sessionError(w, 429, "rate_limited", "Too many sign-in sessions started. Wait a moment and try again.")
				return
			}
			if len(a.sessions) >= 2048 && !a.hasIdleSession() {
				a.mu.Unlock()
				sessionError(w, 503, "busy", "Service is busy. Try again shortly.")
				return
			}
		}
		owner := ""
		cookieVal := ""
		if cookie != nil {
			cookieVal = cookie.Value
			owner = pendingOwner(cookieVal)
		}
		a.trackWork()
		a.mu.Unlock()

		// Never perform filesystem cleanup under a.mu or block waiting on adoption.
		if !a.adopt.TryLock() {
			if s != nil {
				a.mu.Lock()
				s.Resetting = false
				a.mu.Unlock()
			}
			a.finishWork()
			sessionError(w, 409, "save_busy", "A save is still running. Check status before resetting.")
			return
		}
		var err error
		if owner != "" {
			err = a.device.cleanupPendingPrefix(now, owner, p.FilePrefix)
		}
		a.adopt.Unlock()
		a.finishWork()

		a.mu.Lock()
		if s != nil {
			s.Resetting = false
		}
		if err != nil {
			a.mu.Unlock()
			sessionError(w, 500, "cleanup_failed", "Could not clear local pending credentials. Ask the operator to check storage before retrying.")
			return
		}
		if a.closing {
			a.mu.Unlock()
			sessionError(w, 503, "service_updating", "Service is updating. Check sign-in status shortly; do not start another sign-in while saving.")
			return
		}
		if s != nil {
			if a.sessions[cookieVal] != s {
				a.mu.Unlock()
				sessionError(w, 409, "session_changed", "Another tab changed the sign-in session. Checking its current status.")
				return
			}
			delete(a.sessions, cookieVal)
		} else if len(a.sessions) >= 2048 && !a.evictIdleSession() {
			a.mu.Unlock()
			sessionError(w, 503, "busy", "Service is busy. Try again shortly.")
			return
		}
		s = a.newSession(w, time.Now(), p)
	} else if action == "/session" {
		if s == nil {
			if cookie != nil {
				a.mu.Unlock()
				sessionError(w, 409, "session_lost", lostSessionMessage)
				return
			}
			if !a.allowRate("sess:"+clientKey(r), now, 60, time.Minute) {
				a.mu.Unlock()
				sessionError(w, 429, "rate_limited", "Too many sign-in sessions started. Wait a moment and try again.")
				return
			}
			if len(a.sessions) >= 2048 && !a.evictIdleSession() {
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
					out := snapshotFlow(s, now, false)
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
				out := snapshotFlow(s, now, false)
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
				completeURL := strings.TrimSpace(in.VerificationURL)
				manualURI := strings.TrimSpace(in.VerificationURI)
				if completeURL != "" && !validKimiVerificationURL(completeURL) {
					a.mu.Unlock()
					sessionError(w, 400, "invalid_request", "Invalid verification URL.")
					return
				}
				if manualURI != "" && !validKimiVerificationURL(manualURI) {
					a.mu.Unlock()
					sessionError(w, 400, "invalid_request", "Invalid verification URI.")
					return
				}
				s.DeviceID = in.DeviceID
				if completeURL != "" {
					s.AuthURL = completeURL
					s.Prefilled = true
					s.Destination = displayOriginPath(completeURL, p.Destination)
				} else if manualURI != "" {
					s.AuthURL = manualURI
					s.Prefilled = false
					s.Destination = displayOriginPath(manualURI, p.Destination)
				} else {
					s.AuthURL = ""
					s.Prefilled = false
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
				out := snapshotFlow(s, now, false)
				a.mu.Unlock()
				respond(w, out)
				return
			}
			if s.Status != "waiting" || now.Before(s.Until) || s.Lease != "" {
				out := snapshotFlow(s, now, false)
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
				out := snapshotFlow(s, now, false)
				a.mu.Unlock()
				respond(w, out)
				return
			}
			if !a.allowRate("ap:"+s.Owner, now, 10, time.Minute) || !a.allowRate("up:"+clientKey(r), now, 120, time.Minute) {
				a.mu.Unlock()
				sessionError(w, 429, "rate_limited", "Too many sign-in attempts. Wait a moment and try again.")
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
				releaseSlot, ok := acquireSlot(&a.exchangeSlots, 4)
				if !ok {
					a.mu.Unlock()
					sessionError(w, 503, "save_busy", "Another save is in progress. Retrying approval delivery shortly.")
					return
				}
				verifier := s.Verifier
				if p.ID == "claude" {
					a.launchExchange(s, releaseSlot, func(ctx context.Context) { a.exchangeClaude(ctx, s, code, state, verifier) })
				} else {
					a.launchExchange(s, releaseSlot, func(ctx context.Context) { a.exchangeDevin(ctx, s, code, verifier) })
				}
			} else if p.Mode == modeDeviceBrowser {
				if s.Status != "waiting" || s.Lease == "" || in.Lease != s.Lease || now.After(s.pollDeadline()) || in.AuthorizationCode == "" || in.Verifier == "" {
					a.mu.Unlock()
					sessionError(w, 409, "stale_approval", "This approval is no longer current. Check sign-in status before taking further action.")
					return
				}
				releaseSlot, ok := acquireSlot(&a.exchangeSlots, 4)
				if !ok {
					a.mu.Unlock()
					sessionError(w, 503, "save_busy", "Another save is in progress. Retrying approval delivery shortly.")
					return
				}
				code, verifier := in.AuthorizationCode, in.Verifier
				a.launchExchange(s, releaseSlot, func(ctx context.Context) { a.exchangeCodex(ctx, s, code, verifier) })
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
			s.clearTransient()
			a.notify(s, "client_failure")
		case "/status":
		default:
			a.mu.Unlock()
			sessionError(w, 404, "not_found", "Unknown sign-in endpoint.")
			return
		}
	}
	// Never hand another tab a live lease via status/resume.
	out := snapshotFlow(s, time.Now(), action == "/start" || action == "/poll")
	a.mu.Unlock()
	respond(w, out)
}
func respond(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
