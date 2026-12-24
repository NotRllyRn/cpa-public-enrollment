//go:build !native

package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func env(key, fallback string) string {
	if s := os.Getenv(key); s != "" {
		return s
	}
	return fallback
}
func main() {
	origin := os.Getenv("ENROLL_PUBLIC_ORIGIN")
	if err := validatePublicOrigin(origin); err != nil {
		log.Fatal("ENROLL_PUBLIC_ORIGIN: " + err.Error())
	}
	base := os.Getenv("ENROLL_CPA_URL")
	if err := validateCPAURL(base); err != nil {
		log.Fatal("ENROLL_CPA_URL: " + err.Error())
	}
	key, e := os.ReadFile(os.Getenv("ENROLL_CPA_KEY_FILE"))
	if e != nil || strings.TrimSpace(string(key)) == "" {
		log.Fatal("management key file required")
	}
	d := newDevice(env("ENROLL_STATE_DIR", "./state"))
	if d.prepare() != nil {
		log.Fatal("private writable state directory required (0700)")
	}
	a := &app{sessions: make(map[string]*flow), origin: origin, operatorName: os.Getenv("ENROLL_OPERATOR_NAME"), device: d, management: NewManagement(base, string(key))}
	webhookURL := os.Getenv("ENROLL_WEBHOOK_URL")
	if validateWebhook(webhookURL) != nil {
		log.Fatal("invalid ENROLL_WEBHOOK_URL: HTTPS without credentials or fragments required")
	}
	a.webhook = newWebhook(webhookURL, nil)
	defer a.webhook.stop()
	a.cleanupPending(time.Now())
	srv := newHTTPServer(env("ENROLL_LISTEN", "0.0.0.0:8318"), a)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	cleanupDone := a.startCleanupLoop(ctx)
	done := make(chan error, 1)
	go func() { done <- srv.ListenAndServe() }()
	var listenErr error
	select {
	case <-ctx.Done():
	case err := <-done:
		if err != nil && err != http.ErrServerClosed {
			listenErr = err
			log.Printf("listener stopped: %v", err)
		}
	}
	stop()
	<-cleanupDone
	a.mu.Lock()
	a.closing = true
	a.mu.Unlock()
	shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdown)
	// Shutdown closes public admission before waiting for in-flight saves.
	_ = a.waitWork(context.Background())
	if listenErr != nil {
		os.Exit(1)
	}
}
