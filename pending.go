package main

import (
	"crypto/sha256"
	"encoding/hex"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const pendingTTL = 10 * time.Minute

func pendingOwner(cookie string) string {
	sum := sha256.Sum256([]byte(cookie))
	return hex.EncodeToString(sum[:])
}
func pendingPrefix(name string) (string, bool) {
	for _, p := range providers {
		prefix := p.FilePrefix + "-"
		if strings.HasPrefix(name, prefix) {
			return prefix, true
		}
	}
	return "", false
}

func pendingName(name string) bool {
	prefix, ok := pendingPrefix(name)
	if !ok || !strings.HasSuffix(name, ".json") {
		return false
	}
	parts := strings.Split(strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".json"), "-")
	if len(parts) != 1 && len(parts) != 2 {
		return false
	}
	for _, p := range parts {
		if len(p) != 64 {
			return false
		}
		if _, err := hex.DecodeString(p); err != nil {
			return false
		}
	}
	return true
}

// Caller holds adoption lock. Never follows links or touches CPA's inventory.
func (d *Device) cleanupPending(now time.Time, owner string) error {
	return d.cleanupPendingPrefix(now, owner, "")
}

func (d *Device) cleanupPendingPrefix(now time.Time, owner, filePrefix string) error {
	if d == nil || d.Dir == "" {
		return nil
	}
	info, err := os.Lstat(d.Dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return diagnostic("pending directory is not private or is not a directory")
	}
	entries, err := os.ReadDir(d.Dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		prefix, ok := pendingPrefix(e.Name())
		if !ok || !pendingName(e.Name()) {
			continue
		}
		if filePrefix != "" && prefix != filePrefix+"-" {
			continue
		}
		info, err := os.Lstat(filepath.Join(d.Dir, e.Name()))
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return diagnostic("pending credential is not a regular file")
		}
		owned := owner != "" && strings.HasPrefix(e.Name(), prefix+owner+"-")
		if (owner != "" && owned) || (owner == "" && !now.Before(info.ModTime().Add(pendingTTL))) {
			if err := os.Remove(filepath.Join(d.Dir, e.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}
func (a *app) cleanupPending(now time.Time) {
	if !a.adopt.TryLock() {
		return
	}
	defer a.adopt.Unlock()
	if err := a.device.cleanupPending(now, ""); err != nil {
		log.Printf("Pending cleanup failed: %s", safeReason(err))
	}
}
