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
const stateDirMarker = ".cpa-public-enrollment-state"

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
	if !ok {
		return false
	}
	rest, trimmed := strings.CutPrefix(name, prefix)
	if !trimmed {
		return false
	}
	if base, ok := strings.CutSuffix(rest, ".pending"); ok {
		rest = base
	} else if base, ok := strings.CutSuffix(rest, ".json"); ok {
		rest = base
	} else {
		return false
	}
	parts := strings.Split(rest, "-")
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

func uploadedCredentialName(name string) bool {
	for _, id := range providerOrder {
		rest, ok := strings.CutPrefix(name, id+"-cpa-")
		if !ok {
			continue
		}
		hexPart, ok := strings.CutSuffix(rest, ".json")
		if ok && len(hexPart) == 64 {
			if _, err := hex.DecodeString(hexPart); err == nil {
				return true
			}
		}
	}
	return false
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
	// Require positive directory isolation (stateDirMarker written on a clean
	// state_dir and no uploaded CPA files present) before deleting legacy .json
	// pending files, so pointing state_dir at a legacy CPA auth dir can never
	// delete adopted credentials. New .pending files are always safe to clean.
	isolatedForLegacy := false
	if mi, err := os.Lstat(filepath.Join(d.Dir, stateDirMarker)); err == nil && mi.Mode().IsRegular() {
		isolatedForLegacy = true
	}
	if isolatedForLegacy {
		for _, e := range entries {
			if uploadedCredentialName(e.Name()) {
				isolatedForLegacy = false
				break
			}
		}
	}
	var firstErr error
	recordErr := func(e error) {
		if firstErr == nil {
			firstErr = e
		}
	}
	for _, e := range entries {
		prefix, ok := pendingPrefix(e.Name())
		if !ok || !pendingName(e.Name()) {
			continue
		}
		if filePrefix != "" && prefix != filePrefix+"-" {
			continue
		}
		if !isolatedForLegacy && strings.HasSuffix(e.Name(), ".json") {
			recordErr(diagnostic("state_dir is not marked as isolated from CPA's auth directory; refusing to delete legacy .json file"))
			continue
		}
		info, err := os.Lstat(filepath.Join(d.Dir, e.Name()))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			recordErr(err)
			continue
		}
		if !info.Mode().IsRegular() {
			recordErr(diagnostic("pending credential is not a regular file"))
			continue
		}
		owned := owner != "" && strings.HasPrefix(e.Name(), prefix+owner+"-")
		if (owner != "" && owned) || (owner == "" && !now.Before(info.ModTime().Add(pendingTTL))) {
			if err := os.Remove(filepath.Join(d.Dir, e.Name())); err != nil && !os.IsNotExist(err) {
				recordErr(err)
			}
		}
	}
	return firstErr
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
