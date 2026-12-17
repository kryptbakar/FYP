package main

// Reversal of file quarantine (FR-RSP-08). Quarantine writes a manifest beside each file
// (original path, permissions, sha256); restore puts the file back exactly as it was, and
// refuses rather than overwrite something that now occupies the original path or restore a
// file whose content changed while it sat in quarantine.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

type quarantineManifest struct {
	Original string `json:"original"`
	Mode     uint32 `json:"mode"`
	SHA256   string `json:"sha256"`
	Stored   string `json:"stored"`
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func writeManifest(path string, m quarantineManifest) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

// findManifest returns the newest manifest whose original path matches.
func (r *Responder) findManifest(original string) (quarantineManifest, string, bool) {
	matches, _ := filepath.Glob(filepath.Join(r.cfg.QuarantineDir, "*.quarantined.json"))
	var best quarantineManifest
	var bestPath string
	var bestTime int64
	for _, mp := range matches {
		b, err := os.ReadFile(mp)
		if err != nil {
			continue
		}
		var m quarantineManifest
		if json.Unmarshal(b, &m) != nil || m.Original != original {
			continue
		}
		if st, err := os.Stat(mp); err == nil && st.ModTime().UnixNano() >= bestTime {
			best, bestPath, bestTime = m, mp, st.ModTime().UnixNano()
		}
	}
	return best, bestPath, bestPath != ""
}

func (r *Responder) restoreFile(params map[string]any) (bool, string) {
	original, _ := params["path"].(string)
	if original == "" {
		return false, "missing 'path' param (the file's original location)"
	}
	m, mp, ok := r.findManifest(original)
	if !ok {
		return false, "no quarantine record for " + original + ": nothing to restore"
	}
	if _, err := os.Lstat(original); err == nil {
		return false, "refusing to restore: something now exists at " + original + " (it would be overwritten)"
	}
	_ = os.Chmod(m.Stored, 0o600) // readable again to verify and move
	sum, err := fileSHA256(m.Stored)
	if err != nil {
		_ = os.Chmod(m.Stored, 0o000)
		return false, "restore: cannot read the quarantined copy: " + err.Error()
	}
	if sum != m.SHA256 {
		_ = os.Chmod(m.Stored, 0o000)
		return false, fmt.Sprintf("refusing to restore: the quarantined file changed (sha256 %s, recorded %s)", sum[:16], m.SHA256[:16])
	}
	if err := os.MkdirAll(filepath.Dir(original), 0o755); err != nil {
		return false, "restore: " + err.Error()
	}
	if err := os.Rename(m.Stored, original); err != nil {
		_ = os.Chmod(m.Stored, 0o000)
		return false, "restore move failed: " + err.Error()
	}
	if err := os.Chmod(original, os.FileMode(m.Mode)); err != nil {
		return false, "restored, but the original permissions could not be set: " + err.Error()
	}
	_ = os.Remove(mp)
	return true, fmt.Sprintf("restored %s (mode %o, sha256 %s unchanged)", original, m.Mode, sum[:16])
}
