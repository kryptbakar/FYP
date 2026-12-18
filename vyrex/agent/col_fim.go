package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const fimMaxHashBytes = 5 << 20 // hash files up to 5 MiB; larger -> size+mtime fingerprint

// FIMCollector does file-integrity monitoring by polling: it walks the watched
// paths, fingerprints each file, and emits fim_event samples for files that were
// created / modified / deleted since the last scan, and "attr" when only the
// permission bits or owner changed (chmod u+s, chown: T1548.001, T1222.002). The
// first scan establishes a silent baseline.
//
// Each watched path has its own file budget (FIM_MAX_FILES), so a large directory
// early in the list cannot use up the budget and leave later paths unwatched;
// files over budget are counted in a fim_files_unwatched metric, never dropped
// silently.
//
// MVP note: polling is simple, container-friendly, and needs no privileges. The
// production path is event-driven fanotify/auditd (no full rescan, instant
// detection) — see DECISIONS D-015. The interface here doesn't change when we
// swap the mechanism.
type FIMCollector struct {
	every    time.Duration
	paths    []string
	maxFiles int // per watched path
	baseline map[string]fileState
	primed   bool
}

type fileState struct {
	fp       string // content fingerprint
	mode     os.FileMode
	uid, gid int
}

func (c *FIMCollector) Name() string            { return "fim" }
func (c *FIMCollector) Interval() time.Duration { return c.every }

func (c *FIMCollector) Collect(_ context.Context) ([]Sample, error) {
	current, unwatched := c.scan()

	if !c.primed {
		c.baseline = current
		c.primed = true
		return nil, nil // baseline only; no events on first pass
	}

	var out []Sample
	for path, st := range current {
		old, existed := c.baseline[path]
		switch {
		case !existed:
			out = append(out, fimEvent(path, "created", st))
		case old.fp != st.fp:
			out = append(out, fimEvent(path, "modified", st))
		case old.mode != st.mode || old.uid != st.uid || old.gid != st.gid:
			out = append(out, fimEvent(path, "attr", st))
		}
	}
	for path := range c.baseline {
		if _, ok := current[path]; !ok {
			out = append(out, fimEvent(path, "deleted", fileState{uid: -1}))
		}
	}
	if unwatched > 0 {
		out = append(out, metric("fim_files_unwatched", float64(unwatched), "files"))
	}
	c.baseline = current
	return out, nil
}

func fimEvent(path, change string, st fileState) Sample {
	p := map[string]any{"path": path, "change": change}
	if st.fp != "" {
		p["sha256"] = st.fp
	}
	if change != "deleted" {
		p["mode"] = modeString(st.mode)
		if st.uid >= 0 {
			p["uid"], p["gid"] = st.uid, st.gid
		}
	}
	return Sample{Kind: "fim_event", Payload: p}
}

// modeString renders permission bits as octal including setuid/setgid/sticky, e.g. "4755".
func modeString(m os.FileMode) string {
	n := uint32(m.Perm())
	if m&os.ModeSetuid != 0 {
		n |= 0o4000
	}
	if m&os.ModeSetgid != 0 {
		n |= 0o2000
	}
	if m&os.ModeSticky != 0 {
		n |= 0o1000
	}
	return fmt.Sprintf("%04o", n)
}

func (c *FIMCollector) scan() (map[string]fileState, int) {
	out := make(map[string]fileState)
	unwatched := 0
	for _, root := range expandWatchPaths(c.paths) {
		count := 0
		_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return nil // unreadable entry: skip, don't abort the walk
			}
			if info.IsDir() || !info.Mode().IsRegular() {
				return nil
			}
			if _, seen := out[path]; seen {
				return nil // overlapping watch paths
			}
			if count >= c.maxFiles {
				unwatched++
				return nil
			}
			st := fileState{fp: fingerprint(path, info), mode: info.Mode(), uid: -1, gid: -1}
			if s, ok := info.Sys().(*syscall.Stat_t); ok {
				st.uid, st.gid = int(s.Uid), int(s.Gid)
			}
			out[path] = st
			count++
			return nil
		})
	}
	return out, unwatched
}

// expandWatchPaths resolves glob patterns (e.g. /home/*/.ssh) at each scan, so a home
// directory created after the agent started is watched from the next scan on.
func expandWatchPaths(paths []string) []string {
	var out []string
	for _, p := range paths {
		if !strings.ContainsAny(p, "*?[") {
			out = append(out, p)
			continue
		}
		m, _ := filepath.Glob(p)
		out = append(out, m...)
	}
	return out
}

// fingerprint is the SHA-256 of file contents for small files, or a cheap
// size+mtime token for large ones (avoids hashing huge blobs every scan).
func fingerprint(path string, info os.FileInfo) string {
	if info.Size() > fimMaxHashBytes {
		return fmt.Sprintf("meta:%d:%d", info.Size(), info.ModTime().UnixNano())
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Sprintf("meta:%d:%d", info.Size(), info.ModTime().UnixNano())
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Sprintf("meta:%d:%d", info.Size(), info.ModTime().UnixNano())
	}
	return hex.EncodeToString(h.Sum(nil))
}
