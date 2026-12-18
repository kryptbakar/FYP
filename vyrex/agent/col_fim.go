package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const fimMaxHashBytes = 5 << 20 // hash files up to 5 MiB; larger -> size+mtime fingerprint

// setidFP marks a file tracked from a setid-only path: its content is never read.
const setidFP = "setid"

// fimSetidWalkFactor bounds a setid-only walk at this many entries per file budget.
const fimSetidWalkFactor = 20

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
// Setid-only paths (FIM_SETID_PATHS: /tmp, /var/tmp, /dev/shm by default) are too busy to
// hash. There the agent only stats each file and tracks the ones carrying the setuid or setgid
// bit. A file that enters that set, by chmod u+s or created with the bit, is reported as
// "attr" with its mode; content changes and deletions there are not reported.
//
// MVP note: polling is simple, container-friendly, and needs no privileges. The
// production path is event-driven fanotify/auditd (no full rescan, instant
// detection) — see DECISIONS D-015. The interface here doesn't change when we
// swap the mechanism.
type FIMCollector struct {
	every    time.Duration
	paths    []string
	maxFiles int // per watched path
	setid    []string
	baseline map[string]fileState
	primed   bool
	// setidResume: per setid-only root, the walk position where the last scan stopped.
	setidResume map[string]string
}

// fimSetidPrimeRounds caps the baseline's full pass over the setid-only paths (rounds of the
// walk bound each): setid files already there at start must be in the baseline, or the
// rotating walk would report them later as new.
const fimSetidPrimeRounds = 50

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
		case !existed && st.fp == setidFP:
			out = append(out, fimEvent(path, "attr", st)) // gained setuid/setgid, or created with it
		case !existed:
			out = append(out, fimEvent(path, "created", st))
		case old.fp != st.fp:
			out = append(out, fimEvent(path, "modified", st))
		case old.mode != st.mode || old.uid != st.uid || old.gid != st.gid:
			out = append(out, fimEvent(path, "attr", st))
		}
	}
	for path, old := range c.baseline {
		if _, ok := current[path]; !ok && old.fp != setidFP {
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
	if st.fp != "" && st.fp != setidFP {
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
	cut := c.scanSetid(out)
	for r := 1; !c.primed && cut > 0 && r < fimSetidPrimeRounds; r++ {
		cut = c.scanSetid(out) // baseline: finish the pass
	}
	unwatched += cut
	return out, unwatched
}

// scanSetid adds the setuid/setgid files under the setid-only paths, stat only. Returns the
// number of roots whose walk stopped at its bound before reaching the end.
//
// The bound (fimSetidWalkFactor x the file budget, per root) keeps a flooded /tmp cheap, but a
// walk that always stops at the same point let a flood hide a file behind it for ever (review
// finding, 2026-12-19). So each walk RESUMES where the previous one stopped, in walk order, and
// wraps at the end: a file behind a flood of N entries is seen within N/bound scans. Known
// setid files outside this scan's window keep their last state, so they are not reported
// again as new when the window comes back to them.
func (c *FIMCollector) scanSetid(out map[string]fileState) int {
	if c.setidResume == nil {
		c.setidResume = map[string]string{}
	}
	cut := 0
	for _, root := range expandWatchPaths(c.setid) {
		start, stop := c.setidResume[root], ""
		found, visited := 0, 0
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if start != "" && path != start && walkBefore(path, start) {
				if d.IsDir() && !isAncestor(path, start) {
					return filepath.SkipDir // wholly before the resume point
				}
				return nil // covered by the previous scan
			}
			visited++
			if visited > fimSetidWalkFactor*c.maxFiles {
				stop = path
				return filepath.SkipAll
			}
			if !d.Type().IsRegular() {
				return nil
			}
			info, err := d.Info()
			if err != nil || info.Mode()&(os.ModeSetuid|os.ModeSetgid) == 0 {
				return nil
			}
			if _, seen := out[path]; seen || found >= c.maxFiles {
				return nil
			}
			st := fileState{fp: setidFP, mode: info.Mode(), uid: -1, gid: -1}
			if s, ok := info.Sys().(*syscall.Stat_t); ok {
				st.uid, st.gid = int(s.Uid), int(s.Gid)
			}
			out[path] = st
			found++
			return nil
		})
		c.setidResume[root] = stop // "" once the walk reached the end: the next one starts over
		if stop != "" {
			cut++
		}
		if start == "" && stop == "" {
			continue // a complete pass: what was not found is gone (not reported here)
		}
		for p, st := range c.baseline {
			if st.fp != setidFP || !isAncestor(root, p) {
				continue
			}
			if _, ok := out[p]; ok {
				continue
			}
			inWindow := (start == "" || !walkBefore(p, start)) && (stop == "" || walkBefore(p, stop))
			if !inWindow {
				out[p] = st // not looked at this scan: keep the last state
			}
		}
	}
	return cut
}

// walkBefore reports whether filepath.WalkDir visits p before q: lexical order per path
// element, a parent before its children. (Plain string order differs: "a-b" < "a/x".)
func walkBefore(p, q string) bool {
	a, b := strings.Split(p, string(filepath.Separator)), strings.Split(q, string(filepath.Separator))
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return len(a) < len(b)
}

// isAncestor reports whether dir is a proper ancestor of p.
func isAncestor(dir, p string) bool {
	return strings.HasPrefix(p, strings.TrimSuffix(dir, string(filepath.Separator))+string(filepath.Separator))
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
