package main

// file_rollback, rollback_undo, baseline_accept: put a changed configuration file back.
//
// At its first start the agent copies the configuration files an intruder changes to stay on a
// host (MEND_PATHS: sudo rules, cron jobs, PAM, SSH, systemd units) into its own state directory.
// When file monitoring later reports a change, two people can approve putting the known-good
// version back. Nothing here runs by itself: an administrator may have made that change.
//
// The approval is for ONE change. The command carries the SHA-256 of the content the people saw,
// and the agent refuses if the file is different by the time it runs. The replaced version is
// kept, so a rollback can itself be undone, and it is evidence.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	mendMaxBytes = 1 << 20
	mendMaxFiles = 2000
	fileAbsent   = "absent" // in place of a hash: the file is not there
)

type keptFile struct {
	SHA256 string    `json:"sha256"` // or fileAbsent
	Mode   uint32    `json:"mode"`
	UID    int       `json:"uid"`
	GID    int       `json:"gid"`
	Kept   time.Time `json:"kept"`
}

type mendIndex struct {
	Roots    []string            `json:"roots"`
	Good     map[string]keptFile `json:"good"`     // known-good version of each file
	Replaced map[string]keptFile `json:"replaced"` // what the last rollback removed
	Skipped  map[string]bool     `json:"skipped"`  // was there, but too large or unreadable to copy
}

type mender struct {
	mu    sync.Mutex
	dir   string
	roots []string
	idx   mendIndex
}

func openMender(roots []string, stateDir string) (*mender, error) {
	m := &mender{dir: filepath.Join(stateDir, "mend"), roots: roots}
	if err := os.MkdirAll(m.dir, 0o700); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(m.dir, "index.json"))
	if err == nil {
		if err := json.Unmarshal(raw, &m.idx); err != nil {
			return nil, fmt.Errorf("the record of known-good files is unreadable: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if m.idx.Good == nil {
		m.idx.Good = map[string]keptFile{}
	}
	if m.idx.Skipped == nil {
		m.idx.Skipped = map[string]bool{}
	}
	if m.idx.Replaced == nil {
		m.idx.Replaced = map[string]keptFile{}
	}
	// A place that was not covered before is copied now; what is already kept is never refreshed
	// by itself, or a change made while the agent was off would become "known good".
	have := map[string]bool{}
	for _, r := range m.idx.Roots {
		have[r] = true
	}
	n := len(m.idx.Good)
	for _, root := range roots {
		if have[root] {
			continue
		}
		_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
			if err != nil || !info.Mode().IsRegular() {
				return nil
			}
			if info.Size() <= mendMaxBytes && n < mendMaxFiles {
				if k, err := m.keep(p); err == nil {
					m.idx.Good[p] = k
					n++
					return nil
				}
			}
			m.idx.Skipped[p] = true
			return nil
		})
		m.idx.Roots = append(m.idx.Roots, root)
	}
	return m, m.save()
}

func (m *mender) save() error {
	raw, err := json.Marshal(m.idx)
	if err != nil {
		return err
	}
	tmp := filepath.Join(m.dir, "index.json.tmp")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(m.dir, "index.json"))
}

// look describes the file as it is now, without following a link at the end of the path.
func look(path string) (keptFile, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return keptFile{SHA256: fileAbsent}, nil
	}
	if err != nil {
		return keptFile{}, err
	}
	if !info.Mode().IsRegular() {
		return keptFile{}, errors.New(path + " is not a regular file (a link or a device): people must look")
	}
	sum, err := fileSHA256(path)
	if err != nil {
		return keptFile{}, err
	}
	k := keptFile{SHA256: sum, Mode: uint32(info.Mode().Perm()), Kept: time.Now().UTC()}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		k.UID, k.GID = int(st.Uid), int(st.Gid)
	}
	return k, nil
}

// keep copies the file into the agent's own store, named by its hash.
func (m *mender) keep(path string) (keptFile, error) {
	k, err := look(path)
	if err != nil || k.SHA256 == fileAbsent {
		return k, err
	}
	in, err := os.Open(path)
	if err != nil {
		return k, err
	}
	defer in.Close()
	blob := filepath.Join(m.dir, k.SHA256)
	tmp := blob + ".tmp"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return k, err
	}
	_, err = io.Copy(out, io.LimitReader(in, mendMaxBytes+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return k, err
	}
	if sum, err := fileSHA256(tmp); err != nil || sum != k.SHA256 {
		return k, errors.New(path + " changed while it was copied, or is too large")
	}
	return k, os.Rename(tmp, blob)
}

// put makes path hold the kept version (or nothing), and checks the result.
func (m *mender) put(path string, k keptFile) error {
	if k.SHA256 == fileAbsent {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	blob := filepath.Join(m.dir, k.SHA256)
	if sum, err := fileSHA256(blob); err != nil || sum != k.SHA256 {
		return errors.New("the kept copy is missing or damaged: nothing was changed")
	}
	raw, err := os.ReadFile(blob)
	if err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(path), ".vyrex-"+randomFrom(alphaNum, 12))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(raw)
	for _, step := range []func() error{
		func() error { return f.Chown(k.UID, k.GID) }, func() error { return f.Chmod(os.FileMode(k.Mode)) }, f.Sync, f.Close} {
		if e := step(); err == nil {
			err = e
		}
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp) // the file this call just created
		return err
	}
	if now, err := look(path); err != nil || now.SHA256 != k.SHA256 {
		return errors.New("the file is not what was put there: something else is writing it")
	}
	return nil
}

// target checks the path of a command: inside a covered place, and not through a link.
func (m *mender) target(params map[string]any) (string, string) {
	path, _ := params["path"].(string)
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", "invalid 'path' param: a full path is needed"
	}
	covered := false
	for _, r := range m.roots {
		covered = covered || path == r || strings.HasPrefix(path, r+"/")
	}
	if !covered {
		return "", path + " is not in a place this agent keeps copies of (MEND_PATHS)"
	}
	dir := filepath.Dir(path)
	if real, err := filepath.EvalSymlinks(dir); err != nil || real != dir {
		return "", "the folder of " + path + " is missing or reached through a link: people must look"
	}
	return path, ""
}

func short(sum string) string {
	if len(sum) > 16 {
		return sum[:16]
	}
	return sum
}

func (m *mender) change(params map[string]any, seenKey string, do func(path string, now keptFile) (bool, string)) (bool, string) {
	if m == nil {
		return false, "this agent keeps no copies of configuration files (MEND_PATHS)"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	path, why := m.target(params)
	if why != "" {
		return false, why
	}
	now, err := look(path)
	if err != nil {
		return false, err.Error()
	}
	if seen, _ := params[seenKey].(string); seen != now.SHA256 {
		return false, fmt.Sprintf("%s is not the version that was approved (now %s, approved %s): look again", path, short(now.SHA256), short(seen))
	}
	return do(path, now)
}

// Rollback puts the known-good version back and keeps the one it replaces.
func (m *mender) Rollback(params map[string]any) (bool, string) {
	return m.change(params, "bad_sha256", func(path string, now keptFile) (bool, string) {
		good, known := m.idx.Good[path]
		if !known {
			if m.idx.Skipped[path] {
				return false, "no copy of " + path + " was kept (too large or unreadable at the time): people must restore it"
			}
			good = keptFile{SHA256: fileAbsent} // it was not there when the copies were made
		}
		if good.SHA256 == now.SHA256 {
			return true, path + " already is the known-good version"
		}
		if now.SHA256 != fileAbsent {
			if _, err := m.keep(path); err != nil {
				return false, "could not keep the changed version, so nothing was changed: " + err.Error()
			}
		}
		m.idx.Replaced[path] = now
		if err := m.save(); err != nil {
			return false, "could not record the changed version, so nothing was changed: " + err.Error()
		}
		if err := m.put(path, good); err != nil {
			return false, err.Error()
		}
		if good.SHA256 == fileAbsent {
			return true, fmt.Sprintf("removed %s: it did not exist in the known-good state (the removed version, sha256 %s, is kept)", path, short(now.SHA256))
		}
		return true, fmt.Sprintf("restored %s to the version kept on %s (sha256 %s, read back); the replaced version, sha256 %s, is kept",
			path, good.Kept.Format("2006-01-02"), short(good.SHA256), short(now.SHA256))
	})
}

// Undo puts the version a rollback replaced back.
func (m *mender) Undo(params map[string]any) (bool, string) {
	if m == nil {
		return false, "this agent keeps no copies of configuration files (MEND_PATHS)"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	path, why := m.target(params)
	if why != "" {
		return false, why
	}
	was, ok := m.idx.Replaced[path]
	if !ok {
		return false, "no rollback of " + path + " to undo"
	}
	good, known := m.idx.Good[path]
	if !known {
		good = keptFile{SHA256: fileAbsent}
	}
	if now, err := look(path); err != nil || now.SHA256 != good.SHA256 {
		return false, path + " changed again after the rollback: people must look"
	}
	if err := m.put(path, was); err != nil {
		return false, err.Error()
	}
	delete(m.idx.Replaced, path)
	if err := m.save(); err != nil {
		return true, path + " is back as it was before the rollback, but the record was not saved: " + err.Error()
	}
	return true, path + " is back as it was before the rollback (sha256 " + short(was.SHA256) + ")"
}

// Accept makes the current version the known-good one: the change was ours.
func (m *mender) Accept(params map[string]any) (bool, string) {
	return m.change(params, "sha256", func(path string, now keptFile) (bool, string) {
		if now.SHA256 != fileAbsent {
			if _, err := m.keep(path); err != nil {
				return false, err.Error()
			}
		}
		old, had := m.idx.Good[path]
		m.idx.Good[path] = now
		if err := m.save(); err != nil {
			if delete(m.idx.Good, path); had {
				m.idx.Good[path] = old
			}
			return false, "not recorded: " + err.Error()
		}
		return true, fmt.Sprintf("the present version of %s (sha256 %s) is now the known-good one", path, short(now.SHA256))
	})
}
