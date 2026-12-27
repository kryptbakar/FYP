package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Decoys (innovation D6): files that look worth stealing and that nobody has a reason to open.
// The administrator chooses the places (DECOY_FILES=/home/deploy/.aws/credentials=aws,...); the
// agent writes a file there, watches it, and reports any program that touches it.
//
// Rules it keeps:
//   - an existing file is never overwritten, and only a file the agent wrote (its hash is in
//     the state directory) is treated as a decoy;
//   - every secret inside is random and belongs to nothing, so stealing it gives no access;
//   - reads are seen through the kernel audit stream only. Without it the agent still notices
//     a changed or deleted decoy, and says that reads are not watched.

type decoy struct {
	Path string `json:"path"`
	Kind string `json:"kind"`
	Hash string `json:"sha256"`
}

type decoySet struct {
	mu    sync.RWMutex
	files map[string]decoy
}

func (s *decoySet) get(path string) (decoy, bool) {
	if s == nil {
		return decoy{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.files[path]
	return d, ok
}

func (s *decoySet) paths() []string {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []string
	for p := range s.files {
		out = append(out, p)
	}
	return out
}

const (
	upperNum = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	alphaNum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)

func randomFrom(set string, n int) string {
	b := make([]byte, n)
	for i := range b {
		k, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		if err != nil {
			panic(err) // no randomness: a predictable decoy would be worse than none
		}
		b[i] = set[k.Int64()]
	}
	return string(b)
}

func decoyContent(kind string) (string, error) {
	switch kind {
	case "aws":
		return fmt.Sprintf("[default]\naws_access_key_id = AKIA%s\naws_secret_access_key = %s\nregion = eu-west-1\n",
			randomFrom(upperNum, 16), randomFrom(alphaNum+"/+", 40)), nil
	case "pgpass":
		return fmt.Sprintf("db-primary.internal:5432:billing:billing_admin:%s\n", randomFrom(alphaNum, 20)), nil
	case "env":
		return fmt.Sprintf("APP_ENV=production\nDATABASE_URL=postgres://app:%s@db-primary.internal/app\nJWT_SECRET=%s\n",
			randomFrom(alphaNum, 20), randomFrom(alphaNum, 48)), nil
	case "sshkey":
		raw := make([]byte, 1100)
		if _, err := rand.Read(raw); err != nil {
			return "", err
		}
		body := base64.StdEncoding.EncodeToString(append([]byte("openssh-key-v1\x00\x00\x00\x00\x04none"), raw...))
		var b strings.Builder
		b.WriteString("-----BEGIN OPENSSH PRIVATE KEY-----\n")
		for len(body) > 70 {
			b.WriteString(body[:70] + "\n")
			body = body[70:]
		}
		b.WriteString(body + "\n-----END OPENSSH PRIVATE KEY-----\n")
		return b.String(), nil
	}
	return "", fmt.Errorf("unknown decoy kind %q (aws, pgpass, env, sshkey)", kind)
}

func decoyHash(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// plantDecoys makes sure each requested decoy exists and returns the ones that do.
func plantDecoys(specs []string, stateDir string, log *slog.Logger) *decoySet {
	set := &decoySet{files: map[string]decoy{}}
	if len(specs) == 0 {
		return set
	}
	manifest := filepath.Join(stateDir, "decoys.json")
	known := map[string]decoy{}
	if b, err := os.ReadFile(manifest); err == nil {
		_ = json.Unmarshal(b, &known)
	}
	for _, spec := range specs {
		if spec == "none" {
			continue
		}
		path, kind, _ := strings.Cut(spec, "=")
		if path = filepath.Clean(path); !filepath.IsAbs(path) {
			log.Warn("decoy skipped: the path must be absolute", "path", path)
			continue
		}
		if old, ok := known[path]; ok {
			if b, err := os.ReadFile(path); err == nil && decoyHash(b) == old.Hash {
				set.files[path] = old
				continue
			}
		}
		d, err := plantDecoy(path, kind)
		if err != nil {
			log.Warn("decoy not planted", "path", path, "err", err)
			continue
		}
		known[path], set.files[path] = d, d
	}
	b, _ := json.Marshal(known)
	err := os.MkdirAll(stateDir, 0o700)
	if err == nil {
		err = os.WriteFile(manifest, b, 0o600)
	}
	if err != nil {
		log.Warn("decoy list not saved: after a restart these files will not be recognised", "err", err)
	}
	return set
}

func plantDecoy(path, kind string) (decoy, error) {
	content, err := decoyContent(kind)
	if err != nil {
		return decoy{}, err
	}
	dir := filepath.Dir(path)
	parent, err := os.Stat(dir)
	if errors.Is(err, os.ErrNotExist) {
		if parent, err = os.Stat(filepath.Dir(dir)); err != nil {
			return decoy{}, err // one new directory at most: ~/.aws, not a whole tree
		}
		if err = os.Mkdir(dir, 0o700); err != nil {
			return decoy{}, err
		}
		chownLike(dir, parent)
	} else if err != nil {
		return decoy{}, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return decoy{}, err // includes "file exists": never overwrite
	}
	_, err = f.WriteString(content)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path) // the file this call just created
		return decoy{}, err
	}
	chownLike(path, parent)
	days, _ := rand.Int(rand.Reader, big.NewInt(300))
	old := time.Now().Add(-time.Duration(30+days.Int64()) * 24 * time.Hour)
	_ = os.Chtimes(path, old, old)
	return decoy{Path: path, Kind: kind, Hash: decoyHash([]byte(content))}, nil
}

func chownLike(path string, like os.FileInfo) {
	if st, ok := like.Sys().(*syscall.Stat_t); ok {
		_ = os.Lchown(path, int(st.Uid), int(st.Gid))
	}
}

// DecoyCollector confirms on every tick that each decoy is still in place, which is how the
// server knows a decoy is real, and reports one that was changed or removed.
type DecoyCollector struct {
	every        time.Duration
	set          *decoySet
	readsWatched func() bool
	gone         map[string]bool
	confirmed    time.Time // when "still in place" was last said
}

// A changed or removed decoy is looked for more often than "still in place" is said: where the
// kernel audit stream is missing this look is the only notice there is, and it used to come
// after up to five minutes.
const decoyLook = 5 * time.Second

func (c *DecoyCollector) Name() string            { return "decoy" }
func (c *DecoyCollector) Interval() time.Duration { return min(c.every, decoyLook) }

func (c *DecoyCollector) Collect(_ context.Context) ([]Sample, error) {
	if c.gone == nil {
		c.gone = map[string]bool{}
	}
	var out []Sample
	confirm := time.Since(c.confirmed) >= c.every
	if confirm {
		c.confirmed = time.Now()
	}
	for _, p := range c.set.paths() {
		d, _ := c.set.get(p)
		b, err := os.ReadFile(p)
		if err == nil && decoyHash(b) == d.Hash {
			if !confirm && !c.gone[p] {
				continue
			}
			c.gone[p] = false
			out = append(out, Sample{Kind: "audit_event", Payload: map[string]any{"action": "decoy_armed", "path": p,
				"decoy_kind": d.Kind, "reads_watched": c.readsWatched()}})
			continue
		}
		if !c.gone[p] {
			c.gone[p] = true
			op := "modified"
			if errors.Is(err, os.ErrNotExist) {
				op = "deleted"
			}
			out = append(out, Sample{Kind: "audit_event", Payload: map[string]any{"action": "decoy_touched", "path": p,
				"decoy_kind": d.Kind, "change": op}})
		}
	}
	return out, nil
}
