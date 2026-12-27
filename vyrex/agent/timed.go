package main

// The record of actions that end by themselves (ip_block, session_pause), and the loop that
// ends them. It is on disk, so a restart or a reboot neither forgets a frozen session nor drops
// a block early: what is still due is put back, what is overdue is undone at once.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type timedAction struct {
	Type    string       `json:"type"`   // ip_block | session_pause
	Target  string       `json:"target"` // the address, or the session number
	User    string       `json:"user,omitempty"`
	Started time.Time    `json:"started"`
	Until   time.Time    `json:"until"`
	Refs    []string     `json:"refs"` // server action ids, or a standing order's own references
	Procs   []frozenProc `json:"procs,omitempty"`
}

type timedStore struct {
	mu    sync.Mutex
	path  string
	items map[string]timedAction // "ip_block 203.0.113.5" -> record
}

func loadTimed(dir string) (*timedStore, error) {
	s := &timedStore{path: filepath.Join(dir, "timed-actions.json"), items: map[string]timedAction{}}
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err == nil {
		err = json.Unmarshal(raw, &s.items)
	}
	return s, err
}

func (s *timedStore) save() error {
	raw, err := json.Marshal(s.items)
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *timedStore) blocks(now time.Time) map[string]time.Time {
	out := map[string]time.Time{}
	for _, a := range s.items {
		if a.Type == "ip_block" && a.Until.After(now) {
			out[a.Target] = a.Until
		}
	}
	return out
}

func ipString(raw []byte) string {
	ip := net.IP(raw)
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}

func sleepBriefly() { time.Sleep(25 * time.Millisecond) }

func endText(t time.Time) string { return t.UTC().Format("15:04:05") + " UTC" }

// block starts or extends a block. ref names the request it belongs to.
func (r *Responder) block(params map[string]any, ref string) (bool, string) {
	ip, why := blockAddress(params)
	if why != "" {
		return false, why
	}
	for_, why := timedMinutes(params)
	if why != "" {
		return false, why
	}
	need, err := r.blocker.guard(ip)
	if err != nil {
		return false, "cannot check whether this host needs the address: " + err.Error()
	}
	if need != "" {
		return false, fmt.Sprintf("refusing to block %s: %s", ip, need)
	}
	s, now := r.timed, r.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	key := "ip_block " + ip.String()
	old, had := s.items[key]
	if !had && len(s.blocks(now)) >= maxBlocks {
		return false, fmt.Sprintf("%d addresses are blocked already: refusing more", maxBlocks)
	}
	a := timedAction{Type: "ip_block", Target: ip.String(), Started: now, Until: now.Add(for_), Refs: []string{ref}}
	if had && old.Until.After(now) {
		a.Started, a.Refs = old.Started, append(old.Refs, ref)
		if old.Until.After(a.Until) {
			a.Until = old.Until // never shorten a block that is already in force
		}
	}
	s.items[key] = a
	if err := s.save(); err != nil {
		r.putBack(key, old, had)
		return false, "cannot record when the block ends, refusing to start it: " + err.Error()
	}
	if err := r.blocker.apply(s.blocks(now), now); err != nil {
		r.putBack(key, old, had)
		_ = s.save()
		return false, err.Error()
	}
	return true, fmt.Sprintf("blocked %s in both directions until %s (nftables table inet %s, read back; the kernel ends it by itself)",
		ip, endText(a.Until), blockTable)
}

func (r *Responder) putBack(key string, old timedAction, had bool) {
	if had {
		r.timed.items[key] = old
	} else {
		delete(r.timed.items, key)
	}
}

// pause freezes a login session until its time is up.
func (r *Responder) pause(params map[string]any, ref string) (bool, string) {
	session, why := sessionParam(params)
	if why != "" {
		return false, why
	}
	for_, why := timedMinutes(params)
	if why != "" {
		return false, why
	}
	user, _ := params["user"].(string)
	s, now := r.timed, r.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	key := fmt.Sprintf("session_pause %d", session)
	procs, what, err := r.freezer.Pause(session, user)
	if err != nil {
		return false, err.Error()
	}
	a := timedAction{Type: "session_pause", Target: fmt.Sprint(session), User: user, Started: now, Until: now.Add(for_),
		Refs: []string{ref}, Procs: procs}
	if old, had := s.items[key]; had {
		a.Started, a.Refs, a.Procs = old.Started, append(old.Refs, ref), append(old.Procs, procs...)
		if old.Until.After(a.Until) {
			a.Until = old.Until
		}
	}
	s.items[key] = a
	if err := s.save(); err != nil {
		r.freezer.Resume(procs)
		delete(s.items, key)
		return false, "cannot record when the pause ends, so it was undone: " + err.Error()
	}
	return true, fmt.Sprintf("%s until %s; nothing was ended, and it wakes by itself", what, endText(a.Until))
}

// lift ends a timed action early, by its target.
func (r *Responder) lift(kind, target, how string) (bool, string) {
	s, now := r.timed, r.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	key := kind + " " + target
	a, ok := s.items[key]
	if !ok {
		return true, target + ": nothing in force (it has already ended)"
	}
	if how == "expired" && a.Until.After(now) {
		return true, target + ": extended meanwhile"
	}
	delete(s.items, key)
	out := ""
	if kind == "ip_block" {
		if err := r.blocker.apply(s.blocks(now), now); err != nil {
			s.items[key] = a
			return false, err.Error()
		}
		out = "no longer blocking " + target
	} else {
		woken, gone := r.freezer.Resume(a.Procs)
		out = fmt.Sprintf("login session %s is running again (%d process(es) woken, %d had ended)", target, woken, gone)
	}
	if err := s.save(); err != nil {
		r.log.Warn("timed action ended, but the record was not saved", "target", target, "err", err)
	}
	for _, ref := range a.Refs {
		r.outbox.add("ended", map[string]any{"ref": ref, "how": how, "output": out, "at": now.UTC().Format(time.RFC3339Nano)})
	}
	return true, out
}

// cannot says which timed actions would fail on this host, so that people learn it from the health
// page and not from an attack. Looked up again every ten minutes: nft may be installed later.
func (r *Responder) cannot() string {
	if r.cannotAt.IsZero() || r.now().Sub(r.cannotAt) > 10*time.Minute {
		var out []string
		if r.blocker != nil {
			why := ""
			if _, err := r.blocker.nft("", "--version"); err != nil {
				why = "nft is not installed"
			} else if _, err := r.blocker.nft("", "list", "tables"); err != nil {
				why = "no right to change the firewall"
			}
			if why != "" {
				out = append(out, "ip_block="+why, "network_isolate="+why)
			}
		}
		if _, err := r.look("usermod"); err != nil {
			out = append(out, "user_disable=usermod is not installed")
		}
		if !r.cfg.HuntEnabled {
			out = append(out, "hunt=hunts are switched off on this host (HUNT_ENABLED)")
		} else if _, err := r.look("osqueryi"); err != nil {
			out = append(out, "hunt_osquery=osquery is not installed")
		}
		if r.freezer != nil {
			if _, err := os.Stat(filepath.Join(r.freezer.proc, "self", "sessionid")); err != nil {
				out = append(out, "session_pause=this kernel keeps no login session numbers")
			}
		}
		r.cannotText, r.cannotAt = strings.Join(out, ";"), r.now()
	}
	return r.cannotText
}

// endDue undoes everything whose time is up.
func (r *Responder) endDue() {
	r.timed.mu.Lock()
	var due []timedAction
	for _, a := range r.timed.items {
		if !a.Until.After(r.now()) {
			due = append(due, a)
		}
	}
	r.timed.mu.Unlock()
	for _, a := range due {
		if ok, out := r.lift(a.Type, a.Target, "expired"); !ok {
			r.log.Error("could not end a timed action; trying again", "type", a.Type, "target", a.Target, "why", out)
		} else {
			r.log.Info("timed action ended", "type", a.Type, "target", a.Target, "result", out)
		}
	}
}

// watchTimed puts blocks back after a restart (a reboot empties the firewall) and then ends each
// action on time.
func (r *Responder) watchTimed(ctx context.Context) {
	r.endDue()
	r.timed.mu.Lock()
	if now := r.now(); len(r.timed.blocks(now)) > 0 {
		if err := r.blocker.apply(r.timed.blocks(now), now); err != nil {
			r.log.Error("could not put the blocks back after a restart", "err", err)
		}
	}
	r.timed.mu.Unlock()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.endDue()
		}
	}
}
