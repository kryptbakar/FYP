package main

// Notes the agent owes the server: "that block has ended", "a standing order was used". They are
// kept on disk and sent in order, so nothing the agent did while it was cut off goes unreported.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
)

const maxNotes = 2000

type note struct {
	Kind string         `json:"kind"` // ended | reflex | result
	Body map[string]any `json:"body"`
	seq  int            // which note this is, so that the one removed is the one that was sent
}

type outbox struct {
	mu    sync.Mutex
	path  string
	notes []note
	seq   int
	log   *slog.Logger

	sending sync.Mutex // one sender at a time: the command loop and the sensor both send
}

func loadOutbox(dir string, log *slog.Logger) *outbox {
	o := &outbox{path: filepath.Join(dir, "notes.json"), log: log}
	if raw, err := os.ReadFile(o.path); err == nil {
		if err := json.Unmarshal(raw, &o.notes); err != nil {
			log.Error("unsent notes are unreadable and were dropped", "err", err)
		}
		for i := range o.notes {
			o.seq++
			o.notes[i].seq = o.seq
		}
	}
	return o
}

func (o *outbox) saveLocked() {
	raw, err := json.Marshal(o.notes)
	if err == nil {
		tmp := o.path + ".tmp"
		if err = os.WriteFile(tmp, raw, 0o600); err == nil {
			err = os.Rename(tmp, o.path)
		}
	}
	if err != nil {
		o.log.Error("notes for the server not saved: a restart would lose them", "err", err)
	}
}

func (o *outbox) add(kind string, body map[string]any) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.seq++
	o.notes = append(o.notes, note{Kind: kind, Body: body, seq: o.seq})
	if len(o.notes) > maxNotes {
		o.log.Error("too many unsent notes: the oldest is dropped")
		o.notes = o.notes[1:]
	}
	o.saveLocked()
}

// hasResult reports whether the result of this action is still waiting to be sent.
func (o *outbox) hasResult(actionID int) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, n := range o.notes {
		if n.Kind == "result" && n.Body["action_id"] == strconv.Itoa(actionID) {
			return true
		}
	}
	return false
}

// first returns the oldest unsent note.
func (o *outbox) first() (note, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.notes) == 0 {
		return note{}, false
	}
	return o.notes[0], true
}

// flushNotes sends what is waiting. It never waits for another sender: that one also takes the
// notes added meanwhile, because it looks again after it has let go of the lock.
func (r *Responder) flushNotes() {
	for {
		if _, waiting := r.outbox.first(); !waiting || !r.outbox.sending.TryLock() {
			return
		}
		took := r.sendNotes()
		r.outbox.sending.Unlock()
		if !took {
			return
		}
	}
}

// sendNotes sends notes in order and stops at the first the server did not take (false). A note the
// server refuses as wrong (4xx) is dropped and logged: sending it again cannot help.
func (r *Responder) sendNotes() bool {
	for {
		n, ok := r.outbox.first()
		if !ok {
			return true
		}
		if n.Kind == "result" {
			text, _ := n.Body["action_id"].(string)
			if id, err := strconv.Atoi(text); err == nil && !r.sendResult(id, map[string]any{"status": n.Body["status"], "output": n.Body["output"]}) {
				return false
			}
			r.outbox.drop(n)
			continue
		}
		body, _ := json.Marshal(n.Body)
		req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("%s/v1/agents/%s/%s", r.cfg.APIURL, r.cfg.AgentID, n.Kind), bytes.NewReader(body))
		if err != nil {
			return false
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+r.cfg.APIToken)
		resp, err := r.client.Do(req)
		if err != nil {
			return false
		}
		resp.Body.Close()
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusTooManyRequests {
			return false
		}
		if resp.StatusCode >= 400 {
			r.log.Warn("the server refused a note", "kind", n.Kind, "status", resp.StatusCode)
		}
		r.outbox.drop(n)
	}
}

// drop removes this note, unless a full box pushed it out while it was being sent.
func (o *outbox) drop(n note) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.notes) > 0 && o.notes[0].seq == n.seq {
		o.notes = o.notes[1:]
		o.saveLocked()
	}
}
