package main

// Standing orders: a reaction two people approved in advance, carried out by the agent itself.
//
// The ordinary path (event, detection, decision, signed command) takes seconds and needs the
// server. A standing order is one signed command, `reflex_arm`, that says "until this date, if
// this happens on this host, do this for so many minutes". The agent keeps the order exactly as
// it was signed, checks the signature again whenever it loads it, and acts the moment its own
// sensor sees the event, with or without the server.
//
// An order can only name the two actions that undo themselves. Anything that cannot be undone
// is refused here, not only on the server.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

const (
	maxReflexMinutes = 60
	maxReflexDays    = 31
	maxReflexPerHour = 3 // per agent: a trigger that keeps firing needs a person, not more reactions
)

var (
	reflexTriggers = map[string]bool{"decoy_touched": true, "sensor_tamper": true}
	reflexActions  = map[string]bool{"ip_block": true, "session_pause": true}
)

type standingOrder struct {
	SignedPayload string `json:"signed_payload"`
	Signature     string `json:"signature"`

	id      int
	trigger string
	do      []string
	minutes float64
	until   time.Time
}

type reflexes struct {
	mu     sync.Mutex
	path   string
	orders map[string]standingOrder // by trigger: a new order for the same trigger replaces the old
	used   []time.Time
	seq    int
}

// readOrder checks what an order asks for. The signature is checked by the caller.
func readOrder(p commandPayload, now time.Time) (standingOrder, string) {
	o := standingOrder{id: p.ActionID}
	o.trigger, _ = p.Params["trigger"].(string)
	if !reflexTriggers[o.trigger] {
		return o, fmt.Sprintf("a standing order cannot watch for %q", o.trigger)
	}
	do, _ := p.Params["do"].([]any)
	for _, d := range do {
		s, _ := d.(string)
		if !reflexActions[s] {
			return o, fmt.Sprintf("a standing order cannot do %q: only actions that undo themselves", s)
		}
		o.do = append(o.do, s)
	}
	if len(o.do) == 0 {
		return o, "a standing order needs at least one action"
	}
	o.minutes, _ = p.Params["minutes"].(float64)
	if o.minutes < 1 || o.minutes > maxReflexMinutes {
		return o, fmt.Sprintf("a standing order acts for 1 to %d minutes", maxReflexMinutes)
	}
	until, _ := p.Params["until"].(string)
	t, err := time.Parse(time.RFC3339Nano, until)
	if err != nil || t.After(now.Add(maxReflexDays*24*time.Hour)) {
		return o, fmt.Sprintf("a standing order needs an end date within %d days", maxReflexDays)
	}
	if !t.After(now) {
		return o, "this standing order has already ended"
	}
	o.until = t
	return o, ""
}

func (r *Responder) loadOrders() {
	x := &reflexes{path: filepath.Join(r.cfg.StateDir, "standing-orders.json"), orders: map[string]standingOrder{}}
	r.reflex = x
	raw, err := os.ReadFile(x.path)
	if err != nil {
		return
	}
	var saved []standingOrder
	if err := json.Unmarshal(raw, &saved); err != nil {
		r.log.Error("standing orders are unreadable: none is in force", "err", err)
		return
	}
	for _, s := range saved {
		var p commandPayload
		sig, err := base64.StdEncoding.DecodeString(s.Signature)
		if err != nil || json.Unmarshal([]byte(s.SignedPayload), &p) != nil {
			continue
		}
		if _, ok := r.keys.verify([]byte(s.SignedPayload), sig); !ok || p.AgentID != r.cfg.AgentID || p.ActionType != "reflex_arm" {
			r.log.Error("a stored standing order does not verify: not in force", "action", p.ActionID)
			continue
		}
		o, why := readOrder(p, r.now())
		if why != "" {
			r.log.Info("a stored standing order is not in force", "action", p.ActionID, "why", why)
			continue
		}
		o.SignedPayload, o.Signature = s.SignedPayload, s.Signature
		x.orders[o.trigger] = o
	}
}

func (x *reflexes) saveLocked() error {
	list := []standingOrder{}
	for _, o := range x.orders {
		list = append(list, o)
	}
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	tmp := x.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, x.path)
}

func (r *Responder) arm(c command, p commandPayload) (bool, string) {
	o, why := readOrder(p, r.now())
	if why != "" {
		return false, why
	}
	if o.trigger == "decoy_touched" && len(r.decoys.paths()) == 0 {
		return false, "this host has no decoy in place (DECOY_FILES): the order could never act"
	}
	if !r.sensing {
		return false, "this agent does not run the kernel sensor (ENABLE_PROCMON, ENABLE_AUDIT): the order could never act"
	}
	o.SignedPayload, o.Signature = c.SignedPayload, c.Signature
	r.reflex.mu.Lock()
	defer r.reflex.mu.Unlock()
	old, had := r.reflex.orders[o.trigger]
	r.reflex.orders[o.trigger] = o
	if err := r.reflex.saveLocked(); err != nil {
		if delete(r.reflex.orders, o.trigger); had {
			r.reflex.orders[o.trigger] = old
		}
		return false, "standing order not saved: " + err.Error()
	}
	return true, fmt.Sprintf("standing order in force until %s: on %s, %v for %d minute(s)",
		o.until.UTC().Format("2006-01-02 15:04 UTC"), o.trigger, o.do, int(o.minutes))
}

func (r *Responder) disarm(params map[string]any) (bool, string) {
	id, _ := params["order"].(float64)
	r.reflex.mu.Lock()
	defer r.reflex.mu.Unlock()
	for t, o := range r.reflex.orders {
		if o.id == int(id) {
			delete(r.reflex.orders, t)
			if err := r.reflex.saveLocked(); err != nil {
				r.reflex.orders[t] = o
				return false, "standing order not removed: " + err.Error()
			}
			return true, fmt.Sprintf("standing order #%d is no longer in force", o.id)
		}
	}
	return true, fmt.Sprintf("standing order #%d was not in force", int(id))
}

// See is called by the sensor with each decoy touch or attempt to blind it, as it happens.
func (r *Responder) See(s Sample) {
	action, _ := s.Payload["action"].(string)
	now := r.now()
	r.reflex.mu.Lock()
	o, ok := r.reflex.orders[action]
	if !ok || !o.until.After(now) {
		r.reflex.mu.Unlock()
		return
	}
	var recent []time.Time
	for _, t := range r.reflex.used {
		if now.Sub(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	r.reflex.used = recent
	limited := len(recent) >= maxReflexPerHour
	if !limited {
		r.reflex.used = append(r.reflex.used, now)
	}
	r.reflex.seq++
	ref := fmt.Sprintf("order-%d-%d-%d", o.id, now.UnixNano(), r.reflex.seq)
	r.reflex.mu.Unlock()

	event := map[string]any{}
	for _, k := range []string{"action", "path", "exe", "cmdline", "user", "login_user", "session", "login_ip", "operation", "pid"} {
		if v, ok := s.Payload[k]; ok {
			event[k] = v
		}
	}
	var done []map[string]any
	act := func(kind string, params map[string]any, ok bool, out string) {
		done = append(done, map[string]any{"ref": ref + "-" + strconv.Itoa(len(done)), "type": kind, "params": params, "ok": ok,
			"output": out, "at": r.now().UTC().Format(time.RFC3339Nano)})
	}
	session, inSession := s.Payload["session"].(int)
	if limited {
		act("none", nil, false, fmt.Sprintf("used %d times in the last hour: a person must look", maxReflexPerHour))
	} else {
		for _, d := range o.do {
			childRef := ref + "-" + strconv.Itoa(len(done))
			switch d {
			case "session_pause": // first in effect: it stops the hands on the keyboard
				if !inSession {
					act(d, nil, false, "the program does not belong to a login session: people must decide")
					continue
				}
				params := map[string]any{"session": float64(session), "user": event["login_user"], "minutes": o.minutes}
				ok, out := r.pause(params, childRef)
				act(d, params, ok, out)
			case "ip_block":
				from, _ := s.Payload["login_ip"].(string)
				if from == "" {
					act(d, nil, false, "no remote address: the session was not opened over the network, or its address is not known")
					continue
				}
				params := map[string]any{"address": from, "minutes": o.minutes}
				ok, out := r.block(params, childRef)
				act(d, params, ok, out)
			}
		}
	}
	seen := s.At
	if seen.IsZero() {
		seen = now
	}
	r.log.Warn("standing order used", "order", o.id, "trigger", action, "results", done)
	r.outbox.add("reflex", map[string]any{"order": o.id, "trigger": action, "event": event, "done": done,
		"event_at": seen.UTC().Format(time.RFC3339Nano), "took_ms": r.now().Sub(seen).Milliseconds()})
	r.flushNotes()
}
