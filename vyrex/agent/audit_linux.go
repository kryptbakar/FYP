//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// The Linux Audit netlink protocol (kernel/audit.c), without cgo or libaudit.
const (
	netlinkAudit     = 9
	auditGet         = 1000
	auditSet         = 1001
	auditAddRule     = 1011
	auditDelRule     = 1012
	auditGroupLog    = 1 // AUDIT_NLGRP_READLOG
	statusEnabled    = 1
	statusPID        = 4
	statusRate       = 8
	statusBacklog    = 16
	statusWait       = 32
	auditBacklogSize = 8192
	nlmFRequest      = 1
	nlmFAck          = 4
)

// auditControl sends control requests and waits for the kernel's answer.
type auditControl struct {
	mu  sync.Mutex
	fd  int
	seq uint32
}

type auditStatus struct{ mask, enabled, failure, pid, rate, backlogLimit, lost, backlog, version, wait uint32 }

func (c *auditControl) request(typ uint16, payload []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ne := binary.NativeEndian
	c.seq++
	msg := make([]byte, nlmsgHdrLen, nlmsgHdrLen+len(payload)+3)
	msg = append(msg, payload...)
	for len(msg)%4 != 0 {
		msg = append(msg, 0)
	}
	ne.PutUint32(msg[0:], uint32(nlmsgHdrLen+len(payload)))
	ne.PutUint16(msg[4:], typ)
	ne.PutUint16(msg[6:], nlmFRequest|nlmFAck)
	ne.PutUint32(msg[8:], c.seq)
	if err := syscall.Sendto(c.fd, msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, err
	}
	var data []byte
	acked := false // the kernel answers a status request from a thread of its own, before or after the acknowledgement
	buf := make([]byte, 16<<10)
	for tries := 0; tries < 50; tries++ {
		n, _, err := syscall.Recvfrom(c.fd, buf, 0)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if n < nlmsgHdrLen || ne.Uint32(buf[8:]) != c.seq {
			continue
		}
		body := append([]byte(nil), buf[nlmsgHdrLen:n]...)
		if ne.Uint16(buf[4:]) != syscall.NLMSG_ERROR {
			if data = body; acked {
				return data, nil
			}
			continue
		}
		if len(body) >= 4 {
			if e := int32(ne.Uint32(body)); e != 0 {
				return nil, syscall.Errno(-e)
			}
		}
		if typ == auditGet && data == nil {
			acked = true
			continue
		}
		return data, nil
	}
	return nil, errors.New("no acknowledgement from the kernel")
}

func (c *auditControl) status() (auditStatus, error) {
	var s auditStatus
	b, err := c.request(auditGet, nil)
	if err != nil {
		return s, err
	}
	for i, p := range []*uint32{&s.mask, &s.enabled, &s.failure, &s.pid, &s.rate, &s.backlogLimit, &s.lost, &s.backlog, &s.version, &s.wait} {
		if len(b) >= (i+1)*4 {
			*p = binary.NativeEndian.Uint32(b[i*4:])
		}
	}
	return s, nil
}

func (c *auditControl) set(mask, value uint32) error {
	b := make([]byte, 44)
	ne := binary.NativeEndian
	ne.PutUint32(b, mask)
	off := map[uint32]int{statusEnabled: 4, statusPID: 12, statusRate: 16, statusBacklog: 20, statusWait: 36}[mask]
	ne.PutUint32(b[off:], value)
	_, err := c.request(auditSet, b)
	return err
}

func bootID() string {
	b, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(b))
}

func auditSocket(groups uint32, rcvbuf int) (int, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkAudit)
	if err != nil {
		return -1, fmt.Errorf("audit socket: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: groups}); err != nil {
		syscall.Close(fd)
		return -1, fmt.Errorf("audit bind: %w", err)
	}
	const soRcvbufForce = 33
	if syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, soRcvbufForce, rcvbuf) != nil {
		_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, rcvbuf)
	}
	tv := syscall.Timeval{Sec: 1}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	return fd, nil
}

// startAudit turns kernel auditing on, loads the agent's rules and feeds every record to asm
// until ctx ends. When ctx ends it removes its rules and registration, then closes closed.
//
// If no audit daemon is registered the agent registers itself, so that records do not go to the
// kernel log. If one is (auditd), the agent leaves it alone and listens on the read-only
// multicast group beside it; auditd then also logs what the agent's rules select.
// The kernel never waits for the agent (backlog_wait_time 0): under a flood records are lost
// and counted, and the host is not slowed down.
func startAudit(ctx context.Context, asm *auditAssembler, opt auditOptions, onOverflow func(), log *slog.Logger) (*auditSource, error) {
	if hostSyscalls.arch == 0 {
		return nil, errors.New("no audit syscall table for this architecture")
	}
	cfd, err := auditSocket(0, 1<<20)
	if err != nil {
		return nil, err
	}
	ctl := &auditControl{fd: cfd}
	st, err := ctl.status()
	if err != nil {
		syscall.Close(cfd)
		return nil, fmt.Errorf("audit status (needs CAP_AUDIT_CONTROL): %w", err)
	}
	daemon := st.pid != 0 && syscall.Kill(int(st.pid), 0) == nil
	groups := uint32(0)
	if daemon {
		groups = auditGroupLog
	}
	dfd, err := auditSocket(groups, 16<<20)
	if err != nil {
		syscall.Close(cfd)
		return nil, err
	}
	data := &auditControl{fd: dfd}
	fail := func(e error) (*auditSource, error) {
		syscall.Close(dfd)
		syscall.Close(cfd)
		return nil, e
	}
	// load adds a rule. One that must come first is taken out before, because the kernel would
	// not recognise it as a duplicate.
	load := func(b []byte) error {
		if plain := loadedForm(b); !bytes.Equal(plain, b) {
			_, _ = ctl.request(auditDelRule, plain)
		}
		_, err := ctl.request(auditAddRule, b)
		return err
	}
	var rules [][]byte
	locked := st.enabled == 2 // configuration is immutable until reboot: use what is loaded
	if !locked {
		// A killed agent leaves its "ignore this process" rules behind. Its process id will be
		// given to another program, which must not inherit them.
		// The file is removed at an orderly stop, so finding it also means nobody stopped the
		// last agent: it was killed (or it crashed). After a restart of the host that says nothing.
		if b, err := os.ReadFile(opt.pidFile); err == nil {
			pid, boot, _ := strings.Cut(strings.TrimSpace(string(b)), " ")
			if old, _ := strconv.Atoi(pid); old > 0 && boot == bootID() {
				asm.agentKilled(old, time.Now())
				for _, r := range auditSyscallRules(hostSyscalls, old) {
					if r.namesProcess(old) {
						_, _ = ctl.request(auditDelRule, loadedForm(r.encode()))
					}
				}
			}
		}
		if err := os.WriteFile(opt.pidFile, []byte(strconv.Itoa(os.Getpid())+" "+bootID()), 0o600); err != nil {
			log.Warn("audit process file not written", "err", err)
		}
		for _, r := range auditSyscallRules(hostSyscalls, os.Getpid()) {
			b := r.encode()
			if err := load(b); err != nil && !errors.Is(err, syscall.EEXIST) {
				log.Warn("audit rule refused", "err", err, "key", r.key())
				continue
			}
			rules = append(rules, b)
		}
		if len(rules) < 3 {
			return fail(errors.New("the kernel accepted no audit rules"))
		}
		_ = ctl.set(statusBacklog, max(st.backlogLimit, auditBacklogSize))
		_ = ctl.set(statusWait, 0)
	}
	if !daemon {
		// Registration binds the kernel to the socket that sends it, so it goes out on the data one.
		if err := data.set(statusPID, uint32(os.Getpid())); err != nil {
			return fail(fmt.Errorf("register for audit records: %w", err))
		}
	}
	if st.enabled == 0 {
		if err := ctl.set(statusEnabled, 1); err != nil {
			return fail(fmt.Errorf("enable auditing: %w", err))
		}
	}
	log.Info("audit source", "beside_auditd", daemon, "locked", locked, "syscall_rules", len(rules))

	var rulesMu sync.Mutex
	watched := map[auditWatch]bool{}
	addWatches := func() {
		rulesMu.Lock()
		defer rulesMu.Unlock()
		for _, w := range auditWatches(opt.read, opt.write) {
			if watched[w] {
				continue
			}
			b := w.rule().encode()
			_, err := ctl.request(auditAddRule, b)
			watched[w] = true
			if err != nil && !errors.Is(err, syscall.EEXIST) {
				log.Warn("audit watch refused", "path", w.path, "err", err)
				continue
			}
			rules = append(rules, b)
		}
	}
	// repair undoes what blinds the sensor. Adding a rule that is still loaded is refused as a
	// duplicate, so all of them are simply loaded again. A configuration locked by someone else
	// (enabled 2) stays as it is until the host restarts: that can only be reported.
	repair := func(why string) (missing int) {
		rulesMu.Lock()
		defer rulesMu.Unlock()
		now, err := ctl.status()
		if err != nil || now.enabled == 2 {
			return 0
		}
		if now.enabled == 0 {
			_ = ctl.set(statusEnabled, 1)
		}
		if !daemon {
			_ = ctl.set(statusRate, 0)
			_ = ctl.set(statusBacklog, max(now.backlogLimit, auditBacklogSize))
		}
		restored := 0
		for _, b := range rules {
			switch err := load(b); {
			case err == nil:
				restored++
			case errors.Is(err, syscall.ENOENT):
				missing++
			}
		}
		log.Warn("audit sensor restored", "why", why, "was_enabled", now.enabled, "rules_put_back", restored, "paths_missing", missing)
		return missing
	}
	// watchdog catches what the kernel did not announce: it logs nothing while auditing is off.
	lockSeen := false
	watchdog := func() {
		now, err := ctl.status()
		switch {
		case err != nil:
		case now.enabled == 0:
			asm.tamper("audit_disabled", time.Now())
		case now.enabled == 2 && !lockSeen:
			lockSeen = true
			asm.tamper("audit_locked", time.Now())
		case !daemon && now.rate > 0:
			asm.tamper("rate_limited", time.Now())
		case !daemon && now.backlogLimit < 64:
			asm.tamper("backlog_shrunk", time.Now())
		}
	}
	var stopping atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 64<<10)
		for !stopping.Load() {
			n, _, err := syscall.Recvfrom(dfd, buf, 0)
			if err != nil || n <= nlmsgHdrLen {
				if recvOverflowed(err) {
					onOverflow()
				}
				continue
			}
			typ := binary.NativeEndian.Uint16(buf[4:])
			if typ < 1100 { // acknowledgements and control answers
				continue
			}
			// One record per datagram. The header's length field is not used: the kernel has
			// counted it with and without the header in different versions.
			asm.add(typ, string(buf[nlmsgHdrLen:n]))
		}
	}()
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		w := time.NewTicker(5 * time.Second)
		defer w.Stop()
		if !locked {
			addWatches()
			log.Info("audit watches loaded", "watches", len(watched))
		}
		again := 0 // minutes left in which a deleted directory may come back
		for {
			select {
			case <-t.C:
				if !locked {
					addWatches() // a new user's home, a file created since
					if again > 0 {
						if again--; repair("watched directory missing") == 0 {
							again = 0
						}
					}
				}
			case <-asm.unwatched:
				if !locked {
					time.Sleep(time.Second) // deleted and made again, as "rm -rf dir; mkdir dir" does
					if repair("watched directory deleted") > 0 {
						again = 60
					}
				}
			case <-w.C:
				if !locked {
					watchdog()
				}
			case <-asm.tampered:
				if !locked {
					time.Sleep(200 * time.Millisecond) // let "auditctl -D" finish removing
					repair("tampered with")
				}
			case <-ctx.Done():
				if !locked {
					for _, b := range rules {
						// More than once: a directory deleted and made again can leave its rule double.
						for i := 0; i < 4; i++ {
							if _, err := ctl.request(auditDelRule, loadedForm(b)); err != nil {
								break
							}
						}
					}
				}
				if !daemon {
					_ = ctl.set(statusPID, 0)
				}
				if !locked && st.enabled == 0 {
					_ = ctl.set(statusEnabled, 0)
				}
				if !locked {
					_ = os.Remove(opt.pidFile)
				}
				stopping.Store(true)
				<-done
				syscall.Close(dfd)
				syscall.Close(cfd)
				return
			}
		}
	}()
	return &auditSource{lost: func() (uint32, error) { s, err := ctl.status(); return s.lost, err }, closed: closed}, nil
}
