//go:build chain

package main

// The agent's half of services/api/tests/test_autodefense_agent.py: the real Responder against the
// real API over HTTP. Only the edge of the host is played: nft keeps its table in memory, and /proc
// is a folder with one login session in it. The Python test builds this file with -tags chain, runs
// it and talks to it over stdin and stdout.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAgentForTheChain(t *testing.T) {
	cfg := Config{AgentID: os.Getenv("CHAIN_AGENT"), APIURL: os.Getenv("CHAIN_API"), APIToken: os.Getenv("CHAIN_TOKEN"),
		ServerPubKey: os.Getenv("CHAIN_PUBKEY"), StateDir: filepath.Join(t.TempDir(), "state"), QuarantineDir: t.TempDir(),
		CommandTTL: 15 * time.Minute, CommandSkew: 2 * time.Minute, ResponsePoll: time.Second, ResponseWait: 5 * time.Second,
		MendPaths: []string{os.Getenv("CHAIN_MEND")}}
	r, err := newResponder(cfg, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		t.Fatal(err)
	}
	nft, proc := &tableNft{}, &standInProc{t: t, dir: t.TempDir()}
	if err := errors.Join(os.Mkdir(filepath.Join(proc.dir, "self"), 0o755), os.WriteFile(filepath.Join(proc.dir, "self", "sessionid"), []byte("1"), 0o644)); err != nil {
		t.Fatal(err)
	}
	own := []net.Addr{&net.IPNet{IP: net.ParseIP("10.0.0.20"), Mask: net.CIDRMask(24, 32)}}
	r.blocker = &blocker{nft: nft.run, guard: func(ip net.IP) (string, error) {
		return neededAddress(ip, allowSet{V4: []string{"10.0.0.5"}}, own, []net.IP{net.ParseIP("10.0.0.1")}, nil), nil
	}}
	passwd := filepath.Join(proc.dir, "passwd")
	_ = os.WriteFile(passwd, []byte("mallory:x:1001:1001::/h:/bin/sh\n"), 0o644)
	r.freezer = &freezer{proc: proc.dir, kill: proc.kill, self: 900, users: newUserNames(passwd)}
	proc.add(101, "bash", 'S', 5000, 7, 1001)
	proc.add(900, "vyrex-agent", 'S', 100, noSession, noSession)
	r.sensing, r.decoys = true, &decoySet{files: map[string]decoy{"/srv/backup/passwords.txt": {Kind: "text"}}}

	say := func(kind string, v any) {
		raw, _ := json.Marshal(v)
		fmt.Printf("%s %s\n", kind, raw)
	}
	r.emit = func(s Sample) { say("EVENT", map[string]any{"kind": s.Kind, "at": s.At.UTC(), "payload": s.Payload}) }
	ctx, stop := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { r.Run(ctx); close(stopped) }()
	say("READY", true)

	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		switch strings.TrimSpace(in.Text()) {
		case "touch":
			began := time.Now()
			r.See(Sample{Kind: "audit_event", At: began, Payload: map[string]any{"action": "decoy_touched", "path": "/srv/backup/passwords.txt",
				"exe": "/usr/bin/cat", "user": "mallory", "login_user": "mallory", "session": 7, "login_ip": "203.0.113.77", "pid": 101}})
			say("TOUCHED", time.Since(began).Milliseconds())
		case "state":
			r.timed.mu.Lock()
			say("STATE", map[string]any{"table": nft.table, "session": proc.state(101)})
			r.timed.mu.Unlock()
		}
	}
	stop()
	<-stopped
}
