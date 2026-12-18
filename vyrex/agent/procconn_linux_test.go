//go:build linux

package main

import (
	"encoding/binary"
	"fmt"
	"syscall"
	"testing"
)

func TestOnlyENOBUFSCountsAsKernelLoss(t *testing.T) {
	if !recvOverflowed(syscall.ENOBUFS) || !recvOverflowed(fmt.Errorf("recvfrom: %w", syscall.ENOBUFS)) {
		t.Fatal("ENOBUFS must count as lost events")
	}
	for _, e := range []error{nil, syscall.EAGAIN, syscall.EINTR} {
		if recvOverflowed(e) {
			t.Fatalf("%v is not a loss", e)
		}
	}
}

func TestParseExecEvents(t *testing.T) {
	ne := binary.NativeEndian
	msg := func(what uint32, tgid uint32) []byte {
		b := make([]byte, nlmsgHdrLen+cnMsgHdrLen+40)
		ne.PutUint32(b[0:], uint32(len(b)))
		ne.PutUint32(b[nlmsgHdrLen:], cnIdxProc)
		p := b[nlmsgHdrLen+cnMsgHdrLen:]
		ne.PutUint32(p[0:], what)
		ne.PutUint32(p[16:], tgid+1) // process_pid (a thread)
		ne.PutUint32(p[20:], tgid)   // process_tgid
		return b
	}
	buf := append(append(msg(0x1, 7), msg(procEventExec, 4242)...), msg(procEventExec, 5)...)
	got := parseExecEvents(buf)
	if len(got) != 2 || got[0] != 4242 || got[1] != 5 {
		t.Fatalf("parsed %v", got)
	}
	if len(parseExecEvents(buf[:10])) != 0 {
		t.Fatal("a truncated datagram must parse to nothing")
	}
}
