//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"syscall"
	"time"
)

// Linux process-event connector (drivers/connector/cn_proc.c), read without cgo.
const (
	netlinkConnector  = 11         // NETLINK_CONNECTOR
	cnIdxProc         = 1          // CN_IDX_PROC
	cnValProc         = 1          // CN_VAL_PROC
	procCnMcastListen = 1          // PROC_CN_MCAST_LISTEN
	procCnMcastIgnore = 2          // PROC_CN_MCAST_IGNORE
	procEventExec     = 0x00000002 // PROC_EVENT_EXEC
	nlmsgHdrLen       = 16
	cnMsgHdrLen       = 20 // struct cn_msg: cb_id{idx,val} seq ack len(u16) flags(u16)
)

// startProcConnector subscribes to exec events and calls onExec(tgid, time) for each one
// from a background goroutine until ctx ends. It returns an error if the socket cannot be
// opened, bound or subscribed (for example, without CAP_NET_ADMIN).
func startProcConnector(ctx context.Context, onExec func(tgid int, at time.Time)) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, netlinkConnector)
	if err != nil {
		return fmt.Errorf("netlink socket: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: cnIdxProc}); err != nil {
		syscall.Close(fd)
		return fmt.Errorf("netlink bind (needs CAP_NET_ADMIN): %w", err)
	}
	// A large receive buffer: exec storms (a build, a package upgrade) must not overflow it.
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4<<20)
	if err := sendMcast(fd, procCnMcastListen); err != nil {
		syscall.Close(fd)
		return fmt.Errorf("subscribe to process events: %w", err)
	}
	// Wake the blocking read once a second so ctx cancellation is noticed.
	tv := syscall.Timeval{Sec: 1}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	go func() {
		defer syscall.Close(fd)
		defer sendMcast(fd, procCnMcastIgnore) //nolint:errcheck
		buf := make([]byte, 64<<10)
		for ctx.Err() == nil {
			n, _, err := syscall.Recvfrom(fd, buf, 0)
			if err != nil || n <= 0 {
				continue // timeout (EAGAIN), ENOBUFS after an overflow, or EINTR
			}
			now := time.Now()
			for _, tgid := range parseExecEvents(buf[:n]) {
				onExec(tgid, now)
			}
		}
	}()
	return nil
}

func sendMcast(fd int, op uint32) error {
	msg := make([]byte, nlmsgHdrLen+cnMsgHdrLen+4)
	ne := binary.NativeEndian
	ne.PutUint32(msg[0:], uint32(len(msg)))      // nlmsg_len
	ne.PutUint16(msg[4:], syscall.NLMSG_DONE)    // nlmsg_type
	ne.PutUint32(msg[8:], 1)                     // nlmsg_seq
	ne.PutUint32(msg[nlmsgHdrLen+0:], cnIdxProc) // cn_msg.id.idx
	ne.PutUint32(msg[nlmsgHdrLen+4:], cnValProc) // cn_msg.id.val
	ne.PutUint16(msg[nlmsgHdrLen+16:], 4)        // cn_msg.len
	ne.PutUint32(msg[nlmsgHdrLen+cnMsgHdrLen:], op)
	return syscall.Sendto(fd, msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK})
}

// parseExecEvents returns the process ids (tgids) of every PROC_EVENT_EXEC in a datagram.
// struct proc_event: what(u32) cpu(u32) timestamp_ns(u64) then, for exec,
// process_pid(u32) process_tgid(u32).
func parseExecEvents(b []byte) []int {
	ne := binary.NativeEndian
	var out []int
	for len(b) >= nlmsgHdrLen {
		l := int(ne.Uint32(b[0:]))
		if l < nlmsgHdrLen || l > len(b) {
			break
		}
		ev := b[nlmsgHdrLen:l]
		if len(ev) >= cnMsgHdrLen+24 && ne.Uint32(ev[0:]) == cnIdxProc {
			p := ev[cnMsgHdrLen:]
			if ne.Uint32(p[0:]) == procEventExec {
				out = append(out, int(ne.Uint32(p[20:])))
			}
		}
		step := (l + 3) &^ 3 // NLMSG_ALIGN
		if step >= len(b) {
			break
		}
		b = b[step:]
	}
	return out
}
