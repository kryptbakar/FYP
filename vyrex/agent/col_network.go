package main

import (
	"context"
	"os"
	"time"
)

// NetworkCollector reports sockets as network_flow samples, from /proc/net: listening TCP ports,
// established TCP connections and UDP sockets that are connected to one address. IPv6 is included,
// and with it the IPv4 connections of programs that use one socket for both families: before
// 2026-12-27 only /proc/net/tcp was read, and those were never seen.
//
// It is a look every few seconds. A connection that opens and closes between two looks is not in
// it: Zeek and Suricata on the mirror port see those, and `make sensor-bridge` brings them in.
type NetworkCollector struct {
	every time.Duration
	max   int
	host  hostFiles
}

func (c *NetworkCollector) Name() string            { return "network" }
func (c *NetworkCollector) Interval() time.Duration { return c.every }

func (c *NetworkCollector) Collect(_ context.Context) ([]Sample, error) {
	host := c.host
	if host.root == "" {
		host.root = "/"
	}
	if _, err := os.Stat(host.path("proc/net/tcp")); err != nil {
		return nil, err
	}
	var all []socket
	serves := map[uint16]bool{}
	for _, table := range []string{"tcp", "tcp6", "udp", "udp6"} {
		for _, s := range host.sockets(table) {
			all = append(all, s)
			if s.proto == "tcp" && s.state == "0A" {
				serves[s.local.Port()] = true
			}
		}
	}
	var away, local, listen []Sample
	seen := map[string]bool{}
	for _, s := range all {
		r := s.remote
		switch {
		case s.state == "0A" && s.proto == "tcp":
			key := "listen|" + s.local.String()
			if !seen[key] {
				seen[key] = true
				listen = append(listen, flow("tcp", "inbound", s.local.Addr().String(), int(s.local.Port()), "0.0.0.0", 0))
			}
		case s.state == "01" && r.Port() != 0 && !r.Addr().IsUnspecified():
			// Somebody connected to a port this host serves. It used to be reported as this host
			// calling out, so a visitor with an unlucky port number looked like a beacon.
			way := "outbound"
			if s.proto == "tcp" && serves[s.local.Port()] {
				way = "inbound"
			}
			f := flow(s.proto, way, s.local.Addr().String(), int(s.local.Port()), r.Addr().String(), int(r.Port()))
			if r.Addr().IsLoopback() {
				local = append(local, f)
			} else {
				away = append(away, f)
			}
		}
	}
	// On a busy server the limit cuts off what matters least, not what comes last in the file.
	out := append(append(away, listen...), local...)
	if len(out) > c.max {
		out = out[:c.max]
	}
	return out, nil
}

func flow(proto, direction, localIP string, localPort int, remoteIP string, remotePort int) Sample {
	return Sample{Kind: "network_flow", Payload: map[string]any{
		"proto":       proto,
		"direction":   direction,
		"local_ip":    localIP,
		"local_port":  localPort,
		"remote_ip":   remoteIP,
		"remote_port": remotePort,
	}}
}
