package main

import (
	"context"
	"encoding/json"
	"os/exec"
	"strconv"
	"sync"
	"time"
)

// OsqueryCollector runs a small pack of osquery SQL via `osqueryi --json` and
// ships each result row as an osquery_result sample. This is the pragmatic
// "embed osqueryd" for the MVP: we drive the osquery binary rather than linking
// its Thrift extension API. If osqueryi isn't installed the collector degrades
// gracefully (logs once, emits nothing) so the agent still runs.
//
// Two cadences. Fast-changing state (listening ports, logged-in users) runs every
// tick. The INVENTORY (OS release, kernel, installed packages) runs on start-up and
// then every `inventoryEvery` (default hourly). Before, packages ran every 30 s with
// `LIMIT 100`: that was 288,000 rows a day per host, and still only the first 100
// packages ever reached CVE matching (a Debian host has 400 to 2,000). Now the whole
// list goes, about 1/8 of the old volume at the defaults.
//
// Each inventory run is one SNAPSHOT: its rows carry the same `snapshot` id and the
// run's row count (`snapshot_rows`), so enrichment can tell a complete package list
// from a partly delivered one and assess the CURRENT versions, not whatever was seen
// in the last two days.
type OsqueryCollector struct {
	every          time.Duration
	inventoryEvery time.Duration
	bin            string
	queries        map[string]string // every tick
	inventory      map[string]string // start-up, then every inventoryEvery
	lastInventory  time.Time
	now            func() time.Time
	run            func(ctx context.Context, path, query string) ([]map[string]any, error)
	warnOne        sync.Once
	log            interface{ Warn(string, ...any) }
}

func newOsqueryCollector(every, inventoryEvery time.Duration, log interface {
	Warn(string, ...any)
}) *OsqueryCollector {
	c := &OsqueryCollector{
		every:          every,
		inventoryEvery: inventoryEvery,
		bin:            "osqueryi",
		log:            log,
		now:            time.Now,
		queries: map[string]string{
			"listening_ports": "SELECT pid, port, protocol, address FROM listening_ports LIMIT 50;",
			"logged_in_users": "SELECT user, host, tty, time FROM logged_in_users LIMIT 50;",
		},
		inventory: map[string]string{
			// codename/major/minor: enrichment needs the release to check distro backports.
			"os_version":  "SELECT name, version, platform, codename, major, minor FROM os_version;",
			"kernel_info": "SELECT version, arguments FROM kernel_info;",
			// source: distro fixes are published per SOURCE package (glibc, not libc6).
			"deb_packages": "SELECT name, version, source, arch FROM deb_packages;",
		},
	}
	c.run = c.runOsquery
	return c
}

func (c *OsqueryCollector) Name() string            { return "osquery" }
func (c *OsqueryCollector) Interval() time.Duration { return c.every }

func (c *OsqueryCollector) Collect(ctx context.Context) ([]Sample, error) {
	path, err := exec.LookPath(c.bin)
	if err != nil {
		c.warnOne.Do(func() { c.log.Warn("osqueryi not found; osquery collector disabled", "bin", c.bin) })
		return nil, nil
	}
	return c.collect(ctx, path), nil
}

func (c *OsqueryCollector) collect(ctx context.Context, path string) []Sample {
	out := c.runPack(ctx, path, c.queries, nil)
	now := c.now()
	if c.lastInventory.IsZero() || now.Sub(c.lastInventory) >= c.inventoryEvery {
		snap := strconv.FormatInt(now.UnixNano(), 36)
		inv := c.runPack(ctx, path, c.inventory, &snap)
		out = append(out, inv...)
		// Only a run that produced the package list counts. Advancing the clock after a
		// failed run (osqueryi locked or slow, the 30 s timeout on deb_packages) used to leave
		// the host with no package snapshot for a whole interval, so enrichment could neither
		// assess it nor auto-resolve its findings (review finding). Retry on the next tick.
		if hasQuery(inv, "deb_packages") {
			c.lastInventory = now
		}
	}
	return out
}

func hasQuery(samples []Sample, name string) bool {
	for _, s := range samples {
		if s.Payload["query_name"] == name {
			return true
		}
	}
	return false
}

func (c *OsqueryCollector) runPack(ctx context.Context, path string, pack map[string]string, snapshot *string) []Sample {
	var out []Sample
	for name, q := range pack {
		rows, err := c.run(ctx, path, q)
		if err != nil {
			// One bad query shouldn't sink the rest (e.g., a table missing on this OS).
			c.log.Warn("osquery query failed", "query", name, "err", err)
			continue
		}
		for _, row := range rows {
			out = append(out, osqueryRow(name, row, snapshot, len(rows)))
		}
	}
	return out
}

func (c *OsqueryCollector) runOsquery(ctx context.Context, path, query string) ([]map[string]any, error) {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, path, "--json", query)
	stdout, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	var rows []map[string]any
	if err := json.Unmarshal(stdout, &rows); err != nil {
		return nil, err
	}
	return rows, nil
}

func osqueryRow(name string, row map[string]any, snapshot *string, rows int) Sample {
	p := map[string]any{"query_name": name, "columns": row}
	if snapshot != nil {
		p["snapshot"] = *snapshot
		p["snapshot_rows"] = rows
	}
	return Sample{Kind: "osquery_result", Payload: p}
}
