package main

import (
	"context"
	"strings"
	"testing"
	"time"
)

type quietLog struct{}

func (quietLog) Warn(string, ...any) {}

// fakeOsquery returns n package rows for deb_packages and one row for anything else,
// and records which queries ran.
func fakeOsquery(c *OsqueryCollector, nPkgs int, ran *[]string) {
	c.run = func(_ context.Context, _ string, q string) ([]map[string]any, error) {
		*ran = append(*ran, q)
		if strings.Contains(q, "deb_packages") {
			rows := make([]map[string]any, nPkgs)
			for i := range rows {
				rows[i] = map[string]any{"name": "pkg" + string(rune('a'+i%26)), "version": "1.0-1"}
			}
			return rows, nil
		}
		return []map[string]any{{"x": "1"}}, nil
	}
}

func byQuery(samples []Sample, name string) []Sample {
	var out []Sample
	for _, s := range samples {
		if s.Payload["query_name"] == name {
			out = append(out, s)
		}
	}
	return out
}

func TestInventoryRunsAtStartThenOnItsOwnSlowCadence(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := newOsqueryCollector(30*time.Second, time.Hour, quietLog{})
	c.now = func() time.Time { return now }
	var ran []string
	fakeOsquery(c, 3, &ran)

	first := c.collect(context.Background(), "osqueryi")
	if len(byQuery(first, "deb_packages")) != 3 || len(byQuery(first, "os_version")) != 1 {
		t.Fatalf("the first collection must include the inventory, got %d samples", len(first))
	}
	now = now.Add(30 * time.Second)
	second := c.collect(context.Background(), "osqueryi")
	if len(byQuery(second, "deb_packages")) != 0 || len(byQuery(second, "listening_ports")) != 1 {
		t.Fatal("within the inventory interval only the fast queries run")
	}
	now = now.Add(time.Hour)
	if len(byQuery(c.collect(context.Background(), "osqueryi"), "deb_packages")) != 3 {
		t.Fatal("the inventory runs again once its interval has passed")
	}
}

func TestEveryInventoryRowCarriesItsSnapshotAndSize(t *testing.T) {
	c := newOsqueryCollector(30*time.Second, time.Hour, quietLog{})
	var ran []string
	fakeOsquery(c, 250, &ran) // more than the old LIMIT 100
	pk := byQuery(c.collect(context.Background(), "osqueryi"), "deb_packages")
	if len(pk) != 250 {
		t.Fatalf("all packages must be shipped, got %d", len(pk))
	}
	snap := pk[0].Payload["snapshot"]
	for _, s := range pk {
		if s.Payload["snapshot"] != snap || s.Payload["snapshot_rows"] != 250 {
			t.Fatalf("row without the run's snapshot id/size: %v", s.Payload)
		}
	}
	if fast := byQuery(c.collect(context.Background(), "osqueryi"), "listening_ports"); len(fast) == 0 ||
		fast[0].Payload["snapshot"] != nil {
		t.Fatal("fast queries are not snapshots")
	}
}

func TestPackageQueryHasNoLimitAndReportsTheSourcePackage(t *testing.T) {
	c := newOsqueryCollector(30*time.Second, time.Hour, quietLog{})
	q := strings.ToUpper(c.inventory["deb_packages"])
	if strings.Contains(q, "LIMIT") || !strings.Contains(q, "SOURCE") {
		t.Fatalf("deb_packages query: %s", q)
	}
	if !strings.Contains(strings.ToUpper(c.inventory["os_version"]), "CODENAME") {
		t.Fatal("os_version must report the release codename")
	}
}

func TestAFailedInventoryIsRetriedOnTheNextTickNotAnHourLater(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := newOsqueryCollector(30*time.Second, time.Hour, quietLog{})
	c.now = func() time.Time { return now }
	c.own = hostFiles{root: t.TempDir()} // no package list of its own: this machine's must not answer
	failing := true
	c.run = func(_ context.Context, _ string, q string) ([]map[string]any, error) {
		if strings.Contains(q, "deb_packages") {
			if failing {
				return nil, context.DeadlineExceeded // osqueryi timed out
			}
			return []map[string]any{{"name": "bash", "version": "5.2-1"}}, nil
		}
		return []map[string]any{{"x": "1"}}, nil
	}
	if len(byQuery(c.collect(context.Background(), "osqueryi"), "deb_packages")) != 0 {
		t.Fatal("the first inventory failed")
	}
	failing = false
	now = now.Add(30 * time.Second)
	if len(byQuery(c.collect(context.Background(), "osqueryi"), "deb_packages")) != 1 {
		t.Fatal("a failed inventory must be retried on the next tick, not an interval later")
	}
	now = now.Add(30 * time.Second)
	if len(byQuery(c.collect(context.Background(), "osqueryi"), "deb_packages")) != 0 {
		t.Fatal("after a successful inventory the slow cadence applies again")
	}
}
