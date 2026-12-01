//go:build lab && linux

package engine

// A lab test, never run in CI: it runs the push cycle against the real zone
// source of the server it runs on, with an in-memory PanelDNS, so a panel's
// zone changes can be watched offline (no enrolment, nothing leaves the
// server). Build it with
//
//	GOOS=linux go test -c -tags lab -o engine-lab ./internal/engine
//
// and run it as the agent user, with the ACLs fix-acls set, on the lab box:
//
//	runuser -u paneldns-agent -- ./engine-lab -test.v -test.run LabWatch -test.timeout 0
//
// It reads ZONE_SOURCE, ZONES_FILE, CHROOT, VIEW, INTERVAL and EXCLUDE from
// PANELDNS_LAB_CONFIG (default /etc/paneldns-agent.conf) and, as the agent
// does, takes the zones from the zone list the root helper writes in
// PANELDNS_LAB_STATE_DIR (default /var/lib/paneldns-agent; run
// `paneldns-agent export-zones` as root first): the agent user never reads
// named.conf (D-45), which is 0640 root:bind on most servers. It runs for
// PANELDNS_LAB_DURATION (default 5m), printing every inventory, zone push
// and deletion with the time it was sent. Make the panel's changes while it
// runs and compare the times.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/config"
	"github.com/hostingsimple/paneldns-agent/internal/protocol"
	"github.com/hostingsimple/paneldns-agent/internal/source"
	"github.com/hostingsimple/paneldns-agent/internal/zonelist"
)

type labAPI struct {
	*fakeAPI
	t *testing.T
}

func (a labAPI) Inventory(ctx context.Context, r *protocol.InventoryRequest) (*protocol.InventoryResponse, error) {
	names := make([]string, 0, len(r.Zones))
	for _, z := range r.Zones {
		names = append(names, z.Name)
	}
	a.t.Logf("%s inventory: %d zones %s", time.Now().UTC().Format(time.TimeOnly), len(names), strings.Join(names, " "))
	return a.fakeAPI.Inventory(ctx, r)
}

func (a labAPI) Zones(ctx context.Context, r *protocol.ZonesRequest) (*protocol.ZonesResponse, error) {
	for _, z := range r.Zones {
		a.t.Logf("%s push %s %s serial %d (%d bytes)", time.Now().UTC().Format(time.TimeOnly), z.Name, z.Hash, z.Serial, len(z.Text))
	}
	return a.fakeAPI.Zones(ctx, r)
}

func (a labAPI) Deletions(ctx context.Context, r *protocol.DeletionsRequest) (*protocol.DeletionsResponse, error) {
	for _, d := range r.Deletions {
		a.t.Logf("%s delete %s", time.Now().UTC().Format(time.TimeOnly), d.Name)
	}
	return a.fakeAPI.Deletions(ctx, r)
}

// labSource is the BIND source as the agent builds it (newSource in
// cmd/paneldns-agent): zones from the root helper's zone list.
func labSource(cfg config.Config) *source.BIND {
	stateDir := os.Getenv("PANELDNS_LAB_STATE_DIR")
	if stateDir == "" {
		stateDir = config.StateDir
	}
	return &source.BIND{ConfFile: cfg.ZonesFile, Chroot: cfg.Chroot, View: cfg.View, ZoneList: zonelist.Path(stateDir),
		Settle: time.Duration(cfg.ZoneSettle) * time.Second}
}

func TestLabWatch(t *testing.T) {
	path := os.Getenv("PANELDNS_LAB_CONFIG")
	if path == "" {
		path = config.DefaultPath
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ZoneSource != config.SourceBIND {
		t.Skipf("ZONE_SOURCE=%s: this lab test reads BIND only", cfg.ZoneSource)
	}
	dur := 5 * time.Minute
	if s := os.Getenv("PANELDNS_LAB_DURATION"); s != "" {
		if dur, err = time.ParseDuration(s); err != nil {
			t.Fatal(err)
		}
	}
	src := labSource(cfg)
	api := labAPI{fakeAPI: newAPI(), t: t}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	interval := time.Duration(cfg.Interval) * time.Second
	e := New(Config{Interval: interval, Resync: time.Duration(cfg.Resync) * time.Second, Exclude: cfg.Exclude, NeedEpoch: true},
		src, api, nil, nil, log)
	t.Logf("%s watching %s (chroot %q) every %s for %s", time.Now().UTC().Format(time.TimeOnly), cfg.ZonesFile, cfg.Chroot, interval, dur)
	ctx, cancel := context.WithTimeout(context.Background(), dur)
	defer cancel()
	e.Run(ctx)
	for name, z := range e.State().Zones {
		if z.Error != "" {
			t.Errorf("%s: %s", name, z.Error)
		}
	}
}

// TestLabReadLoop reads one zone PANELDNS_LAB_READS times (default 60) as
// a push does (engine.Prepare: the source's read with the settle window and
// the re-read check, D-46, then the canonical form), as fast as it can, and
// prints each outcome: accepted (records, serial), put off (being written)
// or failed. Start a panel edit of the zone just before it, e.g. on
// HestiaCP:
//
//	v-add-dns-record admin example.test lab1 A 192.0.2.1 &
//	PANELDNS_LAB_ZONE=example.test ./engine-lab -test.v -test.run LabReadLoop
//
// PANELDNS_LAB_GAP (a duration) spaces the reads out over the edit.
// PANELDNS_LAB_MIN_RECORDS fails the test if an accepted read has fewer
// records (a half-written zone).
func TestLabReadLoop(t *testing.T) {
	path := os.Getenv("PANELDNS_LAB_CONFIG")
	if path == "" {
		path = config.DefaultPath
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	zone := os.Getenv("PANELDNS_LAB_ZONE")
	if zone == "" {
		t.Skip("PANELDNS_LAB_ZONE not set")
	}
	n, minRecords := 60, 0
	fmt.Sscan(os.Getenv("PANELDNS_LAB_READS"), &n)
	fmt.Sscan(os.Getenv("PANELDNS_LAB_MIN_RECORDS"), &minRecords)
	gap, _ := time.ParseDuration(os.Getenv("PANELDNS_LAB_GAP")) // between reads
	src := labSource(cfg)
	ctx := context.Background()
	accepted, putOff, failed := 0, 0, 0
	for i := 0; i < n; i++ {
		if i > 0 {
			time.Sleep(gap)
		}
		l, err := src.List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var ref source.ZoneRef
		for _, z := range l.Zones {
			if z.Name == zone {
				ref = z
			}
		}
		if ref.Name == "" {
			t.Fatalf("zone %s not listed", zone)
		}
		c, _, err := Prepare(ctx, src, ref)
		now := time.Now().UTC().Format("15:04:05.000")
		switch {
		case errors.Is(err, source.ErrUnsettled):
			putOff++
			t.Logf("%s read %2d: put off: %v", now, i+1, err)
		case err != nil:
			failed++
			t.Logf("%s read %2d: failed: %v", now, i+1, err)
		default:
			accepted++
			t.Logf("%s read %2d: accepted: %d records, serial %d, %s", now, i+1, len(c.Lines), c.Serial, c.Hash)
			if len(c.Lines) < minRecords {
				t.Errorf("read %d accepted a zone with %d records, fewer than %d", i+1, len(c.Lines), minRecords)
			}
		}
	}
	t.Logf("%d reads: %d accepted, %d put off, %d failed (settle %ds)", n, accepted, putOff, failed, cfg.ZoneSettle)
}
