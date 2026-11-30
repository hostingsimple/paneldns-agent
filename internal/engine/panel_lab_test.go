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
// PANELDNS_LAB_CONFIG (default /etc/paneldns-agent.conf) and runs for
// PANELDNS_LAB_DURATION (default 5m), printing every inventory, zone push
// and deletion with the time it was sent. Make the panel's changes while it
// runs and compare the times.

import (
	"context"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/config"
	"github.com/hostingsimple/paneldns-agent/internal/protocol"
	"github.com/hostingsimple/paneldns-agent/internal/source"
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
	src := &source.BIND{ConfFile: cfg.ZonesFile, Chroot: cfg.Chroot, View: cfg.View}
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
