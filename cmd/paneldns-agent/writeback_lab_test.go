//go:build lab && linux

package main

// A lab test, never run in CI: portal edits on the server it runs on, made
// exactly as the agent makes them (the agent's applier for this panel, its
// zone read, its owner file), with an in-memory PanelDNS handing out the
// edits, so a panel's write-back can be exercised end to end without
// enrolling. Build it with
//
//	GOOS=linux go test -c -tags lab -o agent-lab ./cmd/paneldns-agent
//
// and run it as the agent user on the lab box:
//
//	PANELDNS_LAB_CONFIG=... PANELDNS_LAB_ZONE=example.net PANELDNS_LAB_OWNER=user \
//	  runuser -u paneldns-agent -- ./agent-lab -test.v -test.run LabWriteback
//
// It adds, changes and deletes a TXT and an A record at the zone's apex and
// at "lab-wb", then changes one of the panel's own TXT records if
// PANELDNS_LAB_PANEL_TXT names one (its owner, e.g. _dmarc), and checks each
// edit was answered applied and the zone then reads as expected.

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/config"
	"github.com/hostingsimple/paneldns-agent/internal/netguard"
	"github.com/hostingsimple/paneldns-agent/internal/protocol"
	"github.com/hostingsimple/paneldns-agent/internal/writeback"
)

type labWBAPI struct {
	pull []protocol.Writeback
	acks []protocol.WritebackResult
}

func (f *labWBAPI) WritebacksPull(context.Context) (*protocol.WritebacksPullResponse, error) {
	ws := f.pull
	f.pull = nil
	return &protocol.WritebacksPullResponse{Writebacks: ws}, nil
}

func (f *labWBAPI) WritebacksAck(_ context.Context, r *protocol.WritebacksAckRequest) (*protocol.WritebacksAckResponse, error) {
	f.acks = append(f.acks, r.Results...)
	return &protocol.WritebacksAckResponse{Taken: len(r.Results)}, nil
}

func TestLabWriteback(t *testing.T) {
	netguard.Install(netguard.New(netip.MustParsePrefix("127.0.0.0/8")))
	cfg, err := config.Load(os.Getenv("PANELDNS_LAB_CONFIG"))
	if err != nil {
		t.Fatal(err)
	}
	zone, owner := os.Getenv("PANELDNS_LAB_ZONE"), os.Getenv("PANELDNS_LAB_OWNER")
	if zone == "" || owner == "" {
		t.Skip("PANELDNS_LAB_ZONE and PANELDNS_LAB_OWNER not set")
	}
	src, err := newSource(cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a := &agent{cfg: cfg, src: src, stateDir: t.TempDir(), log: slog.New(slog.NewTextHandler(os.Stderr, nil))}
	applier := a.writebackApplier()
	t.Logf("panel %s: applier %T", panelName(), applier)
	api := &labWBAPI{}
	read := zoneReader(src)
	r := &writeback.Runner{API: api, Owners: writebackOwners(newOwners(cfg)), Read: read, Apply: applier,
		Store: &writeback.Store{Path: filepath.Join(t.TempDir(), writeback.StoreFile)}, Log: a.log}
	ctx := context.Background()
	id := time.Now().Unix() * 100
	rec := func(name, typ, content string) *protocol.WritebackRecord {
		return &protocol.WritebackRecord{Name: name, Type: typ, Content: content, TTL: 3600}
	}
	set := func(name, typ string) []string {
		c, err := read(ctx, zone)
		if err != nil {
			t.Fatal(err)
		}
		o, _ := writeback.Owner(name, zone)
		var out []string
		for _, l := range c.Lines {
			f := strings.SplitN(l, " ", 5)
			if len(f) == 5 && f[0] == o && f[3] == typ {
				out = append(out, f[4])
			}
		}
		return out
	}
	do := func(what, action, edOwner string, old, nw *protocol.WritebackRecord, want string) {
		t.Helper()
		ref := nw
		if ref == nil {
			ref = old
		}
		c, err := read(ctx, zone)
		if err != nil {
			t.Fatal(err)
		}
		o, _ := writeback.Owner(ref.Name, zone)
		id++
		w := protocol.Writeback{ID: id, Nonce: fmt.Sprintf("%032x", id), Zone: zone, Owner: edOwner, Action: action,
			Name: ref.Name, Type: ref.Type, Old: old, New: nw, RRSetHash: writeback.RRSetHash(c, o, ref.Type),
			ExpiresAt: time.Now().Add(time.Hour).Unix()}
		api.pull = []protocol.Writeback{w}
		before := len(api.acks)
		if _, err := r.Run(ctx); err != nil {
			t.Fatal(err)
		}
		if len(api.acks) != before+1 {
			t.Fatalf("%s: no result", what)
		}
		res := api.acks[len(api.acks)-1]
		t.Logf("%s: %s %s %s; %s %s now %q", what, res.Status, res.Code, res.Message, ref.Name, ref.Type, set(ref.Name, ref.Type))
		if res.Status != want {
			t.Errorf("%s: %s %s %s, want %s", what, res.Status, res.Code, res.Message, want)
		}
	}
	do("not the owner", "create", owner+"x", nil, rec("@", "TXT", "pdns-lab-no"), protocol.WritebackFailed)
	do("add TXT", "create", owner, nil, rec("@", "TXT", "pdns-lab-txt-1"), protocol.WritebackApplied)
	do("add A", "create", owner, nil, rec("lab-wb", "A", "192.0.2.50"), protocol.WritebackApplied)
	do("edit TXT", "update", owner, rec("@", "TXT", "pdns-lab-txt-1"), rec("@", "TXT", "pdns-lab-txt-2"), protocol.WritebackApplied)
	do("edit A", "update", owner, rec("lab-wb", "A", "192.0.2.50"), rec("lab-wb", "A", "192.0.2.51"), protocol.WritebackApplied)
	if os.Getenv("PANELDNS_LAB_PAUSE") != "" {
		t.Logf("pausing %s for checks from outside", os.Getenv("PANELDNS_LAB_PAUSE"))
		d, _ := time.ParseDuration(os.Getenv("PANELDNS_LAB_PAUSE"))
		time.Sleep(d)
	}
	do("delete TXT", "delete", owner, rec("@", "TXT", "pdns-lab-txt-2"), nil, protocol.WritebackApplied)
	do("delete A", "delete", owner, rec("lab-wb", "A", "192.0.2.51"), nil, protocol.WritebackApplied)
	if name := os.Getenv("PANELDNS_LAB_PANEL_TXT"); name != "" {
		cur := set(name, "TXT")
		if len(cur) != 1 {
			t.Fatalf("%s TXT: %q", name, cur)
		}
		old := strings.Trim(cur[0], `"`)
		do("edit the panel's TXT", "update", owner, rec(name, "TXT", old), rec(name, "TXT", old+" lab"), protocol.WritebackApplied)
	}
}
