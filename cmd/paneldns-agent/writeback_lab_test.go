//go:build lab && linux

package main

// A lab test, never run in CI: portal edits on the server it runs on, made
// as the agent makes them (its applier for this panel, its zone read, its
// owner file) with an in-memory PanelDNS handing out the edits. On a panel
// whose edits the root helper makes (cPanel, CyberPanel) the agent spools
// them to the state directory as usual; something else must start the root
// helper (paneldns-agent-writeback.path, or a loop by hand), and the test
// waits for each result. Build it with
//
//	GOOS=linux go test -c -tags lab -o agent-lab ./cmd/paneldns-agent
//
// and run it as the agent user on the lab box:
//
//	PANELDNS_LAB_CONFIG=/etc/paneldns-agent.conf PANELDNS_LAB_ZONE=example.net \
//	  PANELDNS_LAB_OWNER=user runuser -u paneldns-agent -- ./agent-lab -test.v -test.run LabWriteback
//
// PANELDNS_LAB_PAUSE (a duration) waits after the additions so they can be
// looked at from outside; PANELDNS_LAB_PANEL_TXT names one of the panel's
// own TXT records (its owner, e.g. _dmarc) to change at the end.
//
// On a panel the agent doesn't write to (writeback.Unsupported: everything
// but cPanel and CyberPanel), every edit must get the documented answer,
// failed with code unsupported, and nothing in the zone changes (D-36).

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
	stateDir := os.Getenv("PANELDNS_LAB_STATE_DIR")
	if stateDir == "" {
		stateDir = config.StateDir
	}
	src, err := newSource(cfg, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	a := &agent{cfg: cfg, src: src, stateDir: stateDir, log: log}
	applier := a.writebackApplier()
	_, unsupported := applier.(writeback.Unsupported)
	t.Logf("panel %s: applier %T", panelName(), applier)
	api := &labWBAPI{}
	read := zoneReader(src)
	r := &writeback.Runner{API: api, Owners: writebackOwners(newOwners(cfg)), Read: read, Apply: applier,
		Store: &writeback.Store{Path: filepath.Join(t.TempDir(), writeback.StoreFile)}, Log: log}
	ctx := context.Background()
	id := time.Now().Unix() * 100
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
		start := time.Now()
		for len(api.acks) == before {
			if _, err := r.Run(ctx); err != nil {
				t.Fatal(err)
			}
			if len(api.acks) > before {
				break
			}
			if time.Since(start) > 3*time.Minute {
				t.Fatalf("%s: no result after %s (is the root helper running?)", what, time.Since(start).Round(time.Second))
			}
			time.Sleep(time.Second)
		}
		res := api.acks[len(api.acks)-1]
		if unsupported {
			// D-36: a panel this version can't write to answers every edit
			// unsupported, before the owner check or the zone read.
			want = protocol.WritebackFailed
			if res.Code != writeback.CodeUnsupported {
				t.Errorf("%s: code %q, want %q", what, res.Code, writeback.CodeUnsupported)
			}
		}
		t.Logf("%s: %s %s %s after %s; %s %s now %q", what, res.Status, res.Code, res.Message,
			time.Since(start).Round(100*time.Millisecond), ref.Name, ref.Type, set(ref.Name, ref.Type))
		if res.Status != want {
			t.Errorf("%s: %s %s %s, want %s", what, res.Status, res.Code, res.Message, want)
		}
	}
	rec := func(name, typ, content string) *protocol.WritebackRecord {
		return &protocol.WritebackRecord{Name: name, Type: typ, Content: content, TTL: 3600}
	}
	tricky := []string{
		`say "hi" now`, "a&b;c%d e", `back\slash`, "café ✓", "-leading dash",
		strings.Repeat("0123456789", 30), // 300 bytes: two strings
	}
	do("not the owner", "create", owner+"x", nil, rec("@", "TXT", "pdns-lab-no"), protocol.WritebackFailed)
	for i, v := range tricky {
		do(fmt.Sprintf("add TXT %d", i+1), "create", owner, nil, rec(fmt.Sprintf("lab-t%d", i+1), "TXT", v), protocol.WritebackApplied)
	}
	do("add TXT at the apex", "create", owner, nil, rec("@", "TXT", "pdns-lab-txt-1"), protocol.WritebackApplied)
	do("add A", "create", owner, nil, rec("lab-wb", "A", "192.0.2.50"), protocol.WritebackApplied)
	do("a second A at the apex", "create", owner, nil, rec("@", "A", "192.0.2.99"), protocol.WritebackFailed)
	do("edit TXT", "update", owner, rec("@", "TXT", "pdns-lab-txt-1"), rec("@", "TXT", `pdns-lab "txt" 2`), protocol.WritebackApplied)
	do("edit A", "update", owner, rec("lab-wb", "A", "192.0.2.50"), rec("lab-wb", "A", "192.0.2.51"), protocol.WritebackApplied)
	if p := os.Getenv("PANELDNS_LAB_PAUSE"); p != "" {
		d, _ := time.ParseDuration(p)
		t.Logf("pausing %s for checks from outside", d)
		time.Sleep(d)
	}
	do("delete TXT", "delete", owner, rec("@", "TXT", `pdns-lab "txt" 2`), nil, protocol.WritebackApplied)
	do("delete A", "delete", owner, rec("lab-wb", "A", "192.0.2.51"), nil, protocol.WritebackApplied)
	for i, v := range tricky {
		do(fmt.Sprintf("delete TXT %d", i+1), "delete", owner, rec(fmt.Sprintf("lab-t%d", i+1), "TXT", v), nil, protocol.WritebackApplied)
	}
	if name := os.Getenv("PANELDNS_LAB_PANEL_TXT"); name != "" {
		cur := set(name, "TXT")
		if len(cur) != 1 {
			t.Fatalf("%s TXT: %q", name, cur)
		}
		old := strings.Trim(cur[0], `"`)
		do("edit the panel's own TXT", "update", owner, rec(name, "TXT", old), rec(name, "TXT", old+" lab"), protocol.WritebackApplied)
	}
}
