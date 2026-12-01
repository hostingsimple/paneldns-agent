package engine

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/protocol"
)

// D-48: a zone list made while a panel rewrote named.conf in place
// (ISPConfig truncates named.conf.local and writes it again) can lack every
// zone the file declares for one listing. Those zones are not reported
// deleted, nor left out of an inventory, nor pushed: they keep their state
// until the next listing, and are back in it.
func TestOneListingWithoutZonesDeletesNothing(t *testing.T) {
	e, src, api, c := newFixture(t)
	for i := 1; i <= 20; i++ {
		src.set(fmt.Sprintf("isp%d.test", i), zoneText(1, ""), "i1")
	}
	if err := step(t, e, c); err != nil {
		t.Fatal(err)
	}
	saved := map[string]*fakeZone{}
	for n, z := range src.zones {
		if strings.HasPrefix(n, "isp") {
			saved[n] = z
			delete(src.zones, n)
		}
	}
	api.reset()
	// The listing lacks them; PanelDNS also asks for an inventory now.
	api.hbResp = &protocol.HeartbeatResponse{Resync: true}
	if err := step(t, e, c); err != nil {
		t.Fatal(err)
	}
	if len(api.deletions) != 0 || len(e.State().Deletions) != 0 {
		t.Fatalf("deleted after one listing: %+v %v", api.deletions, e.State().Deletions)
	}
	if _, ok := e.State().Zones["isp7.test"]; !ok || !e.RescanSoon() {
		t.Fatal("a zone missing from one listing lost its state, or no early rescan to confirm it")
	}
	// Back in the next listing: nothing deleted, the inventory lists them.
	for n, z := range saved {
		src.zones[n] = z
	}
	c.add(DeferredRescan - time.Minute) // step added a minute
	if err := step(t, e, c); err != nil {
		t.Fatal(err)
	}
	if err := step(t, e, c); err != nil {
		t.Fatal(err)
	}
	if len(api.deletions) != 0 || len(e.State().Deletions) != 0 {
		t.Fatalf("deletions for zones that came back: %+v", api.deletions)
	}
	if len(api.inventories) == 0 || len(api.inventories[len(api.inventories)-1].Zones) != 22 {
		t.Fatalf("inventory %+v", api.inventories)
	}
	if e.RescanSoon() {
		t.Fatal("an early rescan with nothing missing")
	}
	if len(api.zones) != 0 {
		t.Fatalf("unchanged zones pushed again: %v", api.pushedNames())
	}
}

// D-48: two listings that agree, the second at least DeletionConfirm after
// the first, report the deletion; a listing sooner than that doesn't.
func TestTwoListingsAgreeDeletes(t *testing.T) {
	e, src, api, c := newFixture(t)
	ctx := t.Context()
	if err := step(t, e, c); err != nil {
		t.Fatal(err)
	}
	api.reset()
	delete(src.zones, "example.net")
	if err := e.Scan(ctx, false); err != nil {
		t.Fatal(err)
	}
	e.Cycle(ctx)
	c.add(DeletionConfirm / 2)
	if err := e.Scan(ctx, false); err != nil { // too soon to confirm
		t.Fatal(err)
	}
	e.Cycle(ctx)
	if len(api.deletions) != 0 {
		t.Fatalf("deleted %s after the first listing", DeletionConfirm/2)
	}
	c.add(DeletionConfirm / 2)
	if err := e.Scan(ctx, false); err != nil {
		t.Fatal(err)
	}
	e.Cycle(ctx)
	if len(api.deletions) != 1 || len(api.deletions[0].Deletions) != 1 || api.deletions[0].Deletions[0].Name != "example.net" {
		t.Fatalf("deletions %+v", api.deletions)
	}
	if _, ok := e.State().Zones["example.net"]; ok || e.RescanSoon() {
		t.Fatal("a confirmed deletion kept the zone's state or an early rescan")
	}
}

// D-48: a missing zone that was waiting to be pushed is not pushed from the
// cache while it is missing.
func TestMissingZoneNotPushed(t *testing.T) {
	e, src, api, c := newFixture(t)
	step(t, e, c)
	api.reset()
	api.fail = &protocol.APIError{Path: "/x", Err: errors.New("timeout")}
	src.set("example.com", zoneText(2, "new IN A 192.0.2.9\n"), "a2")
	step(t, e, c) // read and cached, not sent
	api.fail = nil
	delete(src.zones, "example.com")
	c.add(time.Hour)
	step(t, e, c)
	if len(api.zones) != 0 {
		t.Fatalf("pushed a zone missing from the listing: %v", api.pushedNames())
	}
}
