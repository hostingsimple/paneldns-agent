package engine

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/source"
)

// D-46: a zone whose files are being written is neither pushed, nor
// reported as a read failure, nor counted as deleted: it keeps what
// PanelDNS has and is read on a later scan, sooner than a whole interval.
func TestUnsettledZoneIsPutOff(t *testing.T) {
	e, src, api, c := newFixture(t)
	if err := step(t, e, c); err != nil {
		t.Fatal(err)
	}
	acked := e.State().Zones["example.com"].Acked

	// The panel is half way through rewriting example.com.
	src.set("example.com", zoneText(2, "mail IN A 192.0.2.25"+nl), "a2")
	src.zones["example.com"].readErr = fmt.Errorf("%w: example.com.db was changed less than 3s ago", source.ErrUnsettled)
	api.reset()
	if err := step(t, e, c); err != nil {
		t.Fatal(err)
	}
	zs := e.State().Zones["example.com"]
	if len(api.zones) != 0 || len(api.deletions) != 0 || len(e.State().Deletions) != 0 {
		t.Fatalf("an unsettled zone was pushed or deleted: %v %v", api.pushedNames(), e.State().Deletions)
	}
	if zs.Error != "" || zs.Acked != acked || zs.Fingerprint != "a1" {
		t.Fatalf("an unsettled zone's state changed: %+v", zs)
	}
	for _, z := range api.heartbeats[0].Errors {
		if z.Zone == "example.com" {
			t.Fatalf("an unsettled zone was reported: %+v", z)
		}
	}
	if !e.RescanSoon() {
		t.Fatal("no early rescan for a zone put off")
	}

	// Still: read and pushed.
	src.zones["example.com"].readErr = nil
	api.reset()
	if err := step(t, e, c); err != nil {
		t.Fatal(err)
	}
	if got := api.pushedNames(); strings.Join(got, ",") != "example.com" {
		t.Fatalf("pushed %v", got)
	}
	if e.RescanSoon() {
		t.Fatal("an early rescan with nothing put off")
	}
}

// A zone whose files keep changing past MaxDeferral is reported (it keeps
// its last content) and stops asking for early rescans.
func TestZoneThatNeverSettlesIsReported(t *testing.T) {
	e, src, api, c := newFixture(t)
	step(t, e, c)
	src.set("example.com", zoneText(2, "mail IN A 192.0.2.25"+nl), "a2")
	src.zones["example.com"].readErr = fmt.Errorf("%w: busy", source.ErrUnsettled)
	for i := 0; i <= int(MaxDeferral/time.Minute); i++ {
		api.reset()
		step(t, e, c)
	}
	zs := e.State().Zones["example.com"]
	if !strings.Contains(zs.Error, "kept changing") || len(api.zones) != 0 {
		t.Fatalf("error %q, pushed %v", zs.Error, api.pushedNames())
	}
	found := false
	for _, z := range api.heartbeats[0].Errors {
		found = found || (z.Zone == "example.com" && z.Code == "read_failed")
	}
	if !found || e.RescanSoon() {
		t.Fatalf("not reported (%v) or still rescanning early (%v)", found, e.RescanSoon())
	}
	src.zones["example.com"].readErr = nil
	api.reset()
	step(t, e, c)
	if e.State().Zones["example.com"].Error != "" || strings.Join(api.pushedNames(), ",") != "example.com" {
		t.Fatalf("settled zone: %+v pushed %v", e.State().Zones["example.com"], api.pushedNames())
	}
}

const nl = "\n"
