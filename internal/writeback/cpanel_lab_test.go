//go:build lab && linux

package writeback

// A lab test, never run in CI: it makes real edits with whmapi1 on a cPanel
// server, through the same CPanel calls the root helper makes, in a
// throw-away zone the caller created (whmapi1 adddns) and removes again
// (whmapi1 killdns). Build it with
//
//	GOOS=linux go test -c -tags lab -o writeback-lab ./internal/writeback
//
// and run it as root on the lab box:
//
//	PANELDNS_LAB_ZONE=v1test-xxxx.test ./writeback-lab -test.v -test.run Lab
//
// Each value goes in with addzonerecord, is changed with editzonerecord and
// taken out with removezonerecord; after each step dumpzone (the line the
// helper looks up) and the zone file read as a push reads it (named.conf,
// named-compilezone, the canonical form) must give back exactly the value
// (D-42, review M-2).

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/engine"
	"github.com/hostingsimple/paneldns-agent/internal/protocol"
	"github.com/hostingsimple/paneldns-agent/internal/source"
	"github.com/hostingsimple/paneldns-agent/internal/syspath"
)

func labRun(ctx context.Context, argv []string) ([]byte, error) {
	p, err := syspath.Exact(argv[0])
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, p, argv[1:]...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	return cmd.Output()
}

func labEdit(zone, action string, old, nw *protocol.WritebackRecord) protocol.Writeback {
	ref := nw
	if ref == nil {
		ref = old
	}
	return protocol.Writeback{
		ID: 1, Nonce: "0123456789abcdef0123456789abcdef", Zone: zone, Owner: "nobody",
		Action: action, Name: ref.Name, Type: ref.Type, Old: old, New: nw,
		ExpiresAt: time.Now().Add(time.Hour).Unix(),
	}
}

// labSet is the record set (canonical rdata) a push would report.
func labSet(t *testing.T, ctx context.Context, zone, owner, typ string) []string {
	t.Helper()
	src := &source.BIND{ConfFile: "/etc/named.conf"}
	if _, err := src.List(ctx); err != nil {
		t.Fatal(err)
	}
	ref, err := findLabZone(ctx, src, zone)
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := engine.Prepare(ctx, src, ref)
	if err != nil {
		t.Fatalf("the zone as a push reads it: %v", err)
	}
	var out []string
	for _, l := range c.Lines {
		f := strings.SplitN(l, " ", 5)
		if len(f) == 5 && f[0] == owner && f[3] == typ {
			out = append(out, f[4])
		}
	}
	return out
}

func findLabZone(ctx context.Context, src source.Source, zone string) (source.ZoneRef, error) {
	l, err := src.List(ctx)
	if err != nil {
		return source.ZoneRef{}, err
	}
	for _, r := range l.Zones {
		if r.Name == zone {
			return r, nil
		}
	}
	return source.ZoneRef{}, errors.New("zone not in named.conf: " + zone)
}

// labCheck: the record is (or, with want false, is not) where the helper
// and a push look for it, with exactly its value.
func labCheck(t *testing.T, ctx context.Context, cp CPanel, zone string, r *protocol.WritebackRecord, want bool) {
	t.Helper()
	owner, err := Owner(r.Name, zone)
	if err != nil {
		t.Fatal(err)
	}
	_, lerr := cp.line(ctx, zone, owner, r)
	if want && lerr != nil {
		res, _ := cp.call(ctx, "dumpzone", "domain="+zone)
		for _, rec := range res.Data.Zone[0].Record {
			if strings.EqualFold(field(rec, "name"), owner) {
				t.Logf("dumpzone has %v", rec)
			}
		}
		t.Fatalf("%s %q: dumpzone doesn't give it back: %v", r.Type, r.Content, lerr)
	}
	if !want && lerr == nil {
		t.Fatalf("%s %q: still in dumpzone", r.Type, r.Content)
	}
	set := labSet(t, ctx, zone, owner, strings.ToUpper(r.Type))
	exp, err := canonicalRdata(owner, r, zone)
	if err != nil {
		t.Fatal(err)
	}
	found := indexOf(set, exp) >= 0
	if found != want {
		t.Fatalf("%s %q: the push reads %q, want %q present=%v", r.Type, r.Content, set, exp, want)
	}
	if want {
		t.Logf("ok %s %q: dumpzone and the push give back %s", r.Type, r.Content, exp)
	}
}

func TestLabCPanelRoundTrip(t *testing.T) {
	zone := os.Getenv("PANELDNS_LAB_ZONE")
	if zone == "" || os.Geteuid() != 0 {
		t.Skip("PANELDNS_LAB_ZONE not set, or not root")
	}
	ctx := context.Background()
	cp := CPanel{Run: labRun}
	long := strings.Repeat(`x+%22;&=é `, 3) + `"` + strings.Repeat("0123456789 +%&;", 25)
	texts := []string{
		`one "quote`,
		`%22x%22 %5C %0A`,
		`a+b c`,
		`100% %41 %zz %`,
		`v=spf1 include:_spf.example.com ~all; semi;colon`,
		`amp&type=NS&nsdname=evil.example.&line=1`,
		`café`,
		long,
	}
	for i, text := range texts {
		name := "m2-" + string(rune('a'+i))
		r := &protocol.WritebackRecord{Name: name, Type: "TXT", Content: text, TTL: 300}
		w := labEdit(zone, "create", nil, r)
		if f := Check(w, time.Now()); f != nil {
			t.Fatalf("%q: %v", text, f)
		}
		if _, err := cp.Apply(ctx, w); err != nil {
			t.Fatalf("create %q: %v", text, err)
		}
		labCheck(t, ctx, cp, zone, r, true)
		r2 := &protocol.WritebackRecord{Name: name, Type: "TXT", Content: text + " +%&\"2", TTL: 600}
		if strings.Count(text, `"`) > 0 {
			r2.Content = text + " +%&2"
		}
		if len(r2.Content) > MaxTXT {
			r2.Content = r2.Content[:MaxTXT]
		}
		if _, err := cp.Apply(ctx, labEdit(zone, "update", r, r2)); err != nil {
			t.Fatalf("update %q: %v", text, err)
		}
		labCheck(t, ctx, cp, zone, r, false)
		labCheck(t, ctx, cp, zone, r2, true)
		if _, err := cp.Apply(ctx, labEdit(zone, "delete", r2, nil)); err != nil {
			t.Fatalf("delete %q: %v", text, err)
		}
		labCheck(t, ctx, cp, zone, r2, false)
	}
	// Short to long to short: the long update is a remove and an add.
	steps := []string{"short +%&", long, "short again \"q"}
	prev := &protocol.WritebackRecord{Name: "m2-len", Type: "TXT", Content: steps[0], TTL: 300}
	if _, err := cp.Apply(ctx, labEdit(zone, "create", nil, prev)); err != nil {
		t.Fatal(err)
	}
	labCheck(t, ctx, cp, zone, prev, true)
	for _, text := range steps[1:] {
		next := &protocol.WritebackRecord{Name: "m2-len", Type: "TXT", Content: text, TTL: 300}
		if _, err := cp.Apply(ctx, labEdit(zone, "update", prev, next)); err != nil {
			t.Fatalf("update to %q: %v", text, err)
		}
		labCheck(t, ctx, cp, zone, prev, false)
		labCheck(t, ctx, cp, zone, next, true)
		prev = next
	}
	if _, err := cp.Apply(ctx, labEdit(zone, "delete", prev, nil)); err != nil {
		t.Fatal(err)
	}
	labCheck(t, ctx, cp, zone, prev, false)
	// Refused before whmapi1 runs (CP-TXT-ALTER-01).
	for _, text := range []string{`back\slash`, `two "quotes" here`} {
		w := labEdit(zone, "create", nil, &protocol.WritebackRecord{Name: "m2-refused", Type: "TXT", Content: text, TTL: 300})
		var f *Failure
		if _, err := cp.Apply(ctx, w); !errors.As(err, &f) || f.Code != CodeInvalid {
			t.Fatalf("%q not refused: %v", text, err)
		}
	}
	// The other types, now that every value is percent-encoded.
	p := func(n int) *int { return &n }
	for _, r := range []*protocol.WritebackRecord{
		{Name: "m2-a", Type: "A", Content: "192.0.2.44", TTL: 300},
		{Name: "m2-aaaa", Type: "AAAA", Content: "2001:db8::44", TTL: 300},
		{Name: "m2-cname", Type: "CNAME", Content: "target.example.net", TTL: 300},
		{Name: "m2-mx", Type: "MX", Content: "mx.example.net", TTL: 300, Priority: p(15)},
		{Name: "_sip._tcp.m2", Type: "SRV", Content: "5 5060 sip.example.net", TTL: 300, Priority: p(10)},
		// cPanel itself refuses issue parameters ("; validationmethods=").
		{Name: "m2-caa", Type: "CAA", Content: `0 issue "letsencrypt.org"`, TTL: 300},
		{Name: "m2-caa2", Type: "CAA", Content: `0 iodef "mailto:a+b@example.net"`, TTL: 300},
		{Name: "m2-caa3", Type: "CAA", Content: `0 iodef "https://example.net/caa?x=1&type=NS"`, TTL: 300},
		{Name: "*.m2-wild", Type: "A", Content: "192.0.2.45", TTL: 300},
	} {
		w := labEdit(zone, "create", nil, r)
		if f := Check(w, time.Now()); f != nil {
			t.Fatalf("%v: %v", r, f)
		}
		if _, err := cp.Apply(ctx, w); err != nil {
			t.Fatalf("create %s %q: %v", r.Type, r.Content, err)
		}
		labCheck(t, ctx, cp, zone, r, true)
		if _, err := cp.Apply(ctx, labEdit(zone, "delete", r, nil)); err != nil {
			t.Fatalf("delete %s %q: %v", r.Type, r.Content, err)
		}
		labCheck(t, ctx, cp, zone, r, false)
	}
}

// TestLabCPanelProbe records what WHM itself does with the two TXT values
// the helper refuses (not a pass/fail check: the refusal stays).
func TestLabCPanelProbe(t *testing.T) {
	zone := os.Getenv("PANELDNS_LAB_ZONE")
	if zone == "" || os.Geteuid() != 0 {
		t.Skip("PANELDNS_LAB_ZONE not set, or not root")
	}
	ctx := context.Background()
	cp := CPanel{Run: labRun}
	for i, text := range []string{`back\slash`, `two "quotes" here`} {
		name := "m2-probe" + string(rune('a'+i))
		owner, _ := Owner(name, zone)
		if _, err := cp.call(ctx, "addzonerecord", "domain="+zone, "name="+owner, "class=IN", "ttl=300", "type=TXT", "txtdata="+QuoteTXT(text)); err != nil {
			t.Logf("%q: %v", text, err)
			continue
		}
		res, err := cp.call(ctx, "dumpzone", "domain="+zone)
		if err != nil {
			t.Fatal(err)
		}
		for _, rec := range res.Data.Zone[0].Record {
			if strings.EqualFold(field(rec, "name"), owner) {
				t.Logf("%q sent as %s: dumpzone txtdata %q", text, QuoteTXT(text), rec["txtdata"])
				if l := field(rec, "Line"); l != "" {
					cp.call(ctx, "removezonerecord", "zone="+zone, "line="+l)
				}
			}
		}
		t.Logf("push reads %q", labSet(t, ctx, zone, owner, "TXT"))
	}
}
