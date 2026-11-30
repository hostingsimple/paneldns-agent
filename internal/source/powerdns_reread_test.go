package source

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"strings"
	"testing"
	"time"
)

// fakePDNS lists n zones whose serials never change (CyberPanel writes
// records into PowerDNS's database without bumping them, measured on
// CyberPanel 3.0 build 10, 2026-11-30).
func fakePDNS(t *testing.T, n int) (*httptest.Server, string) {
	t.Helper()
	keyFile := path.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b strings.Builder
		b.WriteString("[")
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `{"id":"z%d.example.","name":"z%d.example.","kind":"Native","serial":1,"edited_serial":1}`, i, i)
		}
		b.WriteString("]")
		w.Write([]byte(b.String()))
	}))
	t.Cleanup(srv.Close)
	return srv, keyFile
}

func fingerprints(t *testing.T, p *PowerDNS) map[string]string {
	t.Helper()
	l, err := p.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, z := range l.Zones {
		out[z.Name] = z.Fingerprint
	}
	return out
}

// D-46: with PDNS_REREAD a zone's fingerprint changes once a period even
// though its serial doesn't, at an offset of its own, so the zones are read
// again spread over the period; 0 keeps the serial-only fingerprint.
func TestPowerDNSRereadSchedule(t *testing.T) {
	const zones = 300
	srv, key := fakePDNS(t, zones)
	now := time.Unix(1795000000, 0)
	p := &PowerDNS{BaseURL: srv.URL, KeyFile: key, CheckListener: noListenerCheck, Reread: 3 * time.Minute, Now: func() time.Time { return now }}
	prev := fingerprints(t, p)
	if !strings.HasPrefix(prev["z0.example"], "s=1;e=1;r=") {
		t.Fatalf("fingerprint %q", prev["z0.example"])
	}
	reads := map[string]int{}
	perMinute := []int{}
	for minute := 0; minute < 9; minute++ { // three periods, one scan a minute
		now = now.Add(time.Minute)
		cur := fingerprints(t, p)
		changed := 0
		for name, fp := range cur {
			if fp != prev[name] {
				reads[name]++
				changed++
			}
		}
		perMinute = append(perMinute, changed)
		prev = cur
	}
	for i := 0; i < zones; i++ {
		if n := reads[fmt.Sprintf("z%d.example", i)]; n != 3 {
			t.Fatalf("z%d read %d times in three periods, want 3", i, n)
		}
	}
	// Spread: about a third of the zones a minute, never all of them at once.
	for i, n := range perMinute {
		if n < zones/6 || n > zones/2 {
			t.Fatalf("minute %d: %d of %d zones re-read (all: %v)", i, n, zones, perMinute)
		}
	}

	p.Reread = 0
	for _, fp := range fingerprints(t, p) {
		if fp != "s=1;e=1" {
			t.Fatalf("reread off: fingerprint %q", fp)
		}
	}
}

// Many zones stretch the period so no more than MaxRereadsPerMinute are read
// again a minute, on average.
func TestPowerDNSRereadPeriodScales(t *testing.T) {
	p := &PowerDNS{Reread: 3 * time.Minute}
	for _, tt := range []struct {
		zones int
		want  time.Duration
	}{
		{0, 3 * time.Minute}, {1000, 3 * time.Minute}, {1800, 3 * time.Minute},
		{6000, 10 * time.Minute}, {60000, 100 * time.Minute},
	} {
		if got := p.rereadPeriod(tt.zones); got != tt.want {
			t.Errorf("%d zones: period %v, want %v", tt.zones, got, tt.want)
		}
	}
	if (&PowerDNS{}).rereadPeriod(10) != 0 {
		t.Error("reread off has a period")
	}
}
