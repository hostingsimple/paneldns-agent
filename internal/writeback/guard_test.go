package writeback

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/netguard"
	"github.com/hostingsimple/paneldns-agent/internal/protocol"
	"github.com/hostingsimple/paneldns-agent/internal/source"
	"github.com/hostingsimple/paneldns-agent/internal/zonefile"
)

// The PowerDNS API is on loopback, which the unit denies and enrol's
// drop-in allows back (D-21): the tests run as a server with that drop-in,
// as the source package's do.
func TestMain(m *testing.M) {
	netguard.Install(netguard.New(netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")))
	os.Exit(m.Run())
}

// D-39: a portal edit on a PowerDNS server is a PATCH from the agent's own
// process, so the address guard covers it like every read. Without the
// drop-in's loopback allowance the edit is refused before any connection,
// and nothing is reported as applied.
func TestPowerDNSReplaceRefusedByGuard(t *testing.T) {
	restore := netguard.Swap(netguard.New())
	defer restore()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	keyFile := filepath.Join(t.TempDir(), "key")
	os.WriteFile(keyFile, []byte("secret\n"), 0o600)
	p := &source.PowerDNS{BaseURL: srv.URL, KeyFile: keyFile, CheckListener: func(string) error { return nil }}
	c := canon(t, zoneText)
	a := PowerDNSApplier{
		Read: func(context.Context, string) (*zonefile.Canonical, error) { return c, nil },
		Replace: func(ctx context.Context, zone, owner, typ string, ttl int, rdata []string) error {
			return p.ReplaceRRSet(ctx, source.ZoneRef{Name: zone}, owner, typ, ttl, rdata)
		},
	}
	w := edit("create", nil, &protocol.WritebackRecord{Name: "@", Type: "A", Content: "192.0.2.11", TTL: 300})
	w.RRSetHash = RRSetHash(c, "mapped.example.", "A")
	if _, err := a.Apply(context.Background(), w); !errors.Is(err, netguard.ErrRefused) {
		t.Fatalf("Apply: %v, want refused by the address guard", err)
	}
	if hits.Load() != 0 {
		t.Fatal("the PATCH reached the server")
	}
	// The same edit through every check is reported failed, never applied.
	res := ApplyOne(context.Background(), w, fakeOwners{"mapped.example": "alice"}, a.Read, a, time.Now(), nil)
	if res.Status != protocol.WritebackFailed || hits.Load() != 0 {
		t.Fatalf("result %+v, %d requests", res, hits.Load())
	}
}
