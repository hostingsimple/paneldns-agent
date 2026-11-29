package source

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path"
	"sync/atomic"
	"testing"

	"github.com/hostingsimple/paneldns-agent/internal/netguard"
)

// The PowerDNS API is on loopback, which the unit denies and enrol's
// drop-in allows back (D-21): the tests run as a server with that drop-in.
func TestMain(m *testing.M) {
	netguard.Install(netguard.New(netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")))
	os.Exit(m.Run())
}

// D-39: without the drop-in's allowance the PowerDNS API and the AXFR
// fallback are refused by the agent itself, before any connection.
func TestPowerDNSRefusedByGuard(t *testing.T) {
	restore := netguard.Swap(netguard.New())
	defer restore()
	dir := t.TempDir()
	keyFile := path.Join(dir, "key")
	os.WriteFile(keyFile, []byte("k\n"), 0o600)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	ran := false
	p := &PowerDNS{BaseURL: srv.URL, KeyFile: keyFile, CheckListener: noListenerCheck, Dig: "/usr/bin/dig",
		Run: func(ctx context.Context, a []string) ([]byte, []byte, error) { ran = true; return nil, nil, nil }}
	ctx := context.Background()
	if _, err := p.List(ctx); !errors.Is(err, netguard.ErrRefused) {
		t.Fatalf("API: %v, want refused", err)
	}
	if hits.Load() != 0 {
		t.Fatal("the API request reached the server")
	}
	if _, err := p.readAXFR(ctx, ZoneRef{Name: "example.com"}); !errors.Is(err, netguard.ErrRefused) || ran {
		t.Fatalf("AXFR: %v (dig ran: %v), want refused before dig", err, ran)
	}
	p.AXFRAddr = "pdns.local"
	if _, err := p.readAXFR(ctx, ZoneRef{Name: "example.com"}); err == nil || ran {
		t.Fatalf("AXFR to a name: %v (dig ran: %v)", err, ran)
	}
}

// The PowerDNS client never uses a proxy: the API key stays on the host.
func TestPowerDNSNoProxy(t *testing.T) {
	tr, ok := (&PowerDNS{}).client().Transport.(*http.Transport)
	if !ok || tr.Proxy != nil || tr.DialContext == nil {
		t.Fatalf("transport %#v", (&PowerDNS{}).client().Transport)
	}
}
