//go:build integration

package integration

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/hostingsimple/paneldns-agent/internal/netguard"
	"github.com/hostingsimple/paneldns-agent/internal/source"
)

// The tests run as a server whose network drop-in allows loopback back,
// where PowerDNS's API listens (D-21, D-39).
func TestMain(m *testing.M) {
	netguard.Install(netguard.New(netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")))
	os.Exit(m.Run())
}

// D-39 against a real PowerDNS on 127.0.0.1: without an IPAddressAllow= for
// it the agent's own guard refuses the API, so a host whose systemd can't
// apply IPAddressDeny= (cgroup v1) still keeps the agent off loopback; with
// the address allowed the same reader lists the zones.
func TestPowerDNSAddressGuard(t *testing.T) {
	base := os.Getenv("PDNS_TEST_URL")
	if base == "" {
		t.Skip("PDNS_TEST_URL not set")
	}
	keyFile := filepath.Join(t.TempDir(), "key")
	os.WriteFile(keyFile, []byte(os.Getenv("PDNS_TEST_KEY")), 0o600)
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		t.Fatalf("PDNS_TEST_URL host %q is not an IP address", u.Hostname())
	}
	ctx := context.Background()

	restore := netguard.Swap(netguard.New())
	_, err = (&source.PowerDNS{BaseURL: base, KeyFile: keyFile}).List(ctx)
	restore()
	if !errors.Is(err, netguard.ErrRefused) {
		t.Fatalf("PowerDNS API with no allowance: %v, want refused by the guard", err)
	}

	restore = netguard.Swap(netguard.New(netip.PrefixFrom(ip, ip.BitLen())))
	defer restore()
	if _, err := (&source.PowerDNS{BaseURL: base, KeyFile: keyFile}).List(ctx); err != nil {
		t.Fatalf("PowerDNS API allowed: %v", err)
	}
}
