package netguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCheckRefusesDeniedRanges(t *testing.T) {
	g := New()
	refused := []struct{ network, addr, reason string }{
		{"tcp4", "127.0.0.1:953", "loopback"}, // rndc
		{"tcp4", "127.1.2.3:80", "loopback"},
		{"tcp4", "169.254.169.254:80", "link-local"}, // cloud metadata
		{"tcp4", "10.1.2.3:443", "private"},
		{"tcp4", "172.16.0.1:443", "private"},
		{"tcp4", "172.31.255.254:443", "private"},
		{"tcp4", "192.168.1.1:443", "private"},
		{"tcp4", "100.64.0.1:443", "shared"},
		{"udp4", "224.0.0.251:5353", "multicast"},
		{"tcp4", "0.0.0.0:953", "this-host"},
		{"tcp6", "[::1]:953", "loopback"},
		{"tcp6", "[::]:953", "unspecified"},
		{"tcp6", "[fe80::1]:443", "link-local"},
		{"tcp6", "[fe80::1%eth0]:443", "link-local"},
		{"tcp6", "[fe80:0:0:1::1]:443", "link-local"}, // outside systemd's fe80::/64
		{"tcp6", "[fd00::1]:443", "unique local"},
		{"udp6", "[ff02::fb]:5353", "multicast"},
		// IPv4-mapped IPv6 forms of denied IPv4 addresses.
		{"tcp6", "[::ffff:127.0.0.1]:953", "loopback"},
		{"tcp6", "[::ffff:169.254.169.254]:80", "link-local"},
		{"tcp6", "[::ffff:10.0.0.1]:443", "private"},
		{"tcp6", "[::ffff:7f00:1]:953", "loopback"},
		// IPv4-compatible (deprecated) and NAT64 forms.
		{"tcp6", "[::127.0.0.1]:953", "IPv4-compatible"},
		{"tcp6", "[64:ff9b::a9fe:a9fe]:80", "NAT64 of link-local"},
		{"tcp6", "[64:ff9b::192.168.0.1]:80", "NAT64 of private"},
		// Anything but TCP or UDP to an address.
		{"unix", "/run/systemd/private", "not a TCP or UDP"},
		{"ip4", "1.1.1.1", "not a TCP or UDP"},
		{"tcp", "example.com:443", "not an IP address"},
	}
	for _, tt := range refused {
		err := g.Check(tt.network, tt.addr)
		if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), tt.reason) {
			t.Errorf("%s %s: %v, want refused (%s)", tt.network, tt.addr, err, tt.reason)
		}
	}
	allowed := []struct{ network, addr string }{
		{"tcp4", "1.1.1.1:443"},
		{"tcp4", "203.0.113.9:443"},
		{"tcp4", "172.32.0.1:443"}, // just outside 172.16.0.0/12
		{"tcp4", "100.128.0.1:443"},
		{"udp4", "8.8.8.8:53"},
		{"tcp6", "[2606:4700:4700::1111]:443"},
		{"tcp6", "[::ffff:1.1.1.1]:443"},
		{"tcp6", "[64:ff9b::808:808]:443"}, // NAT64 of 8.8.8.8
		{"tcp", "1.1.1.1:443"},
	}
	for _, tt := range allowed {
		if err := g.Check(tt.network, tt.addr); err != nil {
			t.Errorf("%s %s refused: %v", tt.network, tt.addr, err)
		}
	}
}

func TestCheckAllowsListed(t *testing.T) {
	g := New(mp("127.0.0.53/32"), mp("10.0.0.2/32"), mp("fe80::1/128"), mp("::ffff:192.168.7.0/120"))
	for _, a := range []string{"127.0.0.53:53", "[::ffff:127.0.0.53]:53", "10.0.0.2:53", "[fe80::1%eth0]:53", "192.168.7.9:443"} {
		if err := g.Check("udp", a); err != nil {
			t.Errorf("%s refused: %v", a, err)
		}
	}
	for _, a := range []string{"127.0.0.1:953", "10.0.0.3:53", "[fe80::2]:53", "169.254.169.254:80", "192.168.8.1:443"} {
		if err := g.Check("udp", a); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v, want refused", a, err)
		}
	}
	if got := g.Allowed(); len(got) != 4 || got[3] != mp("192.168.7.0/24") {
		t.Errorf("allowed %v", got)
	}
}

// listen starts a TCP listener that counts the connections it accepts.
func listen(t *testing.T, network, addr string) (string, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Skipf("listen %s %s: %v", network, addr, err)
	}
	t.Cleanup(func() { ln.Close() })
	n := new(atomic.Int32)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			c.Close()
		}
	}()
	return ln.Addr().String(), n
}

func TestDialerRefusesLoopback(t *testing.T) {
	for _, tt := range []struct{ network, addr string }{{"tcp4", "127.0.0.1:0"}, {"tcp6", "[::1]:0"}} {
		addr, accepted := listen(t, tt.network, tt.addr)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := New().Dialer().DialContext(ctx, "tcp", addr)
		cancel()
		var re *RefusedError
		if !errors.As(err, &re) || !errors.Is(err, ErrRefused) {
			t.Fatalf("dial %s: %v, want refused", addr, err)
		}
		time.Sleep(50 * time.Millisecond)
		if accepted.Load() != 0 {
			t.Fatalf("dial %s reached the listener", addr)
		}
		// Allowed back by an IPAddressAllow= entry, the same dial connects.
		ap := netip.MustParseAddrPort(addr)
		c, err := New(netip.PrefixFrom(ap.Addr(), ap.Addr().BitLen())).Dialer().Dial("tcp", addr)
		if err != nil {
			t.Fatalf("allowed dial %s: %v", addr, err)
		}
		c.Close()
	}
}

func TestDialerResolvesThenChecks(t *testing.T) {
	// "localhost" resolves (hosts file) to loopback: the check is on the
	// address connected to, not the name.
	addr, accepted := listen(t, "tcp4", "127.0.0.1:0")
	_, port, _ := net.SplitHostPort(addr)
	_, err := New().Dialer().Dial("tcp4", net.JoinHostPort("localhost", port))
	if err != nil && strings.Contains(err.Error(), "lookup localhost") && runtime.GOOS == "windows" {
		// Windows' hosts file has no localhost entry, so Go's resolver asks
		// a name server, and the guard refused that connection instead.
		t.Skipf("localhost is not in the hosts file: %v", err)
	}
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("localhost: %v, want refused", err)
	}
	if accepted.Load() != 0 {
		t.Fatal("reached the listener")
	}
}

func TestResolverDialChecked(t *testing.T) {
	for _, a := range []string{"127.0.0.53:53", "169.254.169.254:53", "10.0.0.2:53"} {
		if _, err := New().dialDNS(context.Background(), "udp", a); !errors.Is(err, ErrRefused) {
			t.Errorf("name server %s: %v, want refused", a, err)
		}
	}
	c, err := New(mp("127.0.0.53/32")).dialDNS(context.Background(), "udp", "127.0.0.53:53")
	if err != nil {
		t.Fatalf("allowed name server: %v", err)
	}
	c.Close()
}

func TestInstalledGuardIsUsed(t *testing.T) {
	restore := Swap(New())
	defer restore()
	addr, _ := listen(t, "tcp4", "127.0.0.1:0")
	if _, err := Dialer().Dial("tcp", addr); !errors.Is(err, ErrRefused) {
		t.Fatalf("installed strict guard: %v", err)
	}
	if err := Control("tcp4", addr, nil); !errors.Is(err, ErrRefused) {
		t.Fatalf("Control: %v", err)
	}
	Install(New(mp("127.0.0.0/8")))
	c, err := Dialer().Dial("tcp", addr) // the same dialer type picks the new guard up
	if err != nil {
		t.Fatalf("installed loopback guard: %v", err)
	}
	c.Close()
	// Go's process-wide resolver is routed through the guard.
	if net.DefaultResolver.Dial == nil || !net.DefaultResolver.PreferGo {
		t.Fatal("net.DefaultResolver not guarded")
	}
}

func write(t *testing.T, root, p, text string) {
	t.Helper()
	p = filepath.Join(root, p)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestFromUnit(t *testing.T) {
	root := t.TempDir()
	unit, err := os.ReadFile("../../packaging/systemd/paneldns-agent.service")
	if err != nil {
		t.Fatal(err)
	}
	write(t, root, "/usr/lib/systemd/system/paneldns-agent.service", string(unit))
	// What enrol writes.
	write(t, root, "/etc/systemd/system/paneldns-agent.service.d/10-paneldns-network.conf",
		"# Written by paneldns-agent\n[Service]\nIPAddressAllow=127.0.0.53 10.0.0.2 fe80::1\n")
	// The same name lower down is hidden by /etc's.
	write(t, root, "/usr/lib/systemd/system/paneldns-agent.service.d/10-paneldns-network.conf",
		"[Service]\nIPAddressAllow=192.168.99.1\n")
	// An administrator's own: a proxy on the LAN, a continuation line, a
	// keyword, a bad entry and a setting in another section.
	write(t, root, "/etc/systemd/system/paneldns-agent.service.d/30-proxy.conf",
		"[Unit]\nIPAddressAllow=192.168.50.50\n[Service]\n; proxy\nEnvironment=HTTPS_PROXY=http://10.9.9.9:3128\nIPAddressAllow=10.9.9.9 \\\n  100.64.1.0/24 nonsense\n")
	// systemctl set-property, applied in name order with the rest.
	write(t, root, "/etc/systemd/system.control/paneldns-agent.service.d/50-IPAddressAllow.conf",
		"[Service]\nIPAddressAllow=localhost\n")
	g := FromUnit(root)
	var got []string
	for _, p := range g.Allowed() {
		got = append(got, p.String())
	}
	want := []string{"127.0.0.53/32", "10.0.0.2/32", "fe80::1/128", "10.9.9.9/32", "100.64.1.0/24", "127.0.0.0/8", "::1/128"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("allowed %v, want %v", got, want)
	}
	if len(g.From) != 3 || len(g.Warnings) != 1 || !strings.Contains(g.Warnings[0], "nonsense") {
		t.Fatalf("from %v warnings %v", g.From, g.Warnings)
	}
	if g.Check("tcp", "192.168.50.50:443") == nil || g.Check("tcp", "192.168.99.1:443") == nil {
		t.Fatal("an entry outside [Service], or a hidden drop-in, was used")
	}

	// An empty assignment resets what came before it.
	write(t, root, "/etc/systemd/system/paneldns-agent.service.d/90-reset.conf", "[Service]\nIPAddressAllow=\nIPAddressAllow=203.0.113.0/24\n")
	g = FromUnit(root)
	if a := g.Allowed(); len(a) != 1 || a[0] != mp("203.0.113.0/24") {
		t.Fatalf("after reset: %v", a)
	}

	// No unit at all: nothing is allowed.
	if a := FromUnit(t.TempDir()).Allowed(); len(a) != 0 {
		t.Fatalf("empty root: %v", a)
	}
}
