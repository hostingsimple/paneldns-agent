// Package netguard refuses, inside the agent, outbound connections to the
// addresses the service unit denies (docs/DECISIONS.md D-21, D-39). systemd
// enforces the unit's IPAddressDeny= only with the unified (v2) cgroup
// hierarchy; on RHEL 8's default cgroup v1 it silently doesn't (D-38). The
// guard holds whatever the host's systemd and cgroup setup.
//
// Every connection the agent makes is dialled by a net.Dialer whose Control
// hook is (*Guard).control. Go calls Control "after creating the network
// connection but before actually dialing", with the network as "tcp4",
// "tcp6", "udp4" or "udp6" and the address already resolved to an IP
// literal (go doc net.Dialer; src/net/sock_posix.go passes raddr.String()).
// So the check is on the address actually connected to, after name
// resolution: a name that resolves, or later rebinds, to a denied address
// is refused at connect time. Name lookups use Go's own resolver (the
// release builds have CGO_ENABLED=0), whose Dial is guarded the same way.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type deniedRange struct {
	prefix netip.Prefix
	label  string
	unit   bool // in the unit's IPAddressDeny=
}

func mp(s string) netip.Prefix { return netip.MustParsePrefix(s) }

// ranges is the one list of denied addresses. The unit entries mirror
// IPAddressDeny= in packaging/systemd/paneldns-agent.service (a test in
// cmd/paneldns-agent keeps them equal): systemd's localhost, link-local and
// multicast, RFC 1918, shared address space (RFC 6598) and IPv6 unique local
// addresses. The others are refused by the guard only: the kernel sends a
// connection to 0.0.0.0 or :: to the host itself, which the unit's firewall
// sees as loopback after the rewrite but a check on the dialled address
// would not, and fe80::/10 is all of IPv6 link-local where systemd's
// keyword covers fe80::/64.
var ranges = []deniedRange{
	{mp("127.0.0.0/8"), "loopback", true},
	{mp("::1/128"), "loopback", true},
	{mp("169.254.0.0/16"), "link-local", true},
	{mp("fe80::/64"), "link-local", true},
	{mp("224.0.0.0/4"), "multicast", true},
	{mp("ff00::/8"), "multicast", true},
	{mp("10.0.0.0/8"), "private (RFC 1918)", true},
	{mp("172.16.0.0/12"), "private (RFC 1918)", true},
	{mp("192.168.0.0/16"), "private (RFC 1918)", true},
	{mp("100.64.0.0/10"), "shared (RFC 6598)", true},
	{mp("fc00::/7"), "unique local", true},
	{mp("0.0.0.0/8"), "this-host (0.0.0.0/8)", false},
	{mp("::/96"), "unspecified or IPv4-compatible", false},
	{mp("fe80::/10"), "link-local", false},
}

// nat64 is the well-known NAT64 prefix (RFC 6052): 64:ff9b::a00:1 reaches
// 10.0.0.1 through the NAT64 gateway, so the embedded address is checked.
var nat64 = mp("64:ff9b::/96")

// UnitDenied returns the ranges the packaged unit's IPAddressDeny= lists.
func UnitDenied() []netip.Prefix {
	var out []netip.Prefix
	for _, r := range ranges {
		if r.unit {
			out = append(out, r.prefix)
		}
	}
	return out
}

// normalize drops an IPv6 zone and unmaps an IPv4-mapped IPv6 address
// (::ffff:127.0.0.1 is 127.0.0.1).
func normalize(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }

// DeniedRange names the denied range a is in ("" and false when none).
func DeniedRange(a netip.Addr) (string, bool) {
	a = normalize(a)
	forms := []netip.Addr{a}
	if a.Is6() && nat64.Contains(a) {
		b := a.As16()
		forms = append(forms, netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
	}
	for i, f := range forms {
		for _, r := range ranges {
			if r.prefix.Contains(f) {
				if i > 0 {
					return "NAT64 of " + r.label, true
				}
				return r.label, true
			}
		}
	}
	return "", false
}

// Denied reports whether the guard refuses a unless it is allowed.
func Denied(a netip.Addr) bool {
	_, ok := DeniedRange(a)
	return ok
}

// ErrRefused matches (errors.Is) every connection the guard refuses.
var ErrRefused = errors.New("connection refused by the agent's address guard")

// RefusedError is a refused connection.
type RefusedError struct {
	Network string
	Address string
	Reason  string
}

func (e *RefusedError) Error() string {
	return fmt.Sprintf("refusing to connect to %s (%s): %s; the agent's unit denies it and no IPAddressAllow= in its drop-ins allows it (D-39; if the agent needs it, as root run: paneldns-agent update-units)",
		e.Address, e.Network, e.Reason)
}

// Is makes errors.Is(err, ErrRefused) true.
func (e *RefusedError) Is(target error) bool { return target == ErrRefused }

// Guard decides which addresses the agent may connect to: anything outside
// the denied ranges, and inside them only what Allow lists (the unit's
// IPAddressAllow=, which wins over IPAddressDeny= in systemd too).
type Guard struct {
	allow []netip.Prefix
	// From says where the allow list came from (for --check and the log).
	From []string
	// Warnings are drop-in lines the allow list ignored.
	Warnings []string
}

// New returns a guard that allows the given prefixes in the denied ranges.
func New(allow ...netip.Prefix) *Guard {
	g := &Guard{}
	return g.With(allow...)
}

// With returns a copy of g that also allows the given prefixes.
func (g *Guard) With(allow ...netip.Prefix) *Guard {
	n := &Guard{From: append([]string(nil), g.From...), Warnings: append([]string(nil), g.Warnings...)}
	n.allow = append(append([]netip.Prefix(nil), g.allow...), allow...)
	for i, p := range n.allow {
		n.allow[i] = netip.PrefixFrom(normalize(p.Addr()), p.Bits()-unmapBits(p)).Masked()
	}
	return n
}

// unmapBits is how many bits an IPv4-mapped prefix loses when unmapped.
func unmapBits(p netip.Prefix) int {
	if p.Addr().Is4In6() {
		return 96
	}
	return 0
}

// Allowed returns the prefixes g allows in the denied ranges.
func (g *Guard) Allowed() []netip.Prefix { return append([]netip.Prefix(nil), g.allow...) }

func (g *Guard) allowed(a netip.Addr) bool {
	for _, p := range g.allow {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// CheckAddr reports whether g lets the agent connect to a.
func (g *Guard) CheckAddr(network string, ap netip.AddrPort) error {
	a := normalize(ap.Addr())
	if g.allowed(a) {
		return nil
	}
	if label, ok := DeniedRange(a); ok {
		return &RefusedError{Network: network, Address: ap.String(), Reason: label + " address"}
	}
	return nil
}

// Check is the test the Control hook applies to one connection attempt.
// Only TCP and UDP to an IP literal and port pass; the agent makes no other
// kind of connection.
func (g *Guard) Check(network, address string) error {
	switch network {
	case "tcp", "tcp4", "tcp6", "udp", "udp4", "udp6":
	default:
		return &RefusedError{Network: network, Address: address, Reason: "not a TCP or UDP connection"}
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return &RefusedError{Network: network, Address: address, Reason: "not an IP address and port"}
	}
	return g.CheckAddr(network, ap)
}

// control is the net.Dialer Control hook. A nil g checks against the
// guard installed when the connection is made.
func (g *Guard) control(network, address string, _ syscall.RawConn) error {
	if g == nil {
		return Current().Check(network, address)
	}
	return g.Check(network, address)
}

// Control is the hook with the installed guard, for a net.Dialer built
// elsewhere.
func Control(network, address string, c syscall.RawConn) error {
	return (*Guard)(nil).control(network, address, c)
}

// Dialer returns a dialer whose connections, and whose name lookups, are
// checked by g (nil: the installed guard).
func (g *Guard) Dialer() *net.Dialer {
	return &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   g.control,
		Resolver:  g.Resolver(),
	}
}

// Resolver returns Go's resolver with its connections to the name servers
// checked by g (nil: the installed guard). Go hands Resolver.Dial "a
// literal IP address and not a host name" (go doc net.Resolver), so the
// dial needs no lookup of its own.
func (g *Guard) Resolver() *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: g.dialDNS}
}

func (g *Guard) dialDNS(ctx context.Context, network, address string) (net.Conn, error) {
	d := net.Dialer{Timeout: 10 * time.Second, Control: g.control}
	return d.DialContext(ctx, network, address)
}

// Transport returns an HTTP transport (the settings of Go's
// http.DefaultTransport) whose every connection is dialled through g's
// Dialer (nil: the installed guard). There is no DialTLSContext, so TLS
// runs over those connections too.
//
// With a proxy, the connection the agent makes is to the proxy, and the
// guard checks the proxy's address. The proxy connects to the target and
// resolves its name itself, so the agent can't check where a name leads;
// a target given as an IP literal is checked before the proxy is used.
func (g *Guard) Transport(proxy func(*http.Request) (*url.URL, error)) *http.Transport {
	tr := &http.Transport{
		DialContext:           g.Dialer().DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	if proxy != nil {
		tr.Proxy = func(r *http.Request) (*url.URL, error) {
			u, err := proxy(r)
			if err != nil || u == nil {
				return u, err
			}
			if a, err := netip.ParseAddr(r.URL.Hostname()); err == nil {
				port := r.URL.Port()
				if port == "" {
					port = "443"
					if r.URL.Scheme == "http" {
						port = "80"
					}
				}
				p, _ := strconv.ParseUint(port, 10, 16)
				gg := g
				if gg == nil {
					gg = Current()
				}
				if err := gg.CheckAddr("tcp", netip.AddrPortFrom(a, uint16(p))); err != nil {
					return nil, err
				}
			}
			return u, nil
		}
	}
	return tr
}

// The package-level forms use the guard installed when each connection is
// made.

// Dialer is (*Guard)(nil).Dialer().
func Dialer() *net.Dialer { return (*Guard)(nil).Dialer() }

// Resolver is (*Guard)(nil).Resolver().
func Resolver() *net.Resolver { return (*Guard)(nil).Resolver() }

// Transport is (*Guard)(nil).Transport(proxy).
func Transport(proxy func(*http.Request) (*url.URL, error)) *http.Transport {
	return (*Guard)(nil).Transport(proxy)
}

var (
	current atomic.Pointer[Guard]
	strict  = &Guard{From: []string{"none (no allow list loaded)"}}
	wired   sync.Once
)

// Current returns the installed guard, or one that allows nothing in the
// denied ranges when none is installed: a connection is never unchecked.
func Current() *Guard {
	if g := current.Load(); g != nil {
		return g
	}
	return strict
}

// Installed reports whether Install has run.
func Installed() bool { return current.Load() != nil }

// Install makes g the guard every connection is checked against. The
// first call also routes Go's process-wide defaults through the guard:
// http.DefaultTransport (so http.Get and a Client with no Transport are
// checked) and net.DefaultResolver (Go's resolver, its name server
// connections checked). Call it at start, before any connection.
func Install(g *Guard) {
	current.Store(g)
	wired.Do(func() {
		http.DefaultTransport = Transport(http.ProxyFromEnvironment)
		net.DefaultResolver.PreferGo = true
		net.DefaultResolver.Dial = (*Guard)(nil).dialDNS
	})
}

// Swap installs g and returns a function that restores the guard before
// (for tests).
func Swap(g *Guard) (restore func()) {
	old := current.Load()
	Install(g)
	return func() { current.Store(old) }
}
