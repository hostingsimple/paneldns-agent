package protocol

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hostingsimple/paneldns-agent/internal/netguard"
)

// countingListener counts the connections a test server accepts, so a test
// can tell a connection the guard refused from one that failed later.
type countingListener struct {
	net.Listener
	n *atomic.Int32
}

func (l countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.n.Add(1)
	}
	return c, err
}

// privateTLSServer is a PanelDNS stand-in on loopback, a private target
// the unit denies (rndc listens there).
func privateTLSServer(t *testing.T) (*httptest.Server, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	accepted, handled := new(atomic.Int32), new(atomic.Int32)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handled.Add(1)
		w.Write([]byte(`{}`))
	}))
	srv.Listener = countingListener{srv.Listener, accepted}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, accepted, handled
}

// D-39: the agent's real HTTP client (NewHTTPClient, as run, --check and
// enrol use it) refuses a private target before connecting. This test
// fails if the guard is taken out of the client: the request then reaches
// the server and fails on its certificate instead.
func TestRealClientRefusesPrivateTarget(t *testing.T) {
	defer netguard.Swap(netguard.New())()
	srv, accepted, handled := privateTLSServer(t)
	_, priv, _ := ed25519.GenerateKey(nil)

	c := &Client{BaseURL: srv.URL, HTTP: NewHTTPClient(), Seq: &memSeq{}}
	c.SetKey(priv, "1", "1")
	_, err := c.Heartbeat(context.Background(), &HeartbeatRequest{})
	var re *netguard.RefusedError
	if !errors.As(err, &re) || !errors.Is(err, netguard.ErrRefused) || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("heartbeat to %s: %v, want refused by the guard", srv.URL, err)
	}
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != 0 {
		t.Fatalf("not a transport error: %v", err)
	}
	// Enrol's unsigned request, with no client given (enrol's default).
	if _, err := (&Client{BaseURL: srv.URL}).Enrol(context.Background(), &EnrolRequest{Code: "x"}); !errors.Is(err, netguard.ErrRefused) {
		t.Fatalf("enrol: %v, want refused", err)
	}
	if accepted.Load() != 0 || handled.Load() != 0 {
		t.Fatalf("the server saw %d connections, %d requests", accepted.Load(), handled.Load())
	}

	// Allowed back (an IPAddressAllow= entry), the same client connects,
	// and fails only on the test server's self-signed certificate.
	netguard.Install(netguard.New(netip.MustParsePrefix("127.0.0.0/8")))
	_, err = (&Client{BaseURL: srv.URL, HTTP: NewHTTPClient(), Seq: &memSeq{}}).Enrol(context.Background(), &EnrolRequest{Code: "x"})
	if err == nil || errors.Is(err, netguard.ErrRefused) || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("allowed: %v, want a certificate error", err)
	}
	if accepted.Load() == 0 {
		t.Fatal("allowed connection never reached the server")
	}
}

// A name is checked by the address it resolves to at connect time.
func TestRealClientRefusesNameResolvingPrivate(t *testing.T) {
	defer netguard.Swap(netguard.New())()
	srv, accepted, _ := privateTLSServer(t)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	_, err := (&Client{BaseURL: "https://localhost:" + port, HTTP: NewHTTPClient()}).Enrol(context.Background(), &EnrolRequest{Code: "x"})
	if err != nil && runtime.GOOS == "windows" && strings.Contains(err.Error(), "lookup localhost") {
		t.Skipf("localhost is not in Windows' hosts file: %v", err)
	}
	if !errors.Is(err, netguard.ErrRefused) || accepted.Load() != 0 {
		t.Fatalf("localhost: %v (accepted %d), want refused", err, accepted.Load())
	}
}

// With a proxy, the connection the agent makes is to the proxy, and that
// is what the guard checks; a target given as an IP literal is checked too,
// since the agent never connects to it itself.
func TestRealClientProxy(t *testing.T) {
	defer netguard.Swap(netguard.New())()
	accepted := new(atomic.Int32)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cl := countingListener{ln, accepted}
	defer cl.Close()
	go func() {
		for {
			c, err := cl.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	proxyURL, _ := url.Parse("http://" + ln.Addr().String())
	viaProxy := newHTTPClient(func(*http.Request) (*url.URL, error) { return proxyURL, nil })

	// A proxy on loopback, not allowed: refused before connecting to it.
	_, err = (&Client{BaseURL: "https://203.0.113.9", HTTP: viaProxy}).Enrol(context.Background(), &EnrolRequest{Code: "x"})
	if !errors.Is(err, netguard.ErrRefused) || !strings.Contains(err.Error(), ln.Addr().String()) || accepted.Load() != 0 {
		t.Fatalf("loopback proxy: %v (accepted %d), want refused", err, accepted.Load())
	}

	// A denied target behind an allowed proxy: refused as well.
	netguard.Install(netguard.New(netip.MustParsePrefix("127.0.0.1/32")))
	_, err = (&Client{BaseURL: "https://169.254.169.254", HTTP: viaProxy}).Enrol(context.Background(), &EnrolRequest{Code: "x"})
	if !errors.Is(err, netguard.ErrRefused) || !strings.Contains(err.Error(), "169.254.169.254:443") || accepted.Load() != 0 {
		t.Fatalf("metadata behind the proxy: %v (accepted %d), want refused", err, accepted.Load())
	}

	// The allowed proxy, for a public target: the agent connects to it.
	_, err = (&Client{BaseURL: "https://203.0.113.9", HTTP: viaProxy}).Enrol(context.Background(), &EnrolRequest{Code: "x"})
	if errors.Is(err, netguard.ErrRefused) || accepted.Load() == 0 {
		t.Fatalf("allowed proxy: %v (accepted %d), want a connection to the proxy", err, accepted.Load())
	}
}

// Install routes Go's process-wide defaults through the guard: a request
// on http.DefaultClient (no Transport of its own) is refused too.
func TestDefaultTransportGuarded(t *testing.T) {
	defer netguard.Swap(netguard.New())()
	srv, accepted, _ := privateTLSServer(t)
	resp, err := http.Get(srv.URL)
	if err == nil {
		resp.Body.Close()
	}
	if !errors.Is(err, netguard.ErrRefused) || accepted.Load() != 0 {
		t.Fatalf("http.Get: %v (accepted %d), want refused", err, accepted.Load())
	}
}
