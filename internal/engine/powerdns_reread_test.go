package engine

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/netguard"
	"github.com/hostingsimple/paneldns-agent/internal/source"
)

// D-46: a PowerDNS API zone whose records change while its serial and
// edited_serial stay at 1 (CyberPanel's record add and delete) is pushed
// within PDNS_REREAD, not at the next RESYNC; re-reads that find nothing
// new push nothing.
func TestPowerDNSEditWithoutSerialIsPushed(t *testing.T) {
	var mu sync.Mutex
	records := "example.com.\t3600\tIN\tA\t192.0.2.1\n"
	exports := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/zones"):
			w.Write([]byte(`[{"id":"example.com.","name":"example.com.","kind":"Native","serial":1,"edited_serial":1}]`))
		case strings.HasSuffix(r.URL.Path, "/export"):
			exports++
			w.Header().Set("Content-Type", "text/plain")
			w.Write([]byte("example.com.\t3600\tIN\tSOA\tns1.example.com. h.example.com. 1 10800 3600 604800 3600\n" + records))
		default:
			w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()
	defer netguard.Swap(netguard.New(netip.MustParsePrefix("127.0.0.0/8")))()
	key := filepath.Join(t.TempDir(), "key")
	os.WriteFile(key, []byte("k"), 0o600)
	c := newClock()
	src := &source.PowerDNS{BaseURL: srv.URL, KeyFile: key, Reread: 3 * time.Minute, Now: c.now,
		CheckListener: func(string) error { return nil }}
	api := newAPI()
	e := New(cfg(filepath.Join(t.TempDir(), "state.json")), src, api, nil, nil, nil)
	e.Now = c.now
	if err := step(t, e, c); err != nil {
		t.Fatal(err)
	}
	if strings.Join(api.pushedNames(), ",") != "example.com" {
		t.Fatalf("first push %v", api.pushedNames())
	}

	// Nothing changes for a period: the zone is read again, nothing is sent.
	api.reset()
	before := exports
	for i := 0; i < 3; i++ {
		step(t, e, c)
	}
	if len(api.zones) != 0 || exports != before+1 {
		t.Fatalf("idle period: %d pushes, %d exports", len(api.zones), exports-before)
	}

	// The panel adds a record; the serials stay at 1.
	mu.Lock()
	records += "www.example.com.\t3600\tIN\tA\t192.0.2.80\n"
	mu.Unlock()
	api.reset()
	for i := 0; i < 3; i++ {
		step(t, e, c)
	}
	if strings.Join(api.pushedNames(), ",") != "example.com" || !strings.Contains(api.zones[0].Zones[0].Text, "www.example.com.") {
		t.Fatalf("serial-less edit not pushed within the period: %v", api.pushedNames())
	}
}
