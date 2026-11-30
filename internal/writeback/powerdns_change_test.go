package writeback

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/hostingsimple/paneldns-agent/internal/protocol"
	"github.com/hostingsimple/paneldns-agent/internal/source"
	"github.com/hostingsimple/paneldns-agent/internal/zonefile"
)

// cyberZone is a zone as CyberPanel holds it, read back: two TXT records at
// the apex (one CyberPanel's own, which it stored without quotes).
const cyberZone = `$ORIGIN mapped.example.
mapped.example. 3600 IN SOA ns1.panel.example. hostmaster.mapped.example. 1 3600 900 604800 300
mapped.example. 3600 IN NS ns1.panel.example.
mapped.example. 3600 IN A 192.0.2.10
mapped.example. 3600 IN TXT "v=spf1 a mx ~all"
mapped.example. 3600 IN TXT "lab-a"
`

type changeCall struct {
	ttl          int
	remove, add  []string
	replace      bool
	replaceRdata []string
}

// fakePDNSZone applies changes to an in-memory zone the way PowerDNS 5.0.7
// did on the lab box: PRUNE of a record stored in another form (CyberPanel's
// unquoted TXT, here "v=spf1 a mx ~all") matches nothing and still succeeds.
type fakePDNSZone struct {
	t       *testing.T
	text    string
	calls   []changeCall
	stored  map[string]bool // rdata PowerDNS would match on PRUNE
	failChg error
}

func (f *fakePDNSZone) applier() PowerDNSApplier {
	return PowerDNSApplier{
		Read: func(context.Context, string) (*zonefile.Canonical, error) { return canon(f.t, f.text), nil },
		Replace: func(_ context.Context, _, owner, typ string, ttl int, rdata []string) error {
			f.calls = append(f.calls, changeCall{ttl: ttl, replace: true, replaceRdata: rdata})
			f.set(owner, typ, ttl, rdata)
			return nil
		},
		Change: func(_ context.Context, _, owner, typ string, ttl int, remove, add []string) error {
			f.calls = append(f.calls, changeCall{ttl: ttl, remove: remove, add: add})
			if f.failChg != nil {
				return f.failChg
			}
			cur, _ := currentSet(canon(f.t, f.text), owner, typ)
			var next []string
			for _, r := range cur {
				if indexOf(remove, r) < 0 || !f.stored[r] {
					next = append(next, r)
				}
			}
			next = append(next, setDiff(add, next)...)
			f.set(owner, typ, ttl, next)
			return nil
		},
	}
}

func (f *fakePDNSZone) set(owner, typ string, ttl int, rdata []string) {
	var lines []string
	for _, l := range strings.Split(f.text, "\n") {
		fl := strings.Fields(l)
		if len(fl) >= 4 && fl[0] == owner && fl[3] == typ {
			continue
		}
		lines = append(lines, l)
	}
	text := strings.TrimRight(strings.Join(lines, "\n"), "\n") + "\n"
	for _, r := range rdata {
		text += owner + " " + itoa(ttl) + " IN " + typ + " " + r + "\n"
	}
	f.text = text
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func txt(name, content string) *protocol.WritebackRecord {
	return &protocol.WritebackRecord{Name: name, Type: "TXT", Content: content, TTL: 3600}
}

// D-47: an added record goes in alone (EXTEND); the set's other records are
// left exactly as the panel stored them, and no REPLACE is sent.
func TestPowerDNSApplierAddsAlone(t *testing.T) {
	f := &fakePDNSZone{t: t, text: cyberZone, stored: map[string]bool{`"lab-a"`: true}}
	w := edit("create", nil, txt("@", "lab-b"))
	if _, err := f.applier().Apply(context.Background(), w); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 1 || f.calls[0].replace || !reflect.DeepEqual(f.calls[0].add, []string{`"lab-b"`}) || len(f.calls[0].remove) != 0 || f.calls[0].ttl != 3600 {
		t.Fatalf("calls %+v", f.calls)
	}
}

// An edit of a record PowerDNS stores as written replaces it alone (PRUNE
// and EXTEND in one PATCH); a deletion keeps the set's TTL.
func TestPowerDNSApplierEditsAndDeletesAlone(t *testing.T) {
	f := &fakePDNSZone{t: t, text: cyberZone, stored: map[string]bool{`"lab-a"`: true}}
	w := edit("update", txt("@", "lab-a"), txt("@", "lab-c"))
	if _, err := f.applier().Apply(context.Background(), w); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 1 || f.calls[0].replace || !reflect.DeepEqual(f.calls[0].remove, []string{`"lab-a"`}) || !reflect.DeepEqual(f.calls[0].add, []string{`"lab-c"`}) {
		t.Fatalf("calls %+v", f.calls)
	}
	f.stored[`"lab-c"`] = true
	f.calls = nil
	if _, err := f.applier().Apply(context.Background(), edit("delete", txt("@", "lab-c"), nil)); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 1 || f.calls[0].replace || f.calls[0].ttl != 3600 || !reflect.DeepEqual(f.calls[0].remove, []string{`"lab-c"`}) {
		t.Fatalf("calls %+v", f.calls)
	}
}

// Measured on PowerDNS 5.0.7: PRUNE of a TXT CyberPanel stored without
// quotes answers 204 and removes nothing. The zone read after the change
// shows it, and the whole set is written instead.
func TestPowerDNSApplierFallsBackWhenPruneMatchedNothing(t *testing.T) {
	f := &fakePDNSZone{t: t, text: cyberZone, stored: map[string]bool{`"lab-a"`: true}} // spf: not as written
	w := edit("delete", txt("@", "v=spf1 a mx ~all"), nil)
	if _, err := f.applier().Apply(context.Background(), w); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 2 || f.calls[0].replace || !f.calls[1].replace || !reflect.DeepEqual(f.calls[1].replaceRdata, []string{`"lab-a"`}) {
		t.Fatalf("calls %+v", f.calls)
	}
	if strings.Contains(f.text, "spf1") {
		t.Fatal("the record is still there")
	}
}

// A new TTL for a set that keeps other records is a REPLACE (one TTL per
// RRset); a failed change falls back to a REPLACE as well.
func TestPowerDNSApplierReplacesForTTLAndFailure(t *testing.T) {
	f := &fakePDNSZone{t: t, text: cyberZone, stored: map[string]bool{`"lab-a"`: true}}
	nw := txt("@", "lab-b")
	nw.TTL = 300
	if _, err := f.applier().Apply(context.Background(), edit("create", nil, nw)); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 1 || !f.calls[0].replace || f.calls[0].ttl != 300 || len(f.calls[0].replaceRdata) != 3 {
		t.Fatalf("TTL change: calls %+v", f.calls)
	}
	f = &fakePDNSZone{t: t, text: cyberZone, stored: map[string]bool{`"lab-a"`: true}, failChg: source.ErrNoSingleRecordChanges}
	if _, err := f.applier().Apply(context.Background(), edit("create", nil, txt("@", "lab-b"))); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 2 || !f.calls[1].replace {
		t.Fatalf("failed change: calls %+v", f.calls)
	}
}

// The PATCH ChangeRecords sends: PRUNE then EXTEND, each with the TTL, to a
// PowerDNS that takes them; nothing at all to one older than 4.9.12/5.0.2.
func TestChangeRecordsPatch(t *testing.T) {
	for _, tt := range []struct {
		version string
		ok      bool
	}{{"5.0.7", true}, {"5.0.1", false}, {"4.9.12", true}, {"4.9.11", false}, {"4.8.4", false}, {"5.1.0", true}, {"master", false}} {
		if source.SupportsPruneExtend(tt.version) != tt.ok {
			t.Errorf("version %s: %v", tt.version, !tt.ok)
		}
	}
	var patches []map[string]any
	version := "5.0.7"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Write([]byte(`{"id":"localhost","version":"` + version + `"}`))
			return
		}
		var body map[string]any
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &body)
		patches = append(patches, body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	keyFile := filepath.Join(t.TempDir(), "key")
	os.WriteFile(keyFile, []byte("secret\n"), 0o600)
	p := &source.PowerDNS{BaseURL: srv.URL, KeyFile: keyFile, CheckListener: func(string) error { return nil }}
	ref := source.ZoneRef{Name: "mapped.example"}
	if err := p.ChangeRecords(context.Background(), ref, "mapped.example.", "TXT", 3600, []string{`"lab-a"`}, []string{`"lab-b"`}); err != nil {
		t.Fatal(err)
	}
	sets := patches[0]["rrsets"].([]any)
	first, second := sets[0].(map[string]any), sets[1].(map[string]any)
	if len(sets) != 2 || first["changetype"] != "PRUNE" || second["changetype"] != "EXTEND" || first["ttl"] != 3600.0 || second["ttl"] != 3600.0 {
		t.Fatalf("PATCH %+v", patches[0])
	}

	version = "4.9.11"
	old := &source.PowerDNS{BaseURL: srv.URL, KeyFile: keyFile, CheckListener: func(string) error { return nil }}
	if err := old.ChangeRecords(context.Background(), ref, "mapped.example.", "TXT", 3600, nil, []string{`"x"`}); !errors.Is(err, source.ErrNoSingleRecordChanges) || len(patches) != 1 {
		t.Fatalf("old server: %v, %d patches", err, len(patches))
	}
}
