package writeback

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/hostingsimple/paneldns-agent/internal/protocol"
)

// fakeCyberPanel behaves as CyberPanel 3.0's CLI was read and measured to
// (D-47): it stores name and content exactly as given, answers success but
// adds nothing when the same name, type and content exist, or for A, AAAA,
// CNAME, SRV and CAA when any record of that name and type exists; it lists
// a zone as a JSON string holding a JSON array, after other output.
type fakeCyberPanel struct {
	t        *testing.T
	recs     []cpRecord
	next     int64
	calls    []string
	failNext string // a function whose next call fails
	zoneOf   func(name string) string
}

func newFakeCP(t *testing.T) *fakeCyberPanel {
	f := &fakeCyberPanel{t: t, next: 100}
	// What CyberPanel's website template made: TXT stored without quotes.
	f.add("mapped.example", "A", "192.0.2.10", 0, 3600)
	f.add("mapped.example", "TXT", "v=spf1 a mx ~all", 0, 3600)
	f.add("_dmarc.mapped.example", "TXT", "v=DMARC1; p=none;", 0, 3600)
	f.add("mapped.example", "MX", "mail.mapped.example", 10, 3600)
	f.calls = nil
	return f
}

func (f *fakeCyberPanel) add(name, typ, content string, prio, ttl int) {
	f.next++
	f.recs = append(f.recs, cpRecord{ID: f.next, Name: name, Type: typ, Content: content, Priority: prio, TTL: ttl})
}

func (f *fakeCyberPanel) run(_ context.Context, argv []string) ([]byte, error) {
	if argv[0] != CyberPanelCLI {
		f.t.Fatalf("ran %q", argv[0])
	}
	fn := argv[1]
	args := map[string]string{}
	for _, a := range argv[2:] {
		k, v, ok := strings.Cut(a, "=")
		if !ok || !strings.HasPrefix(k, "--") {
			f.t.Fatalf("argument %q is not --key=value", a)
		}
		args[k[2:]] = v
	}
	f.calls = append(f.calls, fn)
	if f.failNext == fn {
		f.failNext = ""
		return []byte(`{"success": 0, "errorMessage": "test failure"}` + "\n"), nil
	}
	ok := []byte("Some Django warning\n{\"success\": 1, \"errorMessage\": \"None\"}\n")
	switch fn {
	case "listDNSJson":
		var in []cpRecord
		for _, r := range f.recs {
			if f.zoneOfName(r.Name) == args["domainName"] {
				in = append(in, r)
			}
		}
		b, _ := json.Marshal(in)
		s, _ := json.Marshal(string(b))
		return append([]byte("noise line\n"), s...), nil
	case "deleteDNSRecord":
		id, _ := strconv.ParseInt(args["recordID"], 10, 64)
		for i, r := range f.recs {
			if r.ID == id {
				f.recs = append(f.recs[:i], f.recs[i+1:]...)
				return ok, nil
			}
		}
		return []byte(`{"success": 0, "errorMessage": "Records matching query does not exist."}`), nil
	case "createDNSRecord":
		name, typ, content := args["name"], args["recordType"], args["value"]
		prio, _ := strconv.Atoi(args["priority"])
		ttl, _ := strconv.Atoi(args["ttl"])
		for _, r := range f.recs {
			if r.Name == name && r.Type == typ && (r.Content == content || cpOneOfAKind[typ]) {
				return ok, nil // CyberPanel adds nothing, and says success
			}
		}
		f.add(name, typ, content, prio, ttl)
		return ok, nil
	}
	f.t.Fatalf("unexpected function %s", fn)
	return nil, nil
}

func (f *fakeCyberPanel) zoneOfName(name string) string {
	if f.zoneOf != nil {
		return f.zoneOf(name)
	}
	return "mapped.example"
}

func (f *fakeCyberPanel) applier() CyberPanel { return CyberPanel{Run: f.run} }

func (f *fakeCyberPanel) has(name, typ, content string) bool {
	for _, r := range f.recs {
		if r.Name == name && r.Type == typ && r.Content == content {
			return true
		}
	}
	return false
}

func cpEdit(action string, old, nw *protocol.WritebackRecord) protocol.Writeback {
	return edit(action, old, nw)
}

func rec(name, typ, content string, ttl int) *protocol.WritebackRecord {
	return &protocol.WritebackRecord{Name: name, Type: typ, Content: content, TTL: ttl}
}

// D-47: a TXT is stored in quoted presentation form, exactly, whatever it
// holds (quotes, "&", ";", "%", backslashes, non-ASCII text, more than 255
// bytes), the row is read back before the edit is answered, and the panel's
// own unquoted siblings are left alone.
func TestCyberPanelAddTXT(t *testing.T) {
	long := strings.Repeat("x", 300)
	for content, stored := range map[string]string{
		"pdns-lab":      `"pdns-lab"`,
		`say "hi" now`:  `"say \"hi\" now"`,
		"a&b;c%d e":     `"a&b;c%d e"`,
		`back\slash`:    `"back\\slash"`,
		"café ✓":        `"caf\195\169 \226\156\147"`,
		"-leading dash": `"-leading dash"`,
		long:            `"` + long[:255] + `" "` + long[255:] + `"`,
	} {
		f := newFakeCP(t)
		if _, err := f.applier().Apply(context.Background(), cpEdit("create", nil, rec("@", "TXT", content, 3600))); err != nil {
			t.Fatalf("%q: %v", content, err)
		}
		if !f.has("mapped.example", "TXT", stored) {
			t.Fatalf("%q: stored %+v, want %s", content, f.recs, stored)
		}
		if !f.has("mapped.example", "TXT", "v=spf1 a mx ~all") {
			t.Fatalf("%q: the panel's own TXT changed", content)
		}
		if got := strings.Join(f.calls, ","); got != "listDNSJson,createDNSRecord,listDNSJson" {
			t.Fatalf("%q: calls %s", content, got)
		}
	}
}

// An edit is a delete and a create (CyberPanel has no edit), of the panel's
// own unquoted record too; a deletion removes exactly the matching row.
func TestCyberPanelEditAndDelete(t *testing.T) {
	f := newFakeCP(t)
	w := cpEdit("update", rec("_dmarc", "TXT", "v=DMARC1; p=none;", 3600), rec("_dmarc", "TXT", "v=DMARC1; p=quarantine;", 3600))
	if _, err := f.applier().Apply(context.Background(), w); err != nil {
		t.Fatal(err)
	}
	if f.has("_dmarc.mapped.example", "TXT", "v=DMARC1; p=none;") || !f.has("_dmarc.mapped.example", "TXT", `"v=DMARC1; p=quarantine;"`) {
		t.Fatalf("records %+v", f.recs)
	}
	if got := strings.Join(f.calls, ","); got != "listDNSJson,deleteDNSRecord,createDNSRecord,listDNSJson" {
		t.Fatalf("calls %s", got)
	}
	f.calls = nil
	if _, err := f.applier().Apply(context.Background(), cpEdit("update", rec("@", "A", "192.0.2.10", 3600), rec("@", "A", "192.0.2.11", 300))); err != nil {
		t.Fatal(err)
	}
	if !f.has("mapped.example", "A", "192.0.2.11") || f.has("mapped.example", "A", "192.0.2.10") {
		t.Fatalf("A edit: %+v", f.recs)
	}
	if _, err := f.applier().Apply(context.Background(), cpEdit("delete", rec("@", "MX", "mail.mapped.example", 3600), nil)); err == nil {
		t.Fatal("deleted an MX the edit didn't describe (priority 0, the panel's is 10)")
	}
	prio := 10
	mx := rec("@", "MX", "mail.mapped.example", 3600)
	mx.Priority = &prio
	if _, err := f.applier().Apply(context.Background(), cpEdit("delete", mx, nil)); err != nil {
		t.Fatal(err)
	}
	if f.has("mapped.example", "MX", "mail.mapped.example") {
		t.Fatal("MX not deleted")
	}
}

// MX, SRV and CNAME go in as CyberPanel stores them: names without the
// trailing dot, the priority in its own column.
func TestCyberPanelNameValues(t *testing.T) {
	f := newFakeCP(t)
	prio := 20
	mx := rec("@", "MX", "mx2.mapped.example", 3600)
	mx.Priority = &prio
	srv := rec("_sip._tcp", "SRV", "5 5060 sip.mapped.example", 3600)
	srv.Priority = &prio
	for _, r := range []*protocol.WritebackRecord{mx, srv, rec("www2", "CNAME", "mapped.example.", 3600), rec("@", "CAA", `0 issue "letsencrypt.org"`, 3600)} {
		if _, err := f.applier().Apply(context.Background(), cpEdit("create", nil, r)); err != nil {
			t.Fatalf("%s: %v", r.Type, err)
		}
	}
	for _, want := range []cpRecord{
		{Name: "mapped.example", Type: "MX", Content: "mx2.mapped.example", Priority: 20},
		{Name: "_sip._tcp.mapped.example", Type: "SRV", Content: "5 5060 sip.mapped.example", Priority: 20},
		{Name: "www2.mapped.example", Type: "CNAME", Content: "mapped.example"},
		{Name: "mapped.example", Type: "CAA", Content: `0 issue "letsencrypt.org"`},
	} {
		found := false
		for _, r := range f.recs {
			found = found || (r.Name == want.Name && r.Type == want.Type && r.Content == want.Content && r.Priority == want.Priority)
		}
		if !found {
			t.Errorf("no %+v in %+v", want, f.recs)
		}
	}
}

// CyberPanel adds nothing (and answers success) for a second A, AAAA,
// CNAME, SRV or CAA of a name: refused before the CLI runs. Adding a record
// CyberPanel already holds in its own form is applied without a second row.
func TestCyberPanelRefusals(t *testing.T) {
	f := newFakeCP(t)
	_, err := f.applier().Apply(context.Background(), cpEdit("create", nil, rec("@", "A", "192.0.2.99", 3600)))
	var fl *Failure
	if !errors.As(err, &fl) || fl.Code != CodeRefusedByPanel || !strings.Contains(fl.Message, "one A record") {
		t.Fatalf("second A: %v", err)
	}
	if strings.Join(f.calls, ",") != "listDNSJson" {
		t.Fatalf("calls %v", f.calls)
	}
	n := len(f.recs)
	if _, err := f.applier().Apply(context.Background(), cpEdit("create", nil, rec("@", "TXT", "v=spf1 a mx ~all", 3600))); err != nil || len(f.recs) != n {
		t.Fatalf("existing TXT added again: %v, %d rows", err, len(f.recs))
	}
	long := strings.Repeat("y", MaxCyberPanelContent)
	if _, err := f.applier().Apply(context.Background(), cpEdit("create", nil, rec("@", "TXT", long, 3600))); !errors.As(err, &fl) || fl.Code != CodeInvalid {
		t.Fatalf("over 1000 characters: %v", err)
	}
	if _, err := f.applier().Apply(context.Background(), cpEdit("delete", rec("gone", "TXT", "x", 3600), nil)); !errors.As(err, &fl) || fl.Code != CodeRefusedByPanel {
		t.Fatalf("missing record: %v", err)
	}
}

// A create that fails, or doesn't read back, puts the deleted record back
// as CyberPanel stored it, and the edit is refused.
func TestCyberPanelEditRollsBack(t *testing.T) {
	f := newFakeCP(t)
	f.failNext = "createDNSRecord"
	w := cpEdit("update", rec("_dmarc", "TXT", "v=DMARC1; p=none;", 3600), rec("_dmarc", "TXT", "v=DMARC1; p=reject;", 3600))
	if _, err := f.applier().Apply(context.Background(), w); err == nil {
		t.Fatal("a failed create was applied")
	}
	if !f.has("_dmarc.mapped.example", "TXT", "v=DMARC1; p=none;") || f.has("_dmarc.mapped.example", "TXT", `"v=DMARC1; p=reject;"`) {
		t.Fatalf("not rolled back: %+v", f.recs)
	}

	// CyberPanel picks the zone itself: a record for sub.mapped.example it
	// put in mapped.example is found and removed again, and the old record
	// put back.
	f = newFakeCP(t)
	f.add("sub.mapped.example", "TXT", `"old"`, 0, 3600)
	f.zoneOf = func(name string) string {
		if name == "sub.mapped.example" && len(f.recs) > 0 && f.recs[len(f.recs)-1].Content != `"old"` {
			return "mapped.example"
		}
		if strings.HasSuffix(name, "sub.mapped.example") {
			return "sub.mapped.example"
		}
		return "mapped.example"
	}
	w = protocol.Writeback{ID: 9, Nonce: "0123456789abcdef0123456789abcdef", Zone: "sub.mapped.example", Owner: "alice",
		Action: "update", Name: "@", Type: "TXT", Old: rec("@", "TXT", "old", 3600), New: rec("@", "TXT", "new", 3600)}
	_, err := f.applier().Apply(context.Background(), w)
	if err == nil || !strings.Contains(err.Error(), "didn't store the record") {
		t.Fatalf("wrong zone: %v", err)
	}
	if f.has("sub.mapped.example", "TXT", `"new"`) || !f.has("sub.mapped.example", "TXT", `"old"`) {
		t.Fatalf("stray record kept or old not back: %+v", f.recs)
	}
}
