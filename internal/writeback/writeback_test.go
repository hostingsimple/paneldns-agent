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
	"strings"
	"testing"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/protocol"
	"github.com/hostingsimple/paneldns-agent/internal/source"
	"github.com/hostingsimple/paneldns-agent/internal/zonefile"
)

const zoneText = `$ORIGIN mapped.example.
mapped.example. 3600 IN SOA ns1.panel.example. hostmaster.mapped.example. 2026112001 3600 900 604800 300
mapped.example. 3600 IN NS ns1.panel.example.
mapped.example. 300 IN A 192.0.2.10
www.mapped.example. 300 IN CNAME mapped.example.
mapped.example. 300 IN MX 10 mail.mapped.example.
`

func canon(t *testing.T, text string) *zonefile.Canonical {
	t.Helper()
	rrs, err := zonefile.Parse([]byte(text), zonefile.Options{Origin: "mapped.example"})
	if err != nil {
		t.Fatal(err)
	}
	rrs, _ = zonefile.Strip(rrs)
	c, err := zonefile.MakeCanonical(rrs, "mapped.example")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func ip(n int) *int { return &n }

func edit(action string, old, nw *protocol.WritebackRecord) protocol.Writeback {
	ref := nw
	if ref == nil {
		ref = old
	}
	return protocol.Writeback{
		ID: 7, Nonce: "0123456789abcdef0123456789abcdef", Zone: "mapped.example", Owner: "alice",
		Action: action, Name: ref.Name, Type: ref.Type, Old: old, New: nw, ExpiresAt: time.Now().Add(time.Hour).Unix(),
	}
}

// TestRRSetHashMatchesPanelDNS pins the hash PanelDNS computes
// (ClusterWriteback::rrsetHash(), PanelSyncWritebackTest): the apex A set of
// this zone is the one canonical line, and an empty set hashes "".
func TestRRSetHashMatchesPanelDNS(t *testing.T) {
	c := canon(t, zoneText)
	if got := RRSetHash(c, "mapped.example.", "A"); got != "4d284069f541db77c26eb4284f64a5405c2caffa8e1ca6ae5104d2a332d0c0c5" {
		t.Fatalf("apex A hash %s", got)
	}
	if got := RRSetHash(c, "nothing.mapped.example.", "A"); got != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatalf("empty set hash %s", got)
	}
}

func TestCheck(t *testing.T) {
	now := time.Now()
	a := &protocol.WritebackRecord{Name: "shop", Type: "A", Content: "192.0.2.7", TTL: 300}
	if f := Check(edit("create", nil, a), now); f != nil {
		t.Fatalf("valid create refused: %v", f)
	}
	cases := map[string]struct {
		w    protocol.Writeback
		code string
	}{
		"NS":         {edit("create", nil, &protocol.WritebackRecord{Name: "sub", Type: "NS", Content: "ns.example.net", TTL: 300}), CodeType},
		"SOA":        {edit("create", nil, &protocol.WritebackRecord{Name: "@", Type: "SOA", Content: "x", TTL: 300}), CodeType},
		"bad IPv4":   {edit("create", nil, &protocol.WritebackRecord{Name: "x", Type: "A", Content: "300.1.1.1", TTL: 300}), CodeInvalid},
		"apex CNAME": {edit("create", nil, &protocol.WritebackRecord{Name: "@", Type: "CNAME", Content: "x.example.net", TTL: 300}), CodeInvalid},
		"outside":    {edit("create", nil, &protocol.WritebackRecord{Name: "evil.example.org.", Type: "A", Content: "192.0.2.1", TTL: 300}), CodeInvalid},
		"bad label":  {edit("create", nil, &protocol.WritebackRecord{Name: "a b", Type: "A", Content: "192.0.2.1", TTL: 300}), CodeInvalid},
		"TTL":        {edit("create", nil, &protocol.WritebackRecord{Name: "x", Type: "A", Content: "192.0.2.1", TTL: 5}), CodeInvalid},
		"MX prio":    {edit("create", nil, &protocol.WritebackRecord{Name: "@", Type: "MX", Content: "mail.example.net", TTL: 300}), CodeInvalid},
		"TXT ctrl":   {edit("create", nil, &protocol.WritebackRecord{Name: "@", Type: "TXT", Content: "a\nb", TTL: 300}), CodeInvalid},
		"rename":     {edit("update", &protocol.WritebackRecord{Name: "a", Type: "A", Content: "192.0.2.1", TTL: 300}, &protocol.WritebackRecord{Name: "b", Type: "A", Content: "192.0.2.1", TTL: 300}), CodeInvalid},
		"no old":     {edit("delete", nil, a), CodeInvalid},
	}
	for name, c := range cases {
		if f := Check(c.w, now); f == nil || f.Code != c.code {
			t.Errorf("%s: got %v, want %s", name, f, c.code)
		}
	}
	expired := edit("create", nil, a)
	expired.ExpiresAt = now.Add(-time.Minute).Unix()
	if f := Check(expired, now); f == nil || f.Code != CodeExpired {
		t.Errorf("expired: %v", f)
	}
	// R2-7: every edit PanelDNS sends expires, and within MaxLifetime; the
	// root helper keeps applied ids until then.
	for name, exp := range map[string]int64{"no expiry": 0, "negative": -1, "far ahead": now.Add(MaxLifetime + time.Hour).Unix()} {
		w := edit("create", nil, a)
		w.ExpiresAt = exp
		if f := Check(w, now); f == nil || f.Code != CodeInvalid {
			t.Errorf("%s: %v", name, f)
		}
	}
}

func TestNewSetAndPresentation(t *testing.T) {
	c := canon(t, zoneText)
	// Update the apex A: the old value goes, the new one comes, with its TTL.
	set, ttl, err := NewSet(c, edit("update",
		&protocol.WritebackRecord{Name: "@", Type: "A", Content: "192.0.2.10", TTL: 300},
		&protocol.WritebackRecord{Name: "@", Type: "A", Content: "192.0.2.99", TTL: 600}))
	if err != nil || len(set) != 1 || set[0] != "192.0.2.99" || ttl != 600 {
		t.Fatalf("update: %v %d %v", set, ttl, err)
	}
	// Delete the MX: an empty set.
	set, _, err = NewSet(c, edit("delete", &protocol.WritebackRecord{Name: "@", Type: "MX", Content: "mail.mapped.example", TTL: 300, Priority: ip(10)}, nil))
	if err != nil || len(set) != 0 {
		t.Fatalf("delete: %v %v", set, err)
	}
	// A record that isn't there can't be changed.
	_, _, err = NewSet(c, edit("delete", &protocol.WritebackRecord{Name: "@", Type: "A", Content: "192.0.2.55", TTL: 300}, nil))
	var f *Failure
	if !errors.As(err, &f) || f.Code != CodeRefusedByPanel {
		t.Fatalf("missing record: %v", err)
	}
	if got := Presentation(&protocol.WritebackRecord{Type: "TXT", Content: `v=spf1 "x" \ -all`}); got != `"v=spf1 \"x\" \\ -all"` {
		t.Fatalf("TXT presentation %s", got)
	}
	if got := Presentation(&protocol.WritebackRecord{Type: "SRV", Content: "5 443 sip.example.net", Priority: ip(10)}); got != "10 5 443 sip.example.net." {
		t.Fatalf("SRV presentation %s", got)
	}
}

type fakeAPI struct {
	pull  []protocol.Writeback
	acks  [][]protocol.WritebackResult
	fail  error
	pulls int
}

func (f *fakeAPI) WritebacksPull(context.Context) (*protocol.WritebacksPullResponse, error) {
	f.pulls++
	if f.fail != nil {
		return nil, f.fail
	}
	ws := f.pull
	f.pull = nil
	return &protocol.WritebacksPullResponse{Writebacks: ws}, nil
}

func (f *fakeAPI) WritebacksAck(_ context.Context, r *protocol.WritebacksAckRequest) (*protocol.WritebacksAckResponse, error) {
	if f.fail != nil {
		return nil, f.fail
	}
	f.acks = append(f.acks, r.Results)
	return &protocol.WritebacksAckResponse{Taken: len(r.Results)}, nil
}

type fakeOwners map[string]string

func (fakeOwners) Reload() error { return nil }
func (o fakeOwners) Owner(z string) (string, bool) {
	v, ok := o[z]
	return v, ok
}

type fakeApplier struct {
	applied []protocol.Writeback
	err     error
	pending bool
	results []protocol.WritebackResult
}

func (a *fakeApplier) Apply(_ context.Context, w protocol.Writeback) (bool, error) {
	if a.err != nil {
		return false, a.err
	}
	a.applied = append(a.applied, w)
	return a.pending, nil
}

func (a *fakeApplier) Results() []protocol.WritebackResult {
	r := a.results
	a.results = nil
	return r
}

func runner(t *testing.T, api *fakeAPI, ap *fakeApplier, text string) *Runner {
	t.Helper()
	c := canon(t, text)
	return &Runner{
		API: api, Owners: fakeOwners{"mapped.example": "alice"}, Apply: ap,
		Read:  func(context.Context, string) (*zonefile.Canonical, error) { return c, nil },
		Store: &Store{Path: filepath.Join(t.TempDir(), StoreFile)},
	}
}

func createShop(t *testing.T) protocol.Writeback {
	w := edit("create", nil, &protocol.WritebackRecord{Name: "shop", Type: "A", Content: "192.0.2.7", TTL: 300})
	w.RRSetHash = RRSetHash(canon(t, zoneText), "shop.mapped.example.", "A")
	return w
}

func TestRunnerAppliesChecksAndAcks(t *testing.T) {
	ctx := context.Background()
	api, ap := &fakeAPI{}, &fakeApplier{}
	r := runner(t, api, ap, zoneText)

	ok := createShop(t)
	conflict := ok
	conflict.ID, conflict.RRSetHash = 8, "stale"
	stranger := ok
	stranger.ID, stranger.Owner = 9, "mallory"
	api.pull = []protocol.Writeback{ok, conflict, stranger}
	if n, err := r.Run(ctx); err != nil || n != 3 {
		t.Fatalf("run: %d %v", n, err)
	}
	if len(ap.applied) != 1 || ap.applied[0].ID != 7 {
		t.Fatalf("applied %+v", ap.applied)
	}
	got := map[int64]protocol.WritebackResult{}
	for _, res := range api.acks[0] {
		got[res.ID] = res
	}
	if got[7].Status != protocol.WritebackApplied || got[8].Status != protocol.WritebackConflict || got[9].Code != CodeNotOwner {
		t.Fatalf("results %+v", got)
	}

	// The same edit again is never made twice.
	api.pull = []protocol.Writeback{ok}
	if _, err := r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if len(ap.applied) != 1 || api.acks[1][0].Code != CodeReplayed {
		t.Fatalf("replay: applied %d, ack %+v", len(ap.applied), api.acks[1])
	}
}

func TestRunnerResendsALostAck(t *testing.T) {
	ctx := context.Background()
	api, ap := &fakeAPI{}, &fakeApplier{}
	r := runner(t, api, ap, zoneText)
	w := createShop(t)
	api.pull = []protocol.Writeback{w}
	// The pull works; the ack fails.
	r.API = &ackFailer{fakeAPI: api}
	if _, err := r.Run(ctx); err == nil {
		t.Fatal("expected the ack error")
	}
	if len(ap.applied) != 1 {
		t.Fatalf("applied %d", len(ap.applied))
	}
	// Redelivered: the kept result is sent, the edit isn't made again.
	r.API = api
	api.pull = []protocol.Writeback{w}
	if n, err := r.Run(ctx); err != nil || n != 1 {
		t.Fatalf("resend: %d %v", n, err)
	}
	if len(ap.applied) != 1 || api.acks[0][0].Status != protocol.WritebackApplied {
		t.Fatalf("applied %d acks %+v", len(ap.applied), api.acks)
	}
}

type ackFailer struct{ *fakeAPI }

func (a *ackFailer) WritebacksAck(context.Context, *protocol.WritebacksAckRequest) (*protocol.WritebacksAckResponse, error) {
	return nil, errors.New("connection reset")
}

func TestRunnerSpoolsAndReportsLater(t *testing.T) {
	ctx := context.Background()
	api, ap := &fakeAPI{}, &fakeApplier{pending: true}
	r := runner(t, api, ap, zoneText)
	w := createShop(t)
	api.pull = []protocol.Writeback{w}
	if n, err := r.Run(ctx); err != nil || n != 0 {
		t.Fatalf("spooled run: %d %v", n, err)
	}
	// Delivered again while the root helper works on it: not spooled twice.
	api.pull = []protocol.Writeback{w}
	r.Run(ctx)
	if len(ap.applied) != 1 {
		t.Fatalf("spooled twice: %d", len(ap.applied))
	}
	ap.results = []protocol.WritebackResult{{ID: w.ID, Nonce: w.Nonce, Status: protocol.WritebackApplied}}
	if n, err := r.Run(ctx); err != nil || n != 1 || api.acks[0][0].Status != protocol.WritebackApplied {
		t.Fatalf("result run: %d %v %+v", n, err, api.acks)
	}
}

func TestRunnerCapsPerZone(t *testing.T) {
	ctx := context.Background()
	api, ap := &fakeAPI{}, &fakeApplier{}
	r := runner(t, api, ap, zoneText)
	base := createShop(t)
	for i := 0; i < MaxPerZoneDay; i++ {
		r.Store.Take("mapped.example", time.Now())
	}
	base.ID = 100
	api.pull = []protocol.Writeback{base}
	r.Run(ctx)
	if len(ap.applied) != 0 || api.acks[0][0].Code != CodeCap {
		t.Fatalf("cap: %d %+v", len(ap.applied), api.acks)
	}
}

func TestRunnerWithoutOwnerFileRefuses(t *testing.T) {
	ctx := context.Background()
	api, ap := &fakeAPI{}, &fakeApplier{}
	r := runner(t, api, ap, zoneText)
	r.Owners = nil
	api.pull = []protocol.Writeback{createShop(t)}
	r.Run(ctx)
	if len(ap.applied) != 0 || api.acks[0][0].Code != CodeNotOwner {
		t.Fatalf("no owners: %+v", api.acks)
	}
}

// A panel this version can't write to answers unsupported (D-36), even
// though it has no owner file (Plesk) and whatever the edit holds: before
// the fix the owner check answered not_owner first. Nothing is read, made or
// counted against the caps.
func TestRunnerUnsupportedPanel(t *testing.T) {
	ctx := context.Background()
	api := &fakeAPI{}
	reads := 0
	r := &Runner{
		API: api, Apply: Unsupported{Panel: "plesk"},
		Read:  func(context.Context, string) (*zonefile.Canonical, error) { reads++; return canon(t, zoneText), nil },
		Store: &Store{Path: filepath.Join(t.TempDir(), StoreFile)},
	}
	bad := edit("create", nil, &protocol.WritebackRecord{Name: "sub", Type: "NS", Content: "ns.example.net", TTL: 300})
	bad.ID = 8
	api.pull = []protocol.Writeback{createShop(t), bad}
	if n, err := r.Run(ctx); err != nil || n != 2 {
		t.Fatalf("run: %d %v", n, err)
	}
	for _, res := range api.acks[0] {
		if res.Status != protocol.WritebackFailed || res.Code != CodeUnsupported || !strings.Contains(res.Message, "plesk") {
			t.Errorf("result %+v, want failed/unsupported", res)
		}
	}
	if reads != 0 {
		t.Errorf("the zone was read %d times for an unsupported panel", reads)
	}
	if !r.Store.Take("mapped.example", time.Now()) {
		t.Error("an unsupported edit counted against the zone's cap")
	}

	// The root helper's path answers the same, without its record (replay
	// set and caps) being asked.
	admits := 0
	res := ApplyOne(ctx, createShop(t), nil, r.Read, Unsupported{Panel: "plesk"}, time.Now(),
		func(protocol.Writeback, time.Time) error { admits++; return nil })
	if res.Status != protocol.WritebackFailed || res.Code != CodeUnsupported {
		t.Fatalf("ApplyOne: %+v", res)
	}
	if admits != 0 || reads != 0 {
		t.Fatalf("an unsupported edit reached the helper's record (%d) or read the zone (%d)", admits, reads)
	}
}

func TestCPanelCalls(t *testing.T) {
	ctx := context.Background()
	var calls [][]string
	dump := `{"metadata":{"result":1},"data":{"zone":[{"record":[
		{"Line":12,"name":"mapped.example.","type":"A","address":"192.0.2.10","ttl":300},
		{"Line":13,"name":"mapped.example.","type":"MX","exchange":"mail.mapped.example","preference":10,"ttl":300},
		{"Line":14,"name":"mapped.example.","type":"TXT","txtdata":"v=spf1 -all","ttl":300}]}]}}`
	cp := CPanel{Run: func(_ context.Context, argv []string) ([]byte, error) {
		calls = append(calls, argv)
		if argv[2] == "dumpzone" {
			return []byte(dump), nil
		}
		return []byte(`{"metadata":{"result":1}}`), nil
	}}
	if _, err := cp.Apply(ctx, edit("create", nil, &protocol.WritebackRecord{Name: "@", Type: "TXT", Content: "hello world", TTL: 300})); err != nil {
		t.Fatal(err)
	}
	want := []string{WHMAPI1, "--output=json", "addzonerecord", "domain=mapped.example", "name=mapped.example.", "class=IN", "ttl=300", "type=TXT", "txtdata=%22hello%20world%22"}
	if strings.Join(calls[0], "|") != strings.Join(want, "|") {
		t.Fatalf("create argv %q", calls[0])
	}
	calls = nil
	if _, err := cp.Apply(ctx, edit("update",
		&protocol.WritebackRecord{Name: "@", Type: "MX", Content: "mail.mapped.example", TTL: 300, Priority: ip(10)},
		&protocol.WritebackRecord{Name: "@", Type: "MX", Content: "mx2.example.net", TTL: 600, Priority: ip(20)})); err != nil {
		t.Fatal(err)
	}
	if calls[1][2] != "editzonerecord" || calls[1][4] != "line=13" || calls[1][len(calls[1])-2] != "exchange=mx2.example.net." {
		t.Fatalf("update argv %q", calls[1])
	}
	calls = nil
	if _, err := cp.Apply(ctx, edit("delete", &protocol.WritebackRecord{Name: "@", Type: "A", Content: "192.0.2.10", TTL: 300}, nil)); err != nil {
		t.Fatal(err)
	}
	if strings.Join(calls[1], " ") != WHMAPI1+" --output=json removezonerecord zone=mapped.example line=12" {
		t.Fatalf("delete argv %q", calls[1])
	}
	// CP-TXT-ALTER-01: values WHM would store as something else are refused.
	_, err := cp.Apply(ctx, edit("create", nil, &protocol.WritebackRecord{Name: "@", Type: "TXT", Content: `a "b" c`, TTL: 300}))
	var f *Failure
	if !errors.As(err, &f) || f.Code != CodeInvalid {
		t.Fatalf("quoted TXT: %v", err)
	}
	// cPanel refusing: the reason is kept.
	cp.Run = func(context.Context, []string) ([]byte, error) {
		return []byte(`{"metadata":{"result":0,"reason":"Invalid zone"}}`), nil
	}
	if _, err := cp.Apply(ctx, edit("create", nil, &protocol.WritebackRecord{Name: "x", Type: "A", Content: "192.0.2.1", TTL: 300})); err == nil || !strings.Contains(err.Error(), "Invalid zone") {
		t.Fatalf("refusal: %v", err)
	}
}

func TestPowerDNSReplace(t *testing.T) {
	var body map[string]any
	var method, path, key string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method, path, key = r.Method, r.URL.EscapedPath(), r.Header.Get("X-API-Key")
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &body)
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
	if _, err := a.Apply(context.Background(), w); err != nil {
		t.Fatal(err)
	}
	set := body["rrsets"].([]any)[0].(map[string]any)
	recs := set["records"].([]any)
	if method != http.MethodPatch || path != "/api/v1/servers/localhost/zones/mapped.example." || key != "secret" ||
		set["changetype"] != "REPLACE" || set["name"] != "mapped.example." || len(recs) != 2 {
		t.Fatalf("PATCH %s %s %q %+v", method, path, key, set)
	}
}

// D-42 (measured on WHM 11.138): editzonerecord mangles a TXT value of
// more than one character-string, so such an update removes the record and
// adds the new one; a failed add puts the old record back.
func TestCPanelLongTXTUpdateIsRemoveAndAdd(t *testing.T) {
	ctx := context.Background()
	long := strings.Repeat("v=DKIM1; k=rsa; p=MIIB", 15)
	dump := `{"metadata":{"result":1},"data":{"zone":[{"record":[
		{"Line":21,"name":"sel._domainkey.mapped.example.","type":"TXT","txtdata":"short","ttl":300}]}]}}`
	var calls []string
	failAdd := 0
	cp := CPanel{Run: func(_ context.Context, argv []string) ([]byte, error) {
		calls = append(calls, argv[2])
		switch argv[2] {
		case "dumpzone":
			return []byte(dump), nil
		case "addzonerecord":
			if failAdd > 0 {
				failAdd--
				return []byte(`{"metadata":{"result":0,"reason":"nope"}}`), nil
			}
		case "removezonerecord":
			if argv[len(argv)-1] != "line=21" {
				t.Fatalf("removes %q", argv)
			}
		}
		return []byte(`{"metadata":{"result":1}}`), nil
	}}
	old := &protocol.WritebackRecord{Name: "sel._domainkey", Type: "TXT", Content: "short", TTL: 300}
	nw := &protocol.WritebackRecord{Name: "sel._domainkey", Type: "TXT", Content: long, TTL: 300}
	if _, err := cp.Apply(ctx, edit("update", old, nw)); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(calls, " "); got != "dumpzone removezonerecord addzonerecord" {
		t.Fatalf("calls %s", got)
	}
	calls, failAdd = nil, 1
	_, err := cp.Apply(ctx, edit("update", old, nw))
	if err == nil || !strings.Contains(err.Error(), "put back") {
		t.Fatalf("failed add: %v", err)
	}
	if got := strings.Join(calls, " "); got != "dumpzone removezonerecord addzonerecord addzonerecord" {
		t.Fatalf("calls %s", got)
	}
	// A value of one character-string is still edited in place.
	calls = nil
	nw.Content = strings.Repeat("x", 255)
	if _, err := cp.Apply(ctx, edit("update", old, nw)); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(calls, " "); got != "dumpzone editzonerecord" {
		t.Fatalf("calls %s", got)
	}
}
