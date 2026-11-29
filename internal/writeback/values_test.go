package writeback

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/protocol"
)

// Review M-1: a CAA value is printable ASCII without quote or backslash.
// A newline (or any control character) in it would reach whmapi1 and the
// zone file as a line of its own, past the SOA/NS rule.
func TestCAAValueRefusesControlCharacters(t *testing.T) {
	for _, bad := range []string{
		"0 issue \"x\n@ 60 IN NS evil.example.\"",
		"0 issue \"x\r\nwww 60 IN A 192.0.2.66\"",
		"0 issue \"letsencrypt.org\x00\"",
		"0 issue \"letsencrypt.org\x1b[2J\"",
		"0\nissue \"letsencrypt.org\"",
		"0 issue \"café.example\"",
	} {
		w := edit("create", nil, &protocol.WritebackRecord{Name: "@", Type: "CAA", Content: bad, TTL: 300})
		if f := Check(w, time.Now()); f == nil || f.Code != CodeInvalid {
			t.Errorf("CAA %q accepted (%v)", bad, f)
		}
	}
	for _, good := range []string{`0 issue "letsencrypt.org"`, `128 iodef "mailto:security@example.com"`, `0 issuewild ";"`, `0 issue "ca.example; account=123"`} {
		w := edit("create", nil, &protocol.WritebackRecord{Name: "@", Type: "CAA", Content: good, TTL: 300})
		if f := Check(w, time.Now()); f != nil {
			t.Errorf("CAA %q refused: %v", good, f)
		}
	}
}

// Every record's content and name are free of control characters,
// whatever the type.
func TestRecordsRefuseControlCharacters(t *testing.T) {
	prio := 10
	for _, r := range []*protocol.WritebackRecord{
		{Name: "@", Type: "MX", Content: "mail.mapped.example.\n", TTL: 300, Priority: &prio},
		{Name: "www", Type: "CNAME", Content: "x.example.\x00", TTL: 300},
		{Name: "_sip._tcp", Type: "SRV", Content: "5 5060 sip.example.\n", TTL: 300, Priority: &prio},
		{Name: "t", Type: "TXT", Content: "a\nb", TTL: 300},
	} {
		if f := Check(edit("create", nil, r), time.Now()); f == nil {
			t.Errorf("%s %q accepted", r.Type, r.Content)
		}
	}
}

// Review M-2: an absolute record name is held to the same labels as a
// relative one, so neither an escape nor a "%" sequence whmapi1 would
// decode gets through.
func TestAbsoluteNamesCheckedLikeRelative(t *testing.T) {
	for _, bad := range []string{"a%0Ab.mapped.example.", "a\\010b.mapped.example.", "a\\.b.mapped.example.", "a b.mapped.example.", "x\"y.mapped.example."} {
		if _, err := Owner(bad, "mapped.example"); err == nil {
			t.Errorf("Owner(%q) accepted", bad)
		}
	}
	for _, good := range []string{"www.mapped.example.", "_dmarc.mapped.example.", "*.mapped.example.", "mapped.example.", "WWW.Mapped.Example."} {
		if _, err := Owner(good, "mapped.example"); err != nil {
			t.Errorf("Owner(%q): %v", good, err)
		}
	}
}

// Review M-2: whmapi1 URI-decodes its key=value arguments. Every value is
// passed so that decoding gives back exactly the checked value: "%" and
// "+" are encoded, so "%22", "%5C" or "%0A" in a TXT value arrive as
// those three characters, never as a quote, a backslash or a newline.
func TestWHMAPI1ValuesSurviveDecoding(t *testing.T) {
	var argv []string
	cp := CPanel{Run: func(_ context.Context, a []string) ([]byte, error) {
		argv = a
		return []byte(`{"metadata":{"result":1}}`), nil
	}}
	text := `v=spf1 +all %22%22 %5C %0A 100%`
	w := edit("create", nil, &protocol.WritebackRecord{Name: "t", Type: "TXT", Content: text, TTL: 300})
	if f := Check(w, time.Now()); f != nil {
		t.Fatal(f)
	}
	if _, err := cp.Apply(context.Background(), w); err != nil {
		t.Fatal(err)
	}
	var txt string
	for _, a := range argv {
		if v, ok := strings.CutPrefix(a, "txtdata="); ok {
			txt = v
		}
	}
	if txt == "" {
		t.Fatalf("no txtdata in %q", argv)
	}
	// What whmapi1's decoding (form-style: "+" is a space) makes of it.
	got, err := url.QueryUnescape(txt)
	if err != nil {
		t.Fatalf("txtdata %q doesn't decode: %v", txt, err)
	}
	if want := QuoteTXT(text); got != want {
		t.Fatalf("decoded txtdata %q, want %q", got, want)
	}
	if strings.ContainsAny(got[1:len(got)-1], "\n\\") || strings.Count(got, `"`) != 2 {
		t.Fatalf("decoded txtdata carries a quote, backslash or newline: %q", got)
	}
	// A value with neither "%" nor "+" is passed unchanged.
	w = edit("create", nil, &protocol.WritebackRecord{Name: "t", Type: "TXT", Content: "v=spf1 a -all", TTL: 300})
	cp.Apply(context.Background(), w)
	for _, a := range argv {
		if strings.HasPrefix(a, "txtdata=") && a != `txtdata="v=spf1 a -all"` {
			t.Fatalf("plain value changed: %s", a)
		}
	}
}

// The nonce goes into the result file the root helper writes: only a
// plain token is accepted.
func TestNonceIsAPlainToken(t *testing.T) {
	for _, bad := range []string{"x /var/lib/paneldns-agent/p.so y", "0123456789abcdef\n0123", "0123456789abcde", strings.Repeat("a", 129)} {
		w := createShop(t)
		w.Nonce = bad
		if f := Check(w, time.Now()); f == nil || f.Code != CodeInvalid {
			t.Errorf("nonce %q accepted", bad)
		}
	}
	if !ValidNonce("0123456789abcdef0123456789abcdef") {
		t.Fatal("PanelDNS's nonce refused")
	}
}
