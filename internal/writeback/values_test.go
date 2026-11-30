package writeback

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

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

// whmapi1Params is what whmapi1 makes of its arguments, as measured on
// cPanel & WHM 11.138 (D-42): they are joined into one query string, split
// at "&", and each key and value URI-decoded ("+" is a space); the first of
// a repeated key wins.
func whmapi1Params(t *testing.T, args []string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, pair := range strings.Split(strings.Join(args, "&"), "&") {
		k, v, _ := strings.Cut(pair, "=")
		dk, err := url.QueryUnescape(k)
		if err != nil {
			t.Fatalf("key %q doesn't decode: %v", k, err)
		}
		dv, err := url.QueryUnescape(v)
		if err != nil {
			t.Fatalf("value %q doesn't decode: %v", v, err)
		}
		if _, ok := out[dk]; !ok {
			out[dk] = dv
		}
	}
	return out
}

// Review M-2, confirmed on the lab DNSOnly box: whmapi1 URI-decodes its
// key=value arguments and splits them at "&". Every value is passed so that
// whmapi1 gets back exactly the checked value and nothing else: "%22",
// "%5C" or "%0A" arrive as those three characters, "+" stays a plus, and
// an "&" in a TXT or CAA value can't start an argument of its own (with
// "&type=NS" it did, before every byte but the unreserved ones was
// encoded).
func TestWHMAPI1ValuesSurviveDecoding(t *testing.T) {
	var argv []string
	cp := CPanel{Run: func(_ context.Context, a []string) ([]byte, error) {
		argv = a
		return []byte(`{"metadata":{"result":1}}`), nil
	}}
	for _, tc := range []struct {
		typ, content, key, want string
	}{
		{"TXT", `v=spf1 +all %22%22 %5C %0A 100% a"b ;x`, "txtdata", ""},
		{"TXT", `x&type=NS&nsdname=evil.example.&line=1`, "txtdata", ""},
		{"TXT", "café = 1 # 2 ' ~", "txtdata", ""},
		{"TXT", strings.Repeat("a+b%c&d=e ", 40), "txtdata", ""},
		{"CAA", `0 iodef "mailto:a@b.example?x=1&type=NS"`, "value", "mailto:a@b.example?x=1&type=NS"},
		{"CAA", `0 issue "letsencrypt.org; validationmethods=dns-01"`, "value", "letsencrypt.org; validationmethods=dns-01"},
	} {
		w := edit("create", nil, &protocol.WritebackRecord{Name: "t", Type: tc.typ, Content: tc.content, TTL: 300})
		if f := Check(w, time.Now()); f != nil {
			t.Fatalf("%q: %v", tc.content, f)
		}
		if _, err := cp.Apply(context.Background(), w); err != nil {
			t.Fatal(err)
		}
		if len(argv) < 3 || argv[2] != "addzonerecord" {
			t.Fatalf("argv %q", argv)
		}
		for _, a := range argv[3:] {
			k, v, _ := strings.Cut(a, "=")
			if strings.Trim(k, "abcdefghijklmnopqrstuvwxyz") != "" || strings.Trim(v, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~%") != "" {
				t.Fatalf("argument %q is not key=percent-encoded value", a)
			}
		}
		got := whmapi1Params(t, argv[3:])
		want := map[string]string{"domain": "mapped.example", "name": "t.mapped.example.", "class": "IN", "ttl": "300", "type": tc.typ}
		if tc.typ == "TXT" {
			want["txtdata"] = QuoteTXT(tc.content)
		} else {
			want["flag"], want["tag"], want["value"] = "0", strings.Fields(tc.content)[1], tc.want
		}
		if len(got) != len(want) {
			t.Fatalf("%q: whmapi1 would see %d parameters %q, want %q", tc.content, len(got), got, want)
		}
		for k, v := range want {
			if got[k] != v {
				t.Fatalf("%q: whmapi1 would see %s=%q, want %q", tc.content, k, got[k], v)
			}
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

// D-44: a result's message (it may quote a zone file's text or cPanel's
// reason) reaches PanelDNS printable, at most MaxMessage bytes, and cut at
// a character boundary.
func TestResultMessageIsSafe(t *testing.T) {
	w := edit("create", nil, &protocol.WritebackRecord{Name: "t", Type: "A", Content: "192.0.2.1", TTL: 300})
	msg := "zone x: \x1b[2J\x07bad \xff" + strings.Repeat("é", 200)
	got := result(w, protocol.WritebackFailed, CodeInvalid, msg).Message
	if len(got) > MaxMessage || !utf8.ValidString(got) || strings.ContainsAny(got, "\x1b\x07") || !strings.HasPrefix(got, "zone x: ?[2J?bad ?é") {
		t.Fatalf("message %q (%d bytes)", got, len(got))
	}
}
