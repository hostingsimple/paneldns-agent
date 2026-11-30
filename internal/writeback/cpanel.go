package writeback

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/hostingsimple/paneldns-agent/internal/protocol"
)

// WHMAPI1 is cPanel's command-line WHM API 1 client. It runs as root, so
// only the root helper (apply-writebacks) uses it, by this absolute path
// (D-31: never through $PATH).
const WHMAPI1 = "/usr/local/cpanel/bin/whmapi1"

// CPanel makes edits with WHM API 1's zone record calls, as PanelDNS's own
// cPanel driver does (field names checked against a live DNS Only 11.138
// server there):
//
//   - addzonerecord (domain, name, class, ttl, type + the type's fields)
//     https://api.docs.cpanel.net/openapi/whm/operation/addzonerecord/
//   - editzonerecord (domain, line + the same fields)
//     https://api.docs.cpanel.net/openapi/whm/operation/editzonerecord/
//   - removezonerecord (zone, line)
//     https://api.docs.cpanel.net/openapi/whm/operation/removezonerecord/
//   - dumpzone (domain) to find the record's line
//     https://api.docs.cpanel.net/openapi/whm/operation/dumpzone/
//
// Run executes whmapi1 with an argument vector (no shell).
type CPanel struct {
	Run func(ctx context.Context, argv []string) ([]byte, error)
}

type whmResult struct {
	Metadata struct {
		Result int    `json:"result"`
		Reason string `json:"reason"`
	} `json:"metadata"`
	Data struct {
		Zone []struct {
			Record []map[string]any `json:"record"`
		} `json:"zone"`
	} `json:"data"`
}

// whmEscape makes a value survive whmapi1's own handling of its key=value
// arguments, which it joins into one query string and URI-decodes
// (measured on cPanel & WHM 11.138, D-42): an unencoded "+" arrives as a
// space, "%22" as a quote, and an "&" ends the value and starts another
// argument, so "x&type=NS" would add a parameter of its own. Every byte but
// the unreserved ones (RFC 3986: letters, digits, "-", ".", "_", "~") is
// therefore percent-encoded, in every value: whmapi1 decodes them all,
// whatever the key, so the value cPanel acts on is exactly the checked one.
func whmEscape(v string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		if 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&15])
	}
	return b.String()
}

// whmArg is key=value with the value escaped for whmapi1.
func whmArg(kv string) string {
	k, v, ok := strings.Cut(kv, "=")
	if !ok {
		return kv
	}
	return k + "=" + whmEscape(v)
}

func (c CPanel) call(ctx context.Context, fn string, args ...string) (*whmResult, error) {
	argv := []string{WHMAPI1, "--output=json", fn}
	for _, a := range args {
		argv = append(argv, whmArg(a))
	}
	out, err := c.Run(ctx, argv)
	if err != nil && len(out) == 0 {
		return nil, fmt.Errorf("whmapi1 %s: %w", fn, err)
	}
	var r whmResult
	if jerr := json.Unmarshal(out, &r); jerr != nil {
		return nil, fmt.Errorf("whmapi1 %s: unreadable answer: %v", fn, jerr)
	}
	if r.Metadata.Result != 1 {
		reason := r.Metadata.Reason
		if reason == "" {
			reason = "refused"
		}
		return nil, fmt.Errorf("cPanel refused %s: %s", fn, reason)
	}
	return &r, nil
}

// refuseTXT: WHM drops every backslash, and keeps only part of a value with
// two or more double quotes (PanelDNS CP-TXT-ALTER-01, seen on WHM 11.138).
func refuseTXT(text string) error {
	if strings.Contains(text, `\`) {
		return fail(CodeInvalid, "cPanel can't store a backslash in a TXT record")
	}
	if strings.Count(text, `"`) >= 2 {
		return fail(CodeInvalid, "cPanel can't store a TXT record with two or more double quotes")
	}
	return nil
}

// params are a record's addzonerecord/editzonerecord fields, as key=value.
func params(owner string, r *protocol.WritebackRecord) ([]string, error) {
	c := strings.TrimSpace(r.Content)
	p := 0
	if r.Priority != nil {
		p = *r.Priority
	}
	out := []string{"name=" + owner, "class=IN", "ttl=" + strconv.Itoa(r.TTL), "type=" + strings.ToUpper(r.Type)}
	switch strings.ToUpper(r.Type) {
	case "A", "AAAA":
		out = append(out, "address="+c)
	case "CNAME":
		out = append(out, "cname="+fqdn(c))
	case "MX":
		out = append(out, "exchange="+fqdn(c), "preference="+strconv.Itoa(p))
	case "TXT":
		if err := refuseTXT(r.Content); err != nil {
			return nil, err
		}
		// CP-TXT-QUOTE-01: txtdata must include its quotes.
		out = append(out, "txtdata="+QuoteTXT(r.Content))
	case "SRV":
		f := strings.Fields(c)
		if len(f) != 3 {
			return nil, fail(CodeInvalid, "SRV content is \"weight port target\"")
		}
		out = append(out, "priority="+strconv.Itoa(p), "weight="+f[0], "port="+f[1], "target="+fqdn(f[2]))
	case "CAA":
		m := caaRe.FindStringSubmatch(c)
		if m == nil {
			return nil, fail(CodeInvalid, "CAA content is \"flags tag value\"")
		}
		// CP-CAA-FLAG-01: the parameter is `flag`.
		out = append(out, "flag="+m[1], "tag="+m[2], "value="+m[3])
	default:
		return nil, fail(CodeType, "type %q can't be edited", r.Type)
	}
	return out, nil
}

func field(rec map[string]any, k string) string {
	switch v := rec[k].(type) {
	case string:
		return strings.TrimSpace(v)
	case float64:
		return strconv.FormatInt(int64(v), 10)
	}
	return ""
}

// matches reports whether a dumpzone record is r (owner, type and value;
// TTL ignored), comparing host names without their trailing dot.
func matches(rec map[string]any, owner string, r *protocol.WritebackRecord) bool {
	typ := strings.ToUpper(r.Type)
	if strings.ToUpper(field(rec, "type")) != typ || !strings.EqualFold(strings.TrimSuffix(field(rec, "name"), "."), strings.TrimSuffix(owner, ".")) {
		return false
	}
	host := func(s string) string { return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), ".")) }
	c := strings.TrimSpace(r.Content)
	p := ""
	if r.Priority != nil {
		p = strconv.Itoa(*r.Priority)
	}
	switch typ {
	case "A", "AAAA":
		return field(rec, "address") == c
	case "CNAME":
		return host(field(rec, "cname")) == host(c)
	case "MX":
		return host(field(rec, "exchange")) == host(c) && field(rec, "preference") == p
	case "TXT":
		// dumpzone gives txtdata decoded, its strings joined.
		v, _ := rec["txtdata"].(string)
		return v == r.Content
	case "SRV":
		f := strings.Fields(c)
		return len(f) == 3 && field(rec, "priority") == p && field(rec, "weight") == f[0] && field(rec, "port") == f[1] && host(field(rec, "target")) == host(f[2])
	case "CAA":
		m := caaRe.FindStringSubmatch(c)
		return m != nil && field(rec, "flag") == m[1] && field(rec, "tag") == m[2] && field(rec, "value") == m[3]
	}
	return false
}

func (c CPanel) line(ctx context.Context, zone, owner string, r *protocol.WritebackRecord) (string, error) {
	res, err := c.call(ctx, "dumpzone", "domain="+zone)
	if err != nil {
		return "", err
	}
	if len(res.Data.Zone) == 0 {
		return "", fail(CodeRefusedByPanel, "cPanel returned no zone %s", zone)
	}
	for _, rec := range res.Data.Zone[0].Record {
		if matches(rec, owner, r) {
			if l := field(rec, "Line"); l != "" {
				return l, nil
			}
		}
	}
	return "", fail(CodeRefusedByPanel, "the record to change isn't in cPanel's zone")
}

// longTXT: a TXT value of more than one character-string (over 255
// bytes). editzonerecord mangles one (measured on WHM 11.138, D-42: a
// quote moved, characters lost), while addzonerecord stores it exactly.
func longTXT(r *protocol.WritebackRecord) bool {
	return r != nil && strings.EqualFold(r.Type, "TXT") && len(r.Content) > 255
}

// replace changes the record at line by removing it and adding the new
// one (p), for the values editzonerecord can't store. When the add fails,
// the old record is added back.
func (c CPanel) replace(ctx context.Context, zone, line, owner string, old *protocol.WritebackRecord, p []string) error {
	if _, err := c.call(ctx, "removezonerecord", "zone="+zone, "line="+line); err != nil {
		return err
	}
	_, err := c.call(ctx, "addzonerecord", append([]string{"domain=" + zone}, p...)...)
	if err == nil {
		return nil
	}
	if op, perr := params(owner, old); perr == nil {
		if _, rerr := c.call(ctx, "addzonerecord", append([]string{"domain=" + zone}, op...)...); rerr == nil {
			return fmt.Errorf("%w (the old record was put back)", err)
		}
	}
	return fmt.Errorf("%w (the old record was removed and could not be put back)", err)
}

// Apply makes w with whmapi1. Never pending: it runs in the root helper.
func (c CPanel) Apply(ctx context.Context, w protocol.Writeback) (bool, error) {
	owner, err := Owner(w.Name, w.Zone)
	if err != nil {
		return false, fail(CodeInvalid, "%v", err)
	}
	zone := strings.TrimSuffix(strings.ToLower(w.Zone), ".")
	switch w.Action {
	case "create":
		p, err := params(owner, w.New)
		if err != nil {
			return false, err
		}
		_, err = c.call(ctx, "addzonerecord", append([]string{"domain=" + zone}, p...)...)
		return false, err
	case "update":
		p, err := params(owner, w.New)
		if err != nil {
			return false, err
		}
		l, err := c.line(ctx, zone, owner, w.Old)
		if err != nil {
			return false, err
		}
		if longTXT(w.New) {
			return false, c.replace(ctx, zone, l, owner, w.Old, p)
		}
		_, err = c.call(ctx, "editzonerecord", append([]string{"domain=" + zone, "line=" + l}, p...)...)
		return false, err
	case "delete":
		l, err := c.line(ctx, zone, owner, w.Old)
		if err != nil {
			return false, err
		}
		_, err = c.call(ctx, "removezonerecord", "zone="+zone, "line="+l)
		return false, err
	}
	return false, fail(CodeInvalid, "unknown action %q", w.Action)
}

// Results implements Applier.
func (CPanel) Results() []protocol.WritebackResult { return nil }
