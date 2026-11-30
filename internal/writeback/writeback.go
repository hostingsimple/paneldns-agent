// Package writeback makes a client's PanelDNS portal edit in the hosting
// panel (DECISIONS D-36). PanelDNS never logs in to the panel: the agent,
// already on the server, makes the change with the panel's own local tool,
// and only when the server's admin set WRITEBACK=yes in
// /etc/paneldns-agent.conf. The agent's next push of the zone is what
// PanelDNS serves; nothing is taken from the edit itself.
//
// Every check here runs on the agent whatever PanelDNS sent: the local
// switch, the type allowlist (never SOA or NS), the value rules, the zone's
// panel owner (re-read), expiry, replay and the daily caps. A record set
// changed on the panel since PanelDNS last saw it is a conflict, and is
// never overwritten.
package writeback

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/protocol"
	"github.com/hostingsimple/paneldns-agent/internal/zonefile"
)

// Types are the only record types an edit may touch. SOA and NS never.
var Types = map[string]bool{"A": true, "AAAA": true, "CNAME": true, "MX": true, "TXT": true, "SRV": true, "CAA": true}

// Limits (D-36).
const (
	MaxPerPull      = 50
	MaxPerZoneDay   = 200
	MaxPerServerDay = 2000
	MinTTL          = 60
	MaxTTL          = 86400
	MaxTXT          = 4096
	// MaxLifetime is how far ahead an edit's expires_at may be. PanelDNS
	// gives every edit one (PROTOCOL 4.10); the root helper remembers
	// applied ids until they expire, so the bound also bounds what it keeps.
	MaxLifetime = 7 * 24 * time.Hour
)

// Failure codes sent with WritebackFailed (PanelDNS knows these).
const (
	CodeRefusedByPanel = "refused_by_panel"
	CodeNotOwner       = "not_owner"
	CodeType           = "type_not_allowed"
	CodeInvalid        = "invalid"
	CodeCap            = "cap"
	CodeExpired        = "expired"
	CodeUnsupported    = "unsupported"
	CodeReplayed       = "replayed"
)

// Failure is a refused edit with its code.
type Failure struct {
	Code    string
	Message string
}

func (f *Failure) Error() string { return f.Code + ": " + f.Message }

// ErrZoneChanging means the zone couldn't be read for the conflict check
// because the panel was writing its files (source.ErrUnsettled, D-46) for
// longer than the reader waits. The edit is answered conflict: the set may
// be changing, and PanelDNS asks the client to try again.
var ErrZoneChanging = errors.New("the zone is being changed on the panel")

func fail(code, format string, a ...any) *Failure {
	return &Failure{Code: code, Message: fmt.Sprintf(format, a...)}
}

var (
	labelRe = regexp.MustCompile(`^(\*|[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)$`)
	hostRe  = regexp.MustCompile(`^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*\.?$`)
	// The value: printable ASCII but `"` and `\`. A negated class would let
	// a newline through, which whmapi1 would write into the zone file as a
	// line of its own.
	caaRe = regexp.MustCompile(`^(0|128) +(issue|issuewild|iodef) +"?([\x20\x21\x23-\x5b\x5d-\x7e]{0,255})"?$`)
	// nonceRe: PanelDNS sends 32 lower-case hex characters (PROTOCOL 4.10).
	// The nonce is copied into the result the root helper writes, so it is
	// held to a plain token.
	nonceRe = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
)

// ValidNonce reports whether a write-back nonce is a plain token.
func ValidNonce(n string) bool { return nonceRe.MatchString(n) }

// hasControl reports a control character (C0 or DEL) in s.
func hasControl(s string) bool {
	for _, ch := range s {
		if ch < 0x20 || ch == 0x7f {
			return true
		}
	}
	return false
}

// Check validates an edit before anything is read or written.
func Check(w protocol.Writeback, now time.Time) *Failure {
	// Every edit expires (PROTOCOL 4.10): one without expires_at, or with
	// one further ahead than MaxLifetime, is not one PanelDNS sent.
	if w.ExpiresAt <= 0 || w.ExpiresAt > now.Add(MaxLifetime).Unix() {
		return fail(CodeInvalid, "the edit has no valid expiry")
	}
	if now.Unix() > w.ExpiresAt {
		return fail(CodeExpired, "the edit expired at %s", time.Unix(w.ExpiresAt, 0).UTC().Format(time.RFC3339))
	}
	if w.ID <= 0 || !ValidNonce(w.Nonce) || w.Zone == "" || w.Owner == "" {
		return fail(CodeInvalid, "the edit is incomplete")
	}
	typ := strings.ToUpper(w.Type)
	if !Types[typ] {
		return fail(CodeType, "type %q can't be edited from the portal", w.Type)
	}
	switch w.Action {
	case "create":
		if w.New == nil || w.Old != nil {
			return fail(CodeInvalid, "a create needs only the new record")
		}
	case "update":
		if w.New == nil || w.Old == nil {
			return fail(CodeInvalid, "an update needs the old and the new record")
		}
	case "delete":
		if w.Old == nil || w.New != nil {
			return fail(CodeInvalid, "a delete needs only the old record")
		}
	default:
		return fail(CodeInvalid, "unknown action %q", w.Action)
	}
	owner, err := Owner(w.Name, w.Zone)
	if err != nil {
		return fail(CodeInvalid, "record name: %v", err)
	}
	for _, r := range []*protocol.WritebackRecord{w.Old, w.New} {
		if r == nil {
			continue
		}
		if strings.ToUpper(r.Type) != typ {
			return fail(CodeInvalid, "the record's type differs from the edit's")
		}
		o, err := Owner(r.Name, w.Zone)
		if err != nil || o != owner {
			return fail(CodeInvalid, "the record's name differs from the edit's")
		}
	}
	if w.New != nil {
		if err := ValidateRecord(w.New, w.Zone); err != nil {
			return fail(CodeInvalid, "%v", err)
		}
		apex, _ := Owner("@", w.Zone)
		if typ == "CNAME" && owner == apex {
			return fail(CodeInvalid, "a CNAME can't be at the zone apex")
		}
	}
	return nil
}

// Owner returns a record name as its canonical owner: name is relative to
// zone ("@" or "" is the apex) or absolute with a trailing dot, and must be
// inside the zone.
func Owner(name, zone string) (string, error) {
	apex, err := zonefile.CanonicalName(strings.TrimSuffix(zone, ".")+".", ".")
	if err != nil {
		return "", err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "@"
	}
	if name != "@" && !strings.HasSuffix(name, ".") {
		if err := checkLabels(name); err != nil {
			return "", err
		}
	}
	o, err := zonefile.CanonicalName(name, apex)
	if err != nil {
		return "", err
	}
	if o != apex && !strings.HasSuffix(o, "."+apex) {
		return "", fmt.Errorf("%s is outside the zone %s", o, apex)
	}
	// An absolute name is held to the same labels as a relative one: the
	// part before the zone, as the canonical form spells it, so an escape
	// (\010, \.) or a character whmapi1 would decode (%) never gets
	// through.
	if o != apex {
		if err := checkLabels(strings.TrimSuffix(o, "."+apex)); err != nil {
			return "", err
		}
	}
	return o, nil
}

func checkLabels(name string) error {
	for _, l := range strings.Split(name, ".") {
		if !labelRe.MatchString(l) {
			return fmt.Errorf("label %q is not allowed", l)
		}
	}
	return nil
}

// ValidateRecord checks a record's value the way the panel would need it.
func ValidateRecord(r *protocol.WritebackRecord, zone string) error {
	// No field carries a control character into the panel (a newline would
	// be a new line in the zone file), whatever the type.
	if hasControl(r.Content) || hasControl(r.Name) {
		return fmt.Errorf("the record has a control character")
	}
	if r.TTL < MinTTL || r.TTL > MaxTTL {
		return fmt.Errorf("TTL must be %d to %d seconds", MinTTL, MaxTTL)
	}
	c := strings.TrimSpace(r.Content)
	prio := func() error {
		if r.Priority == nil || *r.Priority < 0 || *r.Priority > 65535 {
			return fmt.Errorf("priority must be 0 to 65535")
		}
		return nil
	}
	host := func(h string) error {
		if h == "." || (len(h) <= 253 && hostRe.MatchString(h)) {
			return nil
		}
		return fmt.Errorf("%q is not a host name", h)
	}
	switch strings.ToUpper(r.Type) {
	case "A":
		a, err := netip.ParseAddr(c)
		if err != nil || !a.Is4() {
			return fmt.Errorf("%q is not an IPv4 address", c)
		}
	case "AAAA":
		a, err := netip.ParseAddr(c)
		if err != nil || !a.Is6() || a.Is4In6() {
			return fmt.Errorf("%q is not an IPv6 address", c)
		}
	case "CNAME":
		return host(c)
	case "MX":
		if err := prio(); err != nil {
			return err
		}
		return host(c)
	case "SRV":
		if err := prio(); err != nil {
			return err
		}
		f := strings.Fields(c)
		if len(f) != 3 {
			return fmt.Errorf("SRV content is \"weight port target\"")
		}
		for _, n := range f[:2] {
			if v, err := strconv.Atoi(n); err != nil || v < 0 || v > 65535 {
				return fmt.Errorf("SRV weight and port must be 0 to 65535")
			}
		}
		return host(f[2])
	case "TXT":
		if len(r.Content) > MaxTXT {
			return fmt.Errorf("TXT text is over %d characters", MaxTXT)
		}
	case "CAA":
		if !caaRe.MatchString(c) {
			return fmt.Errorf("CAA content is \"flags tag value\" (0 or 128; issue, issuewild or iodef)")
		}
	default:
		return fmt.Errorf("type %q can't be edited", r.Type)
	}
	return nil
}

// RRSetHash is SHA-256 (hex) of one record set of a canonical zone: the
// lines whose owner and type match, sorted, joined with "\n". An empty set
// hashes the empty string. PanelDNS computes the same from the text it last
// received (ClusterWriteback::rrsetHash()).
func RRSetHash(c *zonefile.Canonical, owner, typ string) string {
	typ = strings.ToUpper(typ)
	var lines []string
	for _, l := range c.Lines { // already sorted bytewise
		f := strings.SplitN(l, " ", 5)
		if len(f) >= 4 && f[0] == owner && f[3] == typ {
			lines = append(lines, l)
		}
	}
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}

// fqdn makes a host name absolute with a trailing dot ("." stays the root).
func fqdn(h string) string {
	h = strings.TrimSpace(h)
	if h == "." || strings.HasSuffix(h, ".") {
		return h
	}
	return h + "."
}

// QuoteTXT returns text as quoted character-strings of at most 255 bytes,
// with `\` and `"` escaped (RFC 1035 3.3.14).
func QuoteTXT(text string) string {
	if text == "" {
		return `""`
	}
	var parts []string
	for len(text) > 0 {
		n := 255
		if len(text) < n {
			n = len(text)
		}
		chunk := text[:n]
		text = text[n:]
		parts = append(parts, `"`+strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(chunk)+`"`)
	}
	return strings.Join(parts, " ")
}

// Presentation is a record's rdata in master-file form, with host names
// absolute: what the PowerDNS API takes as a record's content.
func Presentation(r *protocol.WritebackRecord) string {
	c := strings.TrimSpace(r.Content)
	p := 0
	if r.Priority != nil {
		p = *r.Priority
	}
	switch strings.ToUpper(r.Type) {
	case "CNAME":
		return fqdn(c)
	case "MX":
		return strconv.Itoa(p) + " " + fqdn(c)
	case "SRV":
		f := strings.Fields(c)
		if len(f) == 3 {
			return strconv.Itoa(p) + " " + f[0] + " " + f[1] + " " + fqdn(f[2])
		}
	case "TXT":
		return QuoteTXT(r.Content)
	case "CAA":
		if m := caaRe.FindStringSubmatch(c); m != nil {
			return m[1] + " " + m[2] + ` "` + m[3] + `"`
		}
	}
	return c
}
