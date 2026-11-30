package writeback

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/hostingsimple/paneldns-agent/internal/protocol"
	"github.com/hostingsimple/paneldns-agent/internal/zonefile"
)

// CyberPanelCLI is CyberPanel's own command-line tool. It runs as root, so
// only the root helper (apply-writebacks) uses it, by this absolute path
// (D-31: never through $PATH). It is CyberPanel's Python (cli/cyberPanel.py
// under /usr/local/CyberCP, with site-packages the `cyberpanel` user owns):
// running it is trusting CyberPanel as CyberPanel's own root jobs do (D-47).
const CyberPanelCLI = "/usr/bin/cyberpanel"

// MaxCyberPanelContent is the size of CyberPanel's records.content column
// (varchar(1000)); a longer value would be cut, so it is refused.
const MaxCyberPanelContent = 1000

// CyberPanel makes edits with CyberPanel's CLI, so the rows are CyberPanel's
// own (its domainOwner_id set) and stay in its DNS editor (D-47; a PowerDNS
// API change dropped them from it). Functions and arguments, read in the
// CLI's source on CyberPanel 3.0 build 10 (/usr/local/CyberCP/cli/
// cyberPanel.py and plogical/dnsUtilities.py), as documented at
// https://cyberpanel.net/docs (Command Line Interface):
//
//   - listDNSJson --domainName ZONE: the zone's records CyberPanel manages
//     (id, type, name, content, priority, ttl), printed as a JSON string
//     holding a JSON array.
//   - createDNSRecord --domainName ZONE --name FQDN --recordType T --value V
//     --priority P --ttl N: stores name and content exactly as given (no
//     trailing dot added or removed, TXT quotes kept), bumps the SOA serial,
//     and prints {"success": 1|0, "errorMessage": ...}. It adds nothing,
//     and still answers success, when a record with the same name, type and
//     content exists, and, for every type but TXT and MX (and NS, SOA), when
//     any record of that name and type exists.
//   - deleteDNSRecord --recordID ID: removes one row, bumps the serial.
//
// There is no edit function, so an edit is a delete and a create, and a
// create that didn't take puts the deleted record back. Every value is
// passed as one "--key=value" argument (argparse then can't take a value
// starting with "-" for an option), and every change is read back with
// listDNSJson before it is answered applied: the row must hold exactly the
// value passed. Run executes the CLI with an argument vector, no shell.
type CyberPanel struct {
	Run func(ctx context.Context, argv []string) ([]byte, error)
}

// cpRecord is one row of listDNSJson.
type cpRecord struct {
	ID       int64  `json:"id"`
	Type     string `json:"type"`
	Name     string `json:"name"`
	Content  string `json:"content"`
	Priority int    `json:"priority"`
	TTL      int    `json:"ttl"`
}

// cpOneOfAKind are the types CyberPanel's createDNSRecord adds only when no
// record of that name and type exists.
var cpOneOfAKind = map[string]bool{"A": true, "AAAA": true, "CNAME": true, "SRV": true, "CAA": true}

// lastJSONLine is the last line of out that parses as JSON (Django and the
// CLI may print other lines first).
func lastJSONLine(out []byte, v any) error {
	lines := bytes.Split(bytes.TrimSpace(out), []byte("\n"))
	for i := len(lines) - 1; i >= 0; i-- {
		if l := bytes.TrimSpace(lines[i]); len(l) > 0 && json.Unmarshal(l, v) == nil {
			return nil
		}
	}
	return fmt.Errorf("no answer from CyberPanel's CLI")
}

func (c CyberPanel) run(ctx context.Context, fn string, args ...string) ([]byte, error) {
	argv := append([]string{CyberPanelCLI, fn}, args...)
	out, err := c.Run(ctx, argv)
	if err != nil && len(out) == 0 {
		return nil, fmt.Errorf("cyberpanel %s: %w", fn, err)
	}
	return out, nil
}

// list returns the zone's records CyberPanel manages.
func (c CyberPanel) list(ctx context.Context, zone string) ([]cpRecord, error) {
	out, err := c.run(ctx, "listDNSJson", "--domainName="+zone)
	if err != nil {
		return nil, err
	}
	var inner string
	if err := lastJSONLine(out, &inner); err != nil {
		return nil, fmt.Errorf("cyberpanel listDNSJson: %w", err)
	}
	var recs []cpRecord
	if err := json.Unmarshal([]byte(inner), &recs); err != nil {
		return nil, fmt.Errorf("cyberpanel listDNSJson: unreadable answer")
	}
	return recs, nil
}

// status runs a create or delete and reads its {"success": ...} answer.
func (c CyberPanel) status(ctx context.Context, fn string, args ...string) error {
	out, err := c.run(ctx, fn, args...)
	if err != nil {
		return err
	}
	var st struct {
		Success      int    `json:"success"`
		ErrorMessage string `json:"errorMessage"`
	}
	if err := lastJSONLine(out, &st); err != nil {
		return fmt.Errorf("cyberpanel %s: %w", fn, err)
	}
	if st.Success != 1 {
		return fmt.Errorf("CyberPanel refused %s: %s", fn, st.ErrorMessage)
	}
	return nil
}

// cpValue is what createDNSRecord is given for a record: its canonical
// rdata as PowerDNS's database holds it (names without the trailing dot,
// MX and SRV priority in their own column, TXT in quoted presentation
// form, which PowerDNS parses as a zone file would: quotes, backslashes and
// non-ASCII bytes as escapes, a long value as several strings).
func cpValue(owner string, r *protocol.WritebackRecord, zone string) (value string, prio int, err error) {
	rdata, err := canonicalRdata(owner, r, zone)
	if err != nil {
		return "", 0, fail(CodeInvalid, "%v", err)
	}
	f := strings.Fields(rdata)
	switch strings.ToUpper(r.Type) {
	case "CNAME":
		value = strings.TrimSuffix(rdata, ".")
	case "MX":
		if len(f) != 2 {
			return "", 0, fail(CodeInvalid, "MX record %q", rdata)
		}
		prio, _ = strconv.Atoi(f[0])
		value = strings.TrimSuffix(f[1], ".")
	case "SRV":
		if len(f) != 4 {
			return "", 0, fail(CodeInvalid, "SRV record %q", rdata)
		}
		prio, _ = strconv.Atoi(f[0])
		value = f[1] + " " + f[2] + " " + strings.TrimSuffix(f[3], ".")
	default:
		value = rdata
	}
	if len(value) > MaxCyberPanelContent {
		return "", 0, fail(CodeInvalid, "CyberPanel stores at most %d characters of a record's value", MaxCyberPanelContent)
	}
	for _, ch := range value {
		if ch < 0x20 || ch == 0x7f {
			return "", 0, fail(CodeInvalid, "a control character in the value")
		}
	}
	return value, prio, nil
}

// cpCanonical is a stored row's canonical rdata, as PowerDNS serves it: a
// name without a trailing dot is absolute, MX and SRV take their priority
// from its column, and a TXT CyberPanel stored without quotes is one string
// (PowerDNS serves it so, measured on 5.0.7).
func cpCanonical(rec cpRecord, owner, zone string) (string, error) {
	dot := func(n string) string {
		if strings.HasSuffix(n, ".") {
			return n
		}
		return n + "."
	}
	content := rec.Content
	switch strings.ToUpper(rec.Type) {
	case "CNAME":
		content = dot(content)
	case "MX":
		content = strconv.Itoa(rec.Priority) + " " + dot(content)
	case "SRV":
		f := strings.Fields(content)
		if len(f) == 3 {
			content = strconv.Itoa(rec.Priority) + " " + f[0] + " " + f[1] + " " + dot(f[2])
		}
	case "TXT":
		if !strings.HasPrefix(content, `"`) {
			content = `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(content) + `"`
		}
	}
	line, err := zonefile.CanonicalRecord(owner+" "+strconv.Itoa(max(rec.TTL, 0))+" IN "+strings.ToUpper(rec.Type)+" "+content, zone)
	if err != nil {
		return "", err
	}
	return rdataOf(line), nil
}

func cpName(owner string) string { return strings.ToLower(strings.TrimSuffix(owner, ".")) }

// find returns the zone's row for owner, type and canonical rdata.
func cpFind(recs []cpRecord, owner, typ, rdata, zone string) (cpRecord, bool) {
	for _, r := range recs {
		if strings.EqualFold(strings.TrimSuffix(r.Name, "."), cpName(owner)) && strings.EqualFold(r.Type, typ) {
			if got, err := cpCanonical(r, owner, zone); err == nil && got == rdata {
				return r, true
			}
		}
	}
	return cpRecord{}, false
}

func (c CyberPanel) create(ctx context.Context, zone, owner, typ, value string, prio, ttl int) error {
	return c.status(ctx, "createDNSRecord", "--domainName="+zone, "--name="+cpName(owner), "--recordType="+typ,
		"--value="+value, "--priority="+strconv.Itoa(prio), "--ttl="+strconv.Itoa(ttl))
}

// Apply implements Applier.
func (c CyberPanel) Apply(ctx context.Context, w protocol.Writeback) (bool, error) {
	zone := Zone(w.Zone)
	owner, err := Owner(w.Name, w.Zone)
	if err != nil {
		return false, fail(CodeInvalid, "%v", err)
	}
	typ := strings.ToUpper(w.Type)
	recs, err := c.list(ctx, zone)
	if err != nil {
		return false, err
	}
	var old *cpRecord
	if w.Old != nil {
		rdata, err := canonicalRdata(owner, w.Old, zone)
		if err != nil {
			return false, fail(CodeInvalid, "%v", err)
		}
		r, ok := cpFind(recs, owner, typ, rdata, zone)
		if !ok {
			return false, fail(CodeRefusedByPanel, "the record to change isn't in CyberPanel's DNS editor")
		}
		old = &r
	}
	var value string
	var prio, ttl int
	var newRdata string
	have := false // the new record is there already (as CyberPanel stored it)
	if w.New != nil {
		if value, prio, err = cpValue(owner, w.New, zone); err != nil {
			return false, err
		}
		if newRdata, err = canonicalRdata(owner, w.New, zone); err != nil {
			return false, fail(CodeInvalid, "%v", err)
		}
		ttl = w.New.TTL
		if r, ok := cpFind(recs, owner, typ, newRdata, zone); ok && (old == nil || r.ID != old.ID) {
			// Adding it again would add a second row of the same record when
			// CyberPanel stored it in another form (TXT without quotes).
			if r.TTL != ttl {
				return false, fail(CodeRefusedByPanel, "CyberPanel already holds this record with another TTL")
			}
			have = true
		}
		if cpOneOfAKind[typ] && !have {
			for _, r := range recs {
				if strings.EqualFold(strings.TrimSuffix(r.Name, "."), cpName(owner)) && strings.EqualFold(r.Type, typ) && (old == nil || r.ID != old.ID) {
					return false, fail(CodeRefusedByPanel, "CyberPanel keeps one %s record per name, and %s has one", typ, cpName(owner))
				}
			}
		}
	}
	if old != nil {
		if err := c.status(ctx, "deleteDNSRecord", "--recordID="+strconv.FormatInt(old.ID, 10)); err != nil {
			return false, err
		}
	}
	if w.New != nil && !have {
		cerr := c.create(ctx, zone, owner, typ, value, prio, ttl)
		if cerr == nil {
			cerr = c.confirm(ctx, zone, owner, typ, value, prio, ttl, newRdata)
		}
		if errorsIsNotStored(cerr) {
			c.removeStray(ctx, zone, owner, typ, value)
		}
		if cerr != nil {
			if old != nil {
				// The record was deleted: put it back as CyberPanel stored it.
				if rerr := c.create(ctx, zone, owner, old.Type, old.Content, old.Priority, old.TTL); rerr != nil {
					return false, fail(CodeRefusedByPanel, "%v; and the old record could not be put back: %v", cerr, rerr)
				}
			}
			return false, cerr
		}
		return false, nil
	}
	if w.New != nil {
		return false, nil // the new record was there already; the old one is gone
	}
	// A deletion: the row must be gone.
	recs, err = c.list(ctx, zone)
	if err != nil {
		return false, err
	}
	for _, r := range recs {
		if r.ID == old.ID {
			return false, fail(CodeRefusedByPanel, "CyberPanel kept the record")
		}
	}
	return false, nil
}

// confirm reads the zone back: a row of owner and type must hold exactly
// the value, priority and TTL passed (and so serve newRdata). Anything else
// is a refusal; the caller puts a deleted record back.
func (c CyberPanel) confirm(ctx context.Context, zone, owner, typ, value string, prio, ttl int, newRdata string) error {
	recs, err := c.list(ctx, zone)
	if err != nil {
		return err
	}
	for _, r := range recs {
		if strings.EqualFold(strings.TrimSuffix(r.Name, "."), cpName(owner)) && strings.EqualFold(r.Type, typ) && r.Content == value {
			if r.TTL != ttl || ((typ == "MX" || typ == "SRV") && r.Priority != prio) {
				return fail(CodeRefusedByPanel, "CyberPanel already holds this record with another TTL or priority")
			}
			if got, err := cpCanonical(r, owner, zone); err != nil || got != newRdata {
				return fail(CodeRefusedByPanel, "CyberPanel's record doesn't read back as the edit")
			}
			return nil
		}
	}
	return errNotStored(cpName(owner), zone)
}

// notStored is confirm's answer when the record isn't in the zone at all.
type notStored struct{ *Failure }

func errNotStored(name, zone string) error {
	return notStored{fail(CodeRefusedByPanel, "CyberPanel didn't store the record in %s (it chooses the zone for %s itself)", zone, name)}
}

func errorsIsNotStored(err error) bool {
	_, ok := err.(notStored)
	return ok
}

// removeStray deletes the record from a parent zone CyberPanel may have
// put it in: createDNSRecord picks the zone from the name's registrable
// domain (tldextract), not from --domainName, so for a zone below one (a
// sub.example.com zone next to example.com) the record lands in the
// parent. Only a row of exactly this name, type and value is removed.
func (c CyberPanel) removeStray(ctx context.Context, zone, owner, typ, value string) {
	labels := strings.Split(zone, ".")
	for i := 1; i < len(labels)-1; i++ {
		parent := strings.Join(labels[i:], ".")
		recs, err := c.list(ctx, parent)
		if err != nil {
			continue
		}
		for _, r := range recs {
			if strings.EqualFold(strings.TrimSuffix(r.Name, "."), cpName(owner)) && strings.EqualFold(r.Type, typ) && r.Content == value {
				c.status(ctx, "deleteDNSRecord", "--recordID="+strconv.FormatInt(r.ID, 10))
			}
		}
	}
}

// Results implements Applier.
func (CyberPanel) Results() []protocol.WritebackResult { return nil }

// Unwrap lets errors.As find the Failure (its code) inside.
func (n notStored) Unwrap() error { return n.Failure }
