package owners

import (
	"bufio"
	"bytes"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// CyberPanel keeps no owner file: which account owns a domain is in its
// MySQL database (docs/DECISIONS.md D-47). The root helper (paneldns-agent
// export-owners) asks the database with the server's own `mysql` client,
// as root with root's option file (/root/.my.cnf, which CyberPanel's
// installer writes), so it never handles a password, and writes
// "domain: user" lines to CyberPanelExport, which File reads like any owner
// file.

// CyberPanelQuery lists, read-only, every DNS zone with the account
// CyberPanel recorded for it (Z), every website with its owner (W) and every
// child domain with its website's owner (C), as tab-separated kind, name and
// user name. Tables: PowerDNS's `domains` (CyberPanel adds `admin_id`),
// `websiteFunctions_websites`, `websiteFunctions_childdomains`,
// `loginSystem_administrator` (CyberPanel 3.0's Django models
// dns.Domains, websiteFunctions.Websites and ChildDomains,
// loginSystem.Administrator).
const CyberPanelQuery = "SET SESSION TRANSACTION READ ONLY; " +
	"SELECT 'Z', d.name, a.userName FROM domains d JOIN loginSystem_administrator a ON a.id = d.admin_id; " +
	"SELECT 'W', w.domain, a.userName FROM websiteFunctions_websites w JOIN loginSystem_administrator a ON a.id = w.admin_id; " +
	"SELECT 'C', c.domain, a.userName FROM websiteFunctions_childdomains c " +
	"JOIN websiteFunctions_websites w ON w.id = c.master_id JOIN loginSystem_administrator a ON a.id = w.admin_id"

// CyberPanelDatabase is the database CyberPanel's tables (and PowerDNS's) are in.
const CyberPanelDatabase = "cyberpanel"

// MaxEntries bounds an export.
const MaxEntries = 1_000_000

// domainRe is a domain the export takes: lower-case labels of letters,
// digits, "-" and "_", no trailing dot.
var domainRe = regexp.MustCompile(`^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*$`)

// ParseCyberPanel turns CyberPanelQuery's output (mysql --batch
// --skip-column-names) into domain -> user. A website's current owner wins
// over a child domain's website's owner, which wins over the account the
// zone was created for: CyberPanel's "modify website" changes the website's
// owner but not its zone's admin_id. Rows with a domain or user the agent
// can't pass on (validUser) are skipped and counted.
func ParseCyberPanel(out []byte) (map[string]string, Stats, error) {
	rank := map[string]int{"Z": 1, "C": 2, "W": 3}
	type entry struct {
		user string
		rank int
	}
	best := map[string]entry{}
	var st Stats
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		r, ok := rank[f[0]]
		if len(f) != 3 || !ok {
			return nil, st, fmt.Errorf("unexpected output from CyberPanel's database (a row of %d fields)", len(f))
		}
		dom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(f[1])), ".")
		user := strings.TrimSpace(f[2])
		if len(dom) > 253 || !domainRe.MatchString(dom) || !validUser.MatchString(user) {
			st.Skipped++
			continue
		}
		if e, ok := best[dom]; !ok || r > e.rank {
			if !ok && len(best) >= MaxEntries {
				return nil, st, fmt.Errorf("more than %d domains in CyberPanel's database", MaxEntries)
			}
			best[dom] = entry{user, r}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, st, err
	}
	m := make(map[string]string, len(best))
	for d, e := range best {
		m[d] = e.user
	}
	st.Entries = len(m)
	return m, st, nil
}

// Format writes m as an owner file ("domain: user", sorted), which Parse
// reads back.
func Format(m map[string]string) []byte {
	doms := make([]string, 0, len(m))
	for d := range m {
		doms = append(doms, d)
	}
	sort.Strings(doms)
	var b bytes.Buffer
	b.WriteString("# Written by paneldns-agent export-owners from CyberPanel's database; do not edit.\n")
	for _, d := range doms {
		b.WriteString(d)
		b.WriteString(": ")
		b.WriteString(m[d])
		b.WriteByte('\n')
	}
	return b.Bytes()
}
