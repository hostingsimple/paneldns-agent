package source

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/netguard"
	"github.com/hostingsimple/paneldns-agent/internal/syspath"
	"github.com/hostingsimple/paneldns-agent/internal/zonefile"
)

// PowerDNS reads zones through the PowerDNS Authoritative HTTP API on the
// loopback address (spec 7.3): the zone list and each zone's export.
// API: https://doc.powerdns.com/authoritative/http-api/zone.html
type PowerDNS struct {
	BaseURL string // PDNS_API_URL, e.g. http://127.0.0.1:8081
	KeyFile string // PDNS_API_KEY_FILE
	// ServerID is the API server id; spec 7.3 fixes it to "localhost".
	ServerID string
	Client   *http.Client
	// CheckListener refuses an API address whose listening socket is not
	// PowerDNS's (listener.go); nil checks /proc/net/tcp. Tests replace it.
	CheckListener func(base string) error

	// AXFR fallback (DECISIONS D-33): when the API refuses a zone's export,
	// the zone is read by AXFR from the local PowerDNS instead. AXFRAddr is
	// the address asked (default 127.0.0.1; PowerDNS allows AXFR from
	// loopback by default), Dig the dig binary (default: the system
	// directories, never $PATH), NoAXFR turns the fallback off, and Run
	// replaces the command runner in tests.
	AXFRAddr string
	Dig      string
	NoAXFR   bool
	Run      func(ctx context.Context, argv []string) (stdout, stderr []byte, err error)

	// Reread is how often a zone whose serial didn't change is read again
	// (PDNS_REREAD, D-46); 0 reads a zone only when its serial changes.
	// Panels that write PowerDNS's database directly can change records
	// without bumping either serial (measured on CyberPanel 3.0: adding and
	// deleting records left serial and edited_serial at 1), and the API has
	// no other change marker (no counter, ETag or hash; the zone object's
	// serial, notified_serial and edited_serial are all it gives:
	// https://doc.powerdns.com/authoritative/http-api/zone.html). A re-read
	// costs one export; the canonical hash comparison stops a push when
	// nothing changed.
	Reread time.Duration
	// Now is the clock the re-read schedule uses; nil is time.Now.
	Now func() time.Time

	mu      sync.Mutex
	key     string
	version string // the server's, once asked (ChangeRecords)
}

// MaxRereadsPerMinute bounds the re-reads of zones whose serial didn't
// change: with many zones the period is stretched so that, on average, no
// more than this many are read a minute (10,000 zones: about every 17
// minutes). A serial change is always read on the next scan.
const MaxRereadsPerMinute = 600

// rereadPeriod is the re-read period for n zones (0: off).
func (p *PowerDNS) rereadPeriod(n int) time.Duration {
	if p.Reread <= 0 {
		return 0
	}
	return max(p.Reread, time.Duration(n)*time.Minute/MaxRereadsPerMinute)
}

// rereadSlot numbers the period a zone is in. Each zone's periods start at
// its own offset (a hash of its name), so the re-reads are spread over the
// period instead of all falling in one scan.
func rereadSlot(name string, now time.Time, period time.Duration) int64 {
	secs := max(int64(period/time.Second), 1)
	h := fnv.New64a()
	h.Write([]byte(name))
	phase := int64(h.Sum64() % uint64(secs))
	return (now.Unix() + phase) / secs
}

// AXFRTimeout bounds one AXFR read.
const AXFRTimeout = 2 * time.Minute

// MaxExportSize caps one zone export.
const MaxExportSize = 32 << 20

// Kind implements Source.
func (p *PowerDNS) Kind() string { return "powerdns-api" }

func (p *PowerDNS) client() *http.Client {
	if p.Client != nil {
		return p.Client
	}
	return &http.Client{
		// The address guard checks the connection (D-39); never a proxy:
		// the API key must not leave the host.
		Transport: netguard.Transport(nil),
		Timeout:   30 * time.Second,
		// Never follow a redirect: Go would send X-API-Key (a read-write
		// key) along to wherever it points.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (p *PowerDNS) apiKey(reload bool) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.key != "" && !reload {
		return p.key, nil
	}
	b, err := os.ReadFile(p.KeyFile)
	if err != nil {
		return "", fmt.Errorf("PowerDNS API key: %w", err)
	}
	k := strings.TrimSpace(string(b))
	if k == "" {
		return "", fmt.Errorf("PowerDNS API key file %s is empty", p.KeyFile)
	}
	p.key = k
	return k, nil
}

func (p *PowerDNS) serverID() string {
	if p.ServerID != "" {
		return p.ServerID
	}
	return "localhost"
}

func (p *PowerDNS) get(ctx context.Context, rel string, limit int64) (*http.Response, []byte, error) {
	for attempt := 0; attempt < 2; attempt++ {
		key, err := p.apiKey(attempt > 0)
		if err != nil {
			return nil, nil, err
		}
		check := p.CheckListener
		if check == nil {
			check = func(base string) error { return checkListener(base, osReadFile) }
		}
		if err := check(p.BaseURL); err != nil {
			return nil, nil, fmt.Errorf("PowerDNS API: %w", err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(p.BaseURL, "/")+rel, nil)
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("X-API-Key", key)
		req.Header.Set("Accept", "application/json, text/plain")
		resp, err := p.client().Do(req)
		if err != nil {
			return nil, nil, fmt.Errorf("PowerDNS API: %w", err)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		resp.Body.Close()
		if err != nil {
			return nil, nil, fmt.Errorf("PowerDNS API: %w", err)
		}
		if int64(len(body)) > limit {
			return nil, nil, fmt.Errorf("PowerDNS API: response larger than %d bytes", limit)
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			continue // the key may have been replaced on disk
		}
		if resp.StatusCode != http.StatusOK {
			msg := strings.TrimSpace(string(body))
			var e struct {
				Error string `json:"error"`
			}
			if json.Unmarshal(body, &e) == nil && e.Error != "" {
				msg = e.Error
			}
			if len(msg) > 500 {
				msg = msg[:500]
			}
			if resp.StatusCode == http.StatusUnauthorized {
				msg = "unauthorized (check PDNS_API_KEY_FILE)"
			}
			return resp, nil, fmt.Errorf("PowerDNS API %s: HTTP %d: %s", rel, resp.StatusCode, msg)
		}
		return resp, body, nil
	}
	return nil, nil, errors.New("PowerDNS API: no attempt made")
}

type pdnsZone struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Kind         string `json:"kind"`
	Serial       uint32 `json:"serial"`
	EditedSerial uint32 `json:"edited_serial"`
}

// isPrimaryKind keeps Native and Master (Primary in newer releases) zones;
// Slave/Secondary, Producer and Consumer (catalog) zones are skipped.
func isPrimaryKind(k string) bool {
	switch strings.ToLower(k) {
	case "native", "master", "primary":
		return true
	}
	return false
}

// List implements Source.
func (p *PowerDNS) List(ctx context.Context) (*Listing, error) {
	_, body, err := p.get(ctx, "/api/v1/servers/"+url.PathEscape(p.serverID())+"/zones?dnssec=false", 64<<20)
	if err != nil {
		return nil, err
	}
	var zs []pdnsZone
	if err := json.Unmarshal(body, &zs); err != nil {
		return nil, fmt.Errorf("PowerDNS zone list: %w", err)
	}
	out := &Listing{Backend: "powerdns-api"}
	now := time.Now()
	if p.Now != nil {
		now = p.Now()
	}
	period := p.rereadPeriod(len(zs))
	for _, z := range zs {
		if !isPrimaryKind(z.Kind) {
			out.Skipped++
			continue
		}
		if z.ID == "" || z.Name == "" {
			out.Warnings = append(out.Warnings, "PowerDNS listed a zone without id or name")
			continue
		}
		name := normalize(z.Name)
		fp := "s=" + strconv.FormatUint(uint64(z.Serial), 10) + ";e=" + strconv.FormatUint(uint64(z.EditedSerial), 10)
		if period > 0 {
			// D-46: the fingerprint also changes once a period, so the zone
			// is read again even when the panel left the serial alone.
			fp += ";r=" + strconv.FormatInt(rereadSlot(name, now, period), 10)
		}
		out.Zones = append(out.Zones, ZoneRef{Name: name, Fingerprint: fp, key: z.ID})
	}
	return out, nil
}

func normalize(n string) string {
	n = strings.ToLower(n)
	if n == "." {
		return n
	}
	return strings.TrimSuffix(n, ".")
}

// Read implements Source: GET .../zones/{id}/export returns the zone in
// AXFR format, as text/plain (older releases wrap it as {"zone": "..."}).
func (p *PowerDNS) Read(ctx context.Context, ref ZoneRef) ([]zonefile.RR, error) {
	resp, body, err := p.get(ctx, "/api/v1/servers/"+url.PathEscape(p.serverID())+"/zones/"+url.PathEscape(ref.key)+"/export", MaxExportSize)
	if err != nil {
		// D-33: PowerDNS 5's API refuses a whole zone when one record's stored
		// content doesn't parse (CyberPanel stores TXT without quotes: HTTP
		// 500 "Data field in DNS should start with quote"), while its DNS side
		// still serves it. A listed zone the API answers 500 or 404 for is read
		// by AXFR from the local PowerDNS instead.
		if resp != nil && (resp.StatusCode == http.StatusInternalServerError || resp.StatusCode == http.StatusNotFound) && !p.NoAXFR {
			rrs, aerr := p.readAXFR(ctx, ref)
			if aerr == nil {
				return rrs, nil
			}
			return nil, fmt.Errorf("%v; AXFR fallback: %v", err, aerr)
		}
		return nil, err
	}
	text := body
	if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mt == "application/json" {
		var wrapped struct {
			Zone string `json:"zone"`
		}
		if err := json.Unmarshal(body, &wrapped); err != nil {
			return nil, fmt.Errorf("PowerDNS export of %s: %w", ref.Name, err)
		}
		text = []byte(wrapped.Zone)
	}
	return zonefile.Parse(text, zonefile.Options{Origin: ref.Name, File: ref.Name + " (PowerDNS export)", MaxRecords: zonefile.DefaultMaxRecords})
}

// readAXFR reads ref by AXFR from the local PowerDNS through dig (D-33).
func (p *PowerDNS) readAXFR(ctx context.Context, ref ZoneRef) ([]zonefile.RR, error) {
	// The zone name is a positional argument of dig: one starting with "-",
	// "+" or "@" would be read as an option or a server.
	if ref.Name == "" || strings.ContainsAny(ref.Name[:1], "-+@") || strings.ContainsAny(ref.Name, " \t\n") {
		return nil, fmt.Errorf("zone name %q can't be passed to dig; not read", ref.Name)
	}
	bin := p.Dig
	if bin == "" {
		found, err := syspath.Find("dig")
		if err != nil {
			return nil, fmt.Errorf("dig not found (install bind-utils or dnsutils): %w", err)
		}
		bin = found
	}
	addr := p.AXFRAddr
	if addr == "" {
		addr = "127.0.0.1"
	}
	// dig is a child process, outside the address guard; its server is an
	// IP literal, so it is checked here before dig starts (D-39).
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return nil, fmt.Errorf("AXFR address %q is not an IP address", addr)
	}
	if err := netguard.Current().CheckAddr("tcp", netip.AddrPortFrom(ip, 53)); err != nil {
		return nil, fmt.Errorf("AXFR: %w", err)
	}
	argv := []string{bin, "+nocmd", "+nocomments", "+nostats", "+noquestion", "+time=10", "+tries=1", "@" + addr, strings.TrimSuffix(ref.Name, ".") + ".", "AXFR"}
	ctx, cancel := context.WithTimeout(ctx, AXFRTimeout)
	defer cancel()
	run := p.Run
	if run == nil {
		run = runCapped
	}
	stdout, stderr, err := run(ctx, argv)
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if len(msg) > 500 {
			msg = msg[:500]
		}
		return nil, fmt.Errorf("dig AXFR: %v: %s", err, msg)
	}
	// dig reports a refused or failed transfer on stdout and exits 0.
	if bytes.Contains(stdout, []byte("; Transfer failed")) || bytes.Contains(stdout, []byte("; communications error")) {
		return nil, fmt.Errorf("AXFR of %s from %s refused or failed (PowerDNS allow-axfr-ips must include %s)", ref.Name, addr, addr)
	}
	rrs, err := zonefile.Parse(stdout, zonefile.Options{Origin: ref.Name, File: ref.Name + " (AXFR from " + addr + ")", MaxRecords: zonefile.DefaultMaxRecords})
	if err != nil {
		return nil, err
	}
	// An AXFR starts and ends with the SOA; keep one.
	if n := len(rrs); n >= 2 && rrs[0].Type == "SOA" && rrs[n-1].Type == "SOA" {
		rrs = rrs[:n-1]
	}
	if len(rrs) == 0 || rrs[0].Type != "SOA" {
		return nil, fmt.Errorf("AXFR of %s returned no SOA", ref.Name)
	}
	return rrs, nil
}

// Running implements Source: the API answering means PowerDNS runs.
func (p *PowerDNS) Running(ctx context.Context) (Running, string) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	resp, _, err := p.get(ctx, "/api/v1/servers/"+url.PathEscape(p.serverID()), 1<<20)
	if err != nil && resp == nil {
		return RunningNo, err.Error()
	}
	if err != nil {
		return RunningYes, "API answered with an error: " + err.Error()
	}
	return RunningYes, "API answered"
}

// PDNSRecord is one record of a PowerDNS API RRset.
type PDNSRecord struct {
	Content  string `json:"content"`
	Disabled bool   `json:"disabled"`
}

// pdnsRRSet is one entry of a PATCH's rrsets.
type pdnsRRSet struct {
	Name       string       `json:"name"`
	Type       string       `json:"type"`
	TTL        int          `json:"ttl,omitempty"`
	ChangeType string       `json:"changetype"`
	Records    []PDNSRecord `json:"records"`
}

// ReplaceRRSet sets one RRset of ref with the API's PATCH (changetype
// REPLACE; DELETE when contents is empty), for the portal write-back
// (DECISIONS D-36). owner is absolute with its trailing dot; contents are
// master-file rdata with absolute names. Only an agent whose admin set
// WRITEBACK=yes ever calls it. Every record of the set is written in
// PowerDNS's own form: TXT a panel stored without quotes comes back quoted.
// API: https://doc.powerdns.com/authoritative/http-api/zone.html#patch--servers-server_id-zones-zone_id
func (p *PowerDNS) ReplaceRRSet(ctx context.Context, ref ZoneRef, owner, typ string, ttl int, contents []string) error {
	set := pdnsRRSet{Name: owner, Type: typ, ChangeType: "REPLACE", TTL: ttl, Records: []PDNSRecord{}}
	if len(contents) == 0 {
		set.ChangeType, set.TTL = "DELETE", 0
	}
	for _, c := range contents {
		set.Records = append(set.Records, PDNSRecord{Content: c})
	}
	return p.patch(ctx, ref, []pdnsRRSet{set})
}

// ErrNoSingleRecordChanges means the API is older than PRUNE and EXTEND.
var ErrNoSingleRecordChanges = errors.New("this PowerDNS's API can't remove or add single records (PRUNE and EXTEND need 4.9.12 or 5.0.2)")

// ChangeRecords removes and adds single records of one RRset in one PATCH
// (changetypes PRUNE, then EXTEND), leaving the set's other records as they
// are stored (D-47). Both need the set's TTL. PowerDNS answers a PRUNE that
// matched nothing as a success: the caller reads the zone again. The API
// documents them as added in 4.9.12 and 5.0.2; an older server answers
// ErrNoSingleRecordChanges and nothing is sent.
// API: https://doc.powerdns.com/authoritative/http-api/zone.html#patch--servers-server_id-zones-zone_id
func (p *PowerDNS) ChangeRecords(ctx context.Context, ref ZoneRef, owner, typ string, ttl int, remove, add []string) error {
	ok, err := p.singleRecordChanges(ctx)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNoSingleRecordChanges
	}
	var sets []pdnsRRSet
	for _, ch := range []struct {
		kind     string
		contents []string
	}{{"PRUNE", remove}, {"EXTEND", add}} {
		if len(ch.contents) == 0 {
			continue
		}
		set := pdnsRRSet{Name: owner, Type: typ, ChangeType: ch.kind, TTL: ttl}
		for _, c := range ch.contents {
			set.Records = append(set.Records, PDNSRecord{Content: c})
		}
		sets = append(sets, set)
	}
	if len(sets) == 0 {
		return nil
	}
	return p.patch(ctx, ref, sets)
}

// singleRecordChanges asks the server's version once (GET /servers/{id}).
func (p *PowerDNS) singleRecordChanges(ctx context.Context) (bool, error) {
	p.mu.Lock()
	known, ok := p.version != "", p.version
	p.mu.Unlock()
	if !known {
		_, body, err := p.get(ctx, "/api/v1/servers/"+url.PathEscape(p.serverID()), 1<<20)
		if err != nil {
			return false, err
		}
		var srv struct {
			Version string `json:"version"`
		}
		if err := json.Unmarshal(body, &srv); err != nil || srv.Version == "" {
			srv.Version = "unknown"
		}
		p.mu.Lock()
		p.version = srv.Version
		p.mu.Unlock()
		ok = srv.Version
	}
	return SupportsPruneExtend(ok), nil
}

// SupportsPruneExtend reports whether a PowerDNS version takes the PRUNE
// and EXTEND changetypes: 4.9.12 and later 4.9 releases, 5.0.2 and later.
func SupportsPruneExtend(version string) bool {
	var v [3]int
	n, _ := fmt.Sscanf(version, "%d.%d.%d", &v[0], &v[1], &v[2])
	if n < 2 {
		return false
	}
	switch {
	case v[0] > 5, v[0] == 5 && v[1] > 0:
		return true
	case v[0] == 5:
		return n == 3 && v[2] >= 2
	case v[0] == 4 && v[1] == 9:
		return n == 3 && v[2] >= 12
	}
	return false
}

func (p *PowerDNS) patch(ctx context.Context, ref ZoneRef, sets []pdnsRRSet) error {
	body, err := json.Marshal(map[string]any{"rrsets": sets})
	if err != nil {
		return err
	}
	key, err := p.apiKey(false)
	if err != nil {
		return err
	}
	check := p.CheckListener
	if check == nil {
		check = func(base string) error { return checkListener(base, osReadFile) }
	}
	if err := check(p.BaseURL); err != nil {
		return fmt.Errorf("PowerDNS API: %w", err)
	}
	id := ref.key
	if id == "" {
		id = ref.Name + "."
	}
	rel := "/api/v1/servers/" + url.PathEscape(p.serverID()) + "/zones/" + url.PathEscape(id)
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, strings.TrimRight(p.BaseURL, "/")+rel, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("X-API-Key", key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client().Do(req)
	if err != nil {
		return fmt.Errorf("PowerDNS API: %w", err)
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		text := strings.TrimSpace(string(msg))
		if json.Unmarshal(msg, &e) == nil && e.Error != "" {
			text = e.Error
		}
		return fmt.Errorf("PowerDNS refused the change: HTTP %d: %s", resp.StatusCode, text)
	}
	return nil
}
