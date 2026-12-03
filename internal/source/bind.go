package source

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/config"
	"github.com/hostingsimple/paneldns-agent/internal/namedconf"
	"github.com/hostingsimple/paneldns-agent/internal/safefs"
	"github.com/hostingsimple/paneldns-agent/internal/syspath"
	"github.com/hostingsimple/paneldns-agent/internal/zonefile"
	"github.com/hostingsimple/paneldns-agent/internal/zonelist"
)

// MaxCompiledSize caps named-compilezone output for one zone.
const MaxCompiledSize = 16 << 20

// CompileTimeout bounds one named-compilezone run.
const CompileTimeout = 2 * time.Minute

// BIND reads zones through named.conf and named-compilezone.
type BIND struct {
	ConfFile string // ZONES_FILE, host path
	Chroot   string // CHROOT
	View     string // VIEW
	// ZoneList is the zone list the root helper writes from named.conf
	// (zonelist.Path; docs/DECISIONS.md D-45). The agent sets it, and then
	// never reads named.conf: List takes the zones from the list. Empty
	// parses ConfFile directly (tests and tools run with access to it).
	ZoneList string

	// Compilezone is the named-compilezone path; "" looks it up. Set
	// NoCompilezone to use the built-in parser only.
	Compilezone   string
	NoCompilezone bool

	// Settle is the settle window (ZONE_SETTLE, D-46): a zone whose file,
	// journal or $INCLUDE was changed less than Settle ago is not read
	// (ErrUnsettled) until a later scan. 0 turns the window off; the check
	// that the files didn't change during the read is always made.
	Settle time.Duration
	// Now is the clock the settle window uses; nil is time.Now.
	Now func() time.Time

	// Seams for tests; nil means the real OS.
	ReadFile func(string) ([]byte, error)
	Stat     func(string) (fs.FileInfo, error)
	Glob     func(string) ([]string, error)
	Run      func(ctx context.Context, argv []string) (stdout, stderr []byte, err error)
	Alive    func(pid int) Running
	// Units and UnitActive replace the systemd fallback of Running.
	Units      []string
	UnitActive func(ctx context.Context, unit string) (bool, error)

	mu       sync.Mutex
	conf     *namedconf.Conf
	zones    map[string]namedconf.Zone // by zone file path (ZoneRef.key)
	incCache map[string]incEntry
	sem      chan struct{}
}

type incEntry struct {
	stamp    string
	includes []string
}

// Kind implements Source.
func (b *BIND) Kind() string { return "bind" }

func (b *BIND) readFile(p string) ([]byte, error) {
	if b.ReadFile != nil {
		return b.ReadFile(p)
	}
	return os.ReadFile(p)
}

// readZoneFile reads a zone file or an $INCLUDEd file, at most
// MaxCompiledSize bytes: the built-in parser and the $INCLUDE check hold
// the whole file in memory, under the unit's MemoryMax.
func (b *BIND) readZoneFile(p string) ([]byte, error) {
	var data []byte
	if b.ReadFile != nil {
		d, err := b.ReadFile(p)
		if err != nil {
			return nil, err
		}
		data = d
	} else {
		// A regular file only, opened without blocking: a FIFO at an
		// included name would otherwise stop the scan (review L-7).
		d, err := safefs.ReadRegular(p, MaxCompiledSize)
		if err != nil {
			return nil, err
		}
		data = d
	}
	if len(data) > MaxCompiledSize {
		return nil, fmt.Errorf("%s is larger than %d bytes", p, MaxCompiledSize)
	}
	return data, nil
}

// readInclude reads an $INCLUDEd file below its allowed root without
// following a symbolic link at any component under that root (D-44): a
// link inside a zone directory could otherwise point the reader at any
// file it can open, the allow-list having checked the name only.
func (b *BIND) readInclude(root, p string) ([]byte, error) {
	if b.ReadFile != nil {
		return b.readZoneFile(p)
	}
	rel := strings.TrimPrefix(p, strings.TrimSuffix(root, "/")+"/")
	return safefs.ReadBeneath(root, rel, MaxCompiledSize)
}

func (b *BIND) stat(p string) (fs.FileInfo, error) {
	if b.Stat != nil {
		return b.Stat(p)
	}
	return os.Stat(p)
}

// namedConf returns named's configuration: from the zone list when ZoneList is
// set (D-45), else parsed from ConfFile.
func (b *BIND) namedConf() (*namedconf.Conf, error) {
	if b.ZoneList == "" {
		l := &namedconf.Loader{ReadFile: b.readFile, Glob: b.Glob, Chroot: b.Chroot}
		if l.Glob == nil {
			l.Glob = filepath.Glob
		}
		conf, err := namedconf.Read(l, b.ConfFile, b.View)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", b.ConfFile, err)
		}
		return conf, nil
	}
	var lst *zonelist.List
	var err error
	if b.ReadFile != nil {
		var data []byte
		if data, err = b.ReadFile(b.ZoneList); err == nil {
			lst, err = zonelist.Parse(data)
		} else if errors.Is(err, fs.ErrNotExist) {
			_, err = zonelist.Load(b.ZoneList) // the same message
		}
	} else {
		lst, err = zonelist.Load(b.ZoneList)
	}
	if err != nil {
		return nil, err
	}
	// A list made for another ZONES_FILE, CHROOT or VIEW (the config was
	// changed since): wait for the helper, which the config's change starts.
	if lst.ZonesFile != b.ConfFile || lst.Chroot != b.Chroot || lst.View != b.View {
		return nil, fmt.Errorf("the zone list %s was made for ZONES_FILE=%s CHROOT=%s VIEW=%s, not this config's ZONES_FILE=%s CHROOT=%s VIEW=%s; as root run: paneldns-agent export-zones",
			b.ZoneList, lst.ZonesFile, lst.Chroot, lst.View, b.ConfFile, b.Chroot, b.View)
	}
	if lst.Error != "" {
		return nil, fmt.Errorf("the root helper could not read named's configuration: %s", lst.Error)
	}
	return lst.Conf(), nil
}

// List implements Source.
func (b *BIND) List(ctx context.Context) (*Listing, error) {
	conf, err := b.namedConf()
	if err != nil {
		return nil, err
	}
	out := &Listing{
		Backend: "bind", View: conf.View, Directory: conf.Directory,
		Skipped: conf.Skipped, Other: conf.OtherViews,
	}
	for _, inc := range conf.Includes {
		if !inc.Readable {
			out.Unreadable = append(out.Unreadable, inc.Path)
			if !inc.Denied {
				out.Warnings = append(out.Warnings, fmt.Sprintf("include %s (from %s:%d) not read: %s", inc.Path, inc.From, inc.Line, inc.Err))
			}
		}
	}
	zones := map[string]namedconf.Zone{}
	seen := map[string]bool{}
	b.mu.Lock()
	if b.incCache == nil {
		b.incCache = map[string]incEntry{}
	}
	b.mu.Unlock()
	for _, z := range conf.Zones {
		if seen[z.Name] {
			out.Warnings = append(out.Warnings, fmt.Sprintf("zone %s declared twice; using the first", z.Name))
			continue
		}
		seen[z.Name] = true
		zones[z.File] = z
		out.Zones = append(out.Zones, ZoneRef{
			Name: z.Name, Fingerprint: b.fingerprint(conf, z),
			DeclaredIn: z.DeclaredIn, key: z.File,
		})
	}
	b.mu.Lock()
	b.conf, b.zones = conf, zones
	b.mu.Unlock()
	return out, nil
}

func stamp(fi fs.FileInfo, err error) string {
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "-"
		}
		return "err"
	}
	return strconv.FormatInt(fi.Size(), 10) + "@" + strconv.FormatInt(fi.ModTime().UnixNano(), 10)
}

var includeLine = regexp.MustCompile(`(?im)^\$INCLUDE[ \t]+("[^"]+"|\S+)`)

// fingerprint is the zone file's size and mtime, the journal's, the
// options that change named-compilezone's output, and the stamps of the
// files the zone $INCLUDEs (found by a cheap scan when the zone file
// changes).
func (b *BIND) fingerprint(conf *namedconf.Conf, z namedconf.Zone) string {
	zs := stamp(b.stat(z.File))
	js := stamp(b.stat(z.Journal))
	parts := []string{"f=" + zs, "j=" + js, "k=" + z.CheckNames, "i=" + z.Integrity, "F=" + z.Format}
	b.mu.Lock()
	ent, ok := b.incCache[z.File]
	b.mu.Unlock()
	if !ok || ent.stamp != zs {
		ent = incEntry{stamp: zs}
		if z.Format == "text" {
			if data, err := b.readZoneFile(z.File); err == nil {
				for _, m := range includeLine.FindAllSubmatch(data, -1) {
					p := strings.Trim(string(m[1]), `"`)
					if !path.IsAbs(p) {
						p = path.Join(conf.Directory, p)
					} else if b.Chroot != "" {
						p = path.Join(b.Chroot, p)
					}
					ent.includes = append(ent.includes, p)
				}
			}
		}
		b.mu.Lock()
		b.incCache[z.File] = ent
		b.mu.Unlock()
	}
	for _, p := range ent.includes {
		parts = append(parts, "inc="+stamp(b.stat(p)))
	}
	return strings.Join(parts, ";")
}

func (b *BIND) lookup(ref ZoneRef) (namedconf.Zone, *namedconf.Conf, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	z, ok := b.zones[ref.key]
	if !ok || z.Name != ref.Name {
		return namedconf.Zone{}, nil, fmt.Errorf("zone %s is not in the last listing", ref.Name)
	}
	return z, b.conf, nil
}

// CompilezonePath returns the named-compilezone in use, or "".
func (b *BIND) CompilezonePath() string {
	if b.NoCompilezone {
		return ""
	}
	if b.Compilezone != "" {
		return b.Compilezone
	}
	// The system directories only, never $PATH (review A-13).
	if p, err := syspath.Find("named-compilezone"); err == nil {
		return p
	}
	return ""
}

// CompileArgs returns the named-compilezone command line for z (spec 7.3).
// The chroot is applied to the paths instead of passing -t, because -t
// needs root (docs/DECISIONS.md D-05).
func CompileArgs(bin string, conf *namedconf.Conf, z namedconf.Zone) []string {
	args := []string{bin, "-w", conf.Directory, "-j"}
	if z.Journal != z.File+".jnl" {
		args = append(args, "-J", z.Journal)
	}
	args = append(args,
		"-k", z.CheckNames,
		"-i", z.Integrity,
		"-f", z.Format,
		"-F", "text",
		"-s", "full",
		"-o", "-",
		z.Name, z.File,
	)
	return args
}

// Read implements Source.
func (b *BIND) Read(ctx context.Context, ref ZoneRef) ([]zonefile.RR, error) {
	z, conf, err := b.lookup(ref)
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	if b.sem == nil {
		b.sem = make(chan struct{}, 2) // spec 7.8: at most two at a time
	}
	sem := b.sem
	b.mu.Unlock()
	select {
	case sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-sem }()

	// The zone name is a positional argument of named-compilezone: one
	// starting with "-" would be read as an option.
	if strings.HasPrefix(z.Name, "-") {
		return nil, fmt.Errorf("zone name %q starts with \"-\"; not read", z.Name)
	}
	// D-46: never a half-written zone. The zone file, its journal and the
	// files it $INCLUDEs must have been still for the settle window before
	// the read, and unchanged after it; otherwise the read is put off to a
	// later scan, never reported as the zone's content.
	before := b.stamps([]string{z.File, z.Journal})
	if err := b.checkSettled(before); err != nil {
		return nil, err
	}
	roots := b.includeRoots(conf)
	if z.Format == "text" {
		incs, err := b.checkIncludes(conf, z, roots)
		if err != nil {
			if p := b.changedSince(before); p != "" {
				return nil, fmt.Errorf("%w: %s changed while it was read; it is read on a later scan", ErrUnsettled, p)
			}
			return nil, err
		}
		incBefore := b.stamps(incs)
		if err := b.checkSettled(incBefore); err != nil {
			return nil, err
		}
		before = append(before, incBefore...)
	}
	rrs, err := b.readZone(ctx, conf, z, roots)
	// A read that failed while the files changed (named-compilezone's "has
	// no NS records" on a file cut short) is put off too, not reported.
	if p := b.changedSince(before); p != "" {
		return nil, fmt.Errorf("%w: %s changed while it was read; it is read on a later scan", ErrUnsettled, p)
	}
	return rrs, err
}

// readZone reads z with named-compilezone, or the built-in parser.
func (b *BIND) readZone(ctx context.Context, conf *namedconf.Conf, z namedconf.Zone, roots []string) ([]zonefile.RR, error) {
	origin := z.Name
	if bin := b.CompilezonePath(); bin != "" {
		out, err := b.compile(ctx, CompileArgs(bin, conf, z))
		if err != nil {
			return nil, err
		}
		return zonefile.Parse(FilterCompileOutput(out), zonefile.Options{Origin: origin, File: z.Name + " (named-compilezone)", MaxRecords: zonefile.DefaultMaxRecords})
	}
	// Built-in parser: no journal, text format only.
	if z.Format != "text" {
		return nil, fmt.Errorf("zone %s is in %s format; install named-compilezone to read it", z.Name, z.Format)
	}
	if _, err := b.stat(z.Journal); err == nil {
		return nil, fmt.Errorf("zone %s has a journal (%s); install named-compilezone to apply it", z.Name, z.Journal)
	}
	data, err := b.readZoneFile(z.File)
	if err != nil {
		return nil, err
	}
	return zonefile.Parse(data, zonefile.Options{MaxRecords: zonefile.DefaultMaxRecords,
		Origin: origin, File: z.File, IncludeDir: conf.Directory,
		IncludeRoot: b.Chroot, ReadFile: func(name string) ([]byte, error) {
			name = path.Clean(name)
			root, err := includeAllowed(name, roots)
			if err != nil {
				return nil, err
			}
			return b.readInclude(root, name)
		},
	})
}

// includeDirective matches a $INCLUDE line's file name, quoted or bare.
var includeDirective = regexp.MustCompile(`(?im)^\$INCLUDE[ \t]+("[^"\r\n]*"|[^ \t;\r\n]+)`)

// includeRoots are the directories a zone may $INCLUDE from: named's
// directory and every zone file's directory, the same rule enrol grants
// read access by (docs/DECISIONS.md D-22).
func (b *BIND) includeRoots(conf *namedconf.Conf) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	roots := []string{conf.Directory}
	for f := range b.zones {
		roots = append(roots, path.Dir(f))
	}
	return roots
}

// includeAllowed refuses an $INCLUDE target outside roots, in the agent's
// state directory or at key material. The agent would otherwise read any
// file it can open, its own private key included, into a zone, and report
// the parse errors to PanelDNS.
//
// It returns the root target is under (the longest, when roots nest): the
// file is read below it without following links (readInclude).
func includeAllowed(target string, roots []string) (string, error) {
	base := path.Base(target)
	if target == config.StateDir || strings.HasPrefix(target, config.StateDir+"/") ||
		strings.HasSuffix(base, ".private") || base == "rndc.key" || base == "rndc.conf" || base == "pdns.conf" {
		return "", fmt.Errorf("$INCLUDE %s: the agent never reads this file", target)
	}
	best := ""
	for _, r := range roots {
		r = strings.TrimSuffix(path.Clean(r), "/")
		if strings.HasPrefix(target, r+"/") && len(r) > len(best) {
			best = r
		}
	}
	if best == "" && strings.HasPrefix(target, "/") && slices.Contains(roots, "/") {
		best = "/"
	}
	if best != "" {
		return best, nil
	}
	return "", fmt.Errorf("$INCLUDE %s is outside named's directory and the zone directories; not read", target)
}

// checkIncludes follows $INCLUDE through a text zone file and the files it
// includes (as named-compilezone will) and refuses the zone when one is
// not allowed. Files that don't exist or can't be opened are left to
// named-compilezone, which reports them. It returns the included files
// found (for the settle window, D-46).
func (b *BIND) checkIncludes(conf *namedconf.Conf, z namedconf.Zone, roots []string) ([]string, error) {
	seen := map[string]bool{z.File: true}
	var found []string
	var walk func(file, root string, depth int) error
	walk = func(file, root string, depth int) error {
		var data []byte
		var err error
		if root == "" {
			data, err = b.readZoneFile(file) // the zone file itself, as named.conf names it
		} else {
			data, err = b.readInclude(root, file)
		}
		if errors.Is(err, safefs.ErrLink) {
			return fmt.Errorf("zone %s: %w", z.Name, err)
		}
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
			return nil // named-compilezone reports it
		}
		if err != nil {
			return fmt.Errorf("zone %s: %w", z.Name, err)
		}
		for _, m := range includeDirective.FindAllSubmatch(data, -1) {
			p := strings.Trim(string(m[1]), `"`)
			// named's lexer reads "\ " and "\"" as part of a name, so the
			// name named opens is not the one matched here: refused.
			if strings.ContainsRune(p, '\\') {
				return fmt.Errorf("zone %s (%s): $INCLUDE %s: a backslash in an $INCLUDE name is not supported", z.Name, file, p)
			}
			if !path.IsAbs(p) {
				p = path.Join(conf.Directory, p)
			} else if b.Chroot != "" {
				p = path.Join(b.Chroot, p)
			}
			p = path.Clean(p)
			root, err := includeAllowed(p, roots)
			if err != nil {
				return fmt.Errorf("zone %s (%s): %w", z.Name, file, err)
			}
			if depth+1 > zonefile.MaxIncludeDepth {
				return fmt.Errorf("zone %s (%s): $INCLUDE nested deeper than %d", z.Name, file, zonefile.MaxIncludeDepth)
			}
			if seen[p] {
				continue
			}
			seen[p] = true
			found = append(found, p)
			if err := walk(p, root, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(z.File, "", 0); err != nil {
		return nil, err
	}
	return found, nil
}

func (b *BIND) compile(ctx context.Context, argv []string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, CompileTimeout)
	defer cancel()
	run := b.Run
	if run == nil {
		run = runCapped
	}
	stdout, stderr, err := run(ctx, argv)
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" {
			msg = strings.TrimSpace(string(lastLines(stdout, 5)))
		}
		if len(msg) > 2000 {
			msg = msg[:2000] + "…"
		}
		return nil, fmt.Errorf("named-compilezone failed: %v: %s", err, msg)
	}
	return stdout, nil
}

func lastLines(b []byte, n int) []byte {
	lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return bytes.Join(lines, []byte("\n"))
}

// capped is a bounded buffer.
type capped struct {
	buf   bytes.Buffer
	limit int
	over  bool
}

func (c *capped) Write(p []byte) (int, error) {
	if c.buf.Len()+len(p) > c.limit {
		c.over = true
		return 0, errors.New("output too large")
	}
	return c.buf.Write(p)
}

func runCapped(ctx context.Context, argv []string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	cmd.Dir = "/"
	out := &capped{limit: MaxCompiledSize}
	errb := &capped{limit: 64 << 10}
	cmd.Stdout, cmd.Stderr = out, errb
	err := cmd.Run()
	if out.over {
		return nil, errb.buf.Bytes(), fmt.Errorf("zone larger than %d bytes", MaxCompiledSize)
	}
	return out.buf.Bytes(), errb.buf.Bytes(), err
}

// FilterCompileOutput drops the status lines some named-compilezone
// versions print on stdout next to the zone ("zone x/IN: loaded serial
// N", "dump zone to - ...", "OK").
func FilterCompileOutput(b []byte) []byte {
	var out bytes.Buffer
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), MaxCompiledSize)
	for sc.Scan() {
		line := sc.Text()
		t := strings.TrimSpace(line)
		if t == "OK" || (strings.HasPrefix(t, "zone ") && strings.Contains(t, ": loaded serial")) ||
			strings.HasPrefix(t, "dump zone to ") {
			continue
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}
	return out.Bytes()
}

// pidFiles lists where named's pid file usually is.
var pidFiles = []string{"/run/named/named.pid", "/var/run/named/named.pid", "/run/named.pid", "/var/run/named.pid", "/var/run/named/named.pid"}

// Running implements Source: named's pid file names a live process.
func (b *BIND) Running(ctx context.Context) (Running, string) {
	b.mu.Lock()
	conf := b.conf
	b.mu.Unlock()
	cands := []string{}
	if conf != nil && conf.PidFile != "" {
		cands = append(cands, conf.PidFile)
	}
	for _, p := range pidFiles {
		if b.Chroot != "" {
			cands = append(cands, path.Join(b.Chroot, p))
		}
		cands = append(cands, p)
	}
	alive := b.Alive
	if alive == nil {
		alive = processAlive
	}
	for _, p := range cands {
		data, err := b.readFile(p)
		if err != nil {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
		if err != nil || pid <= 0 {
			continue
		}
		r := alive(pid)
		return r, fmt.Sprintf("pid %d from %s", pid, p)
	}
	// The pid file's directory is often readable by named only; ask
	// systemd instead (read-only D-Bus query, no privilege needed).
	units := b.Units
	if units == nil {
		units = []string{"named.service", "named-chroot.service", "bind9.service"}
	}
	query := b.UnitActive
	if query == nil {
		query = systemdActive
	}
	for _, u := range units {
		if active, err := query(ctx, u); err == nil && active {
			return RunningYes, "systemd unit " + u + " is active"
		}
	}
	// D-49: on cPanel PowerDNS serves these files with its bind backend and
	// named is stopped. Only root can read pdns.conf; the zone list says.
	if conf != nil && conf.PowerDNSBind {
		for _, u := range []string{"pdns.service", "pdns-server.service"} {
			if active, err := query(ctx, u); err == nil && active {
				return RunningYes, "PowerDNS: systemd unit " + u + " is active, and its bind backend reads this named.conf"
			}
		}
		return RunningUnknown, "no active named unit, and PowerDNS (whose bind backend reads this named.conf) is not active either"
	}
	return RunningUnknown, "no readable named pid file and no active named unit"
}

// systemdActive runs `systemctl is-active --quiet unit`.
func systemdActive(ctx context.Context, unit string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd, err := syspath.CommandContext(ctx, "systemctl", "is-active", "--quiet", unit)
	if err != nil {
		return false, err
	}
	err = cmd.Run()
	if err == nil {
		return true, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return false, nil
	}
	return false, err
}

// ZoneFile returns the zone file of a zone listed by this source.
func (b *BIND) ZoneFile(ref ZoneRef) string { return ref.key }
