package enrol

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/config"
	"github.com/hostingsimple/paneldns-agent/internal/namedconf"
	"github.com/hostingsimple/paneldns-agent/internal/zonelist"
)

// The zone list helper (docs/DECISIONS.md D-45): root reads named.conf and
// writes the zone list the agent reads instead. A path unit starts it when
// named.conf, an include or the agent's config changes, a timer every ten
// minutes; the directories it watches differ per server, so enrol,
// update-units and export-zones run by hand write them into a drop-in.
const (
	ZonesPathUnit      = "paneldns-agent-zones.path"
	ZonesTimerUnit     = "paneldns-agent-zones.timer"
	ZonesServiceUnit   = "paneldns-agent-zones.service"
	ZonesPathDropIn    = "/etc/systemd/system/paneldns-agent-zones.path.d/watch.conf"
	ZonesServiceDropIn = "/etc/systemd/system/paneldns-agent-zones.service.d/watch.conf"
)

// ZoneList reads named.conf as root (regular files only, without blocking,
// size-capped, as the ACL plan reads it) and makes the zone list for the
// agent. A read or parse error gives a list with Error set. A
// zonelist.ErrUnsettled error means named.conf or an include was being
// written (D-48): the list must not be written, whatever it says.
func ZoneList(cfg config.Config) (*zonelist.List, error) {
	l := &namedconf.Loader{ReadFile: readRooted, Glob: globRooted, Chroot: cfg.Chroot}
	s := zonelist.Settle{Window: NamedConfSettle(cfg), Stat: statRooted, Now: time.Now}
	lst, err := zonelist.BuildSettled(l, s, cfg.ZonesFile, cfg.Chroot, cfg.View)
	if lst != nil && lst.Error == "" && cfg.Chroot == "" {
		lst.PowerDNSBind = PowerDNSBindReads(cfg.ZonesFile)
	}
	return lst, err
}

// PowerDNSBindReads reports whether PowerDNS's bind backend reads zonesFile
// (D-49): pdns.conf's launch= names bind ("bind" or "bind:<name>") and
// bind-config= is that file. cPanel runs PowerDNS this way, with named
// stopped; the agent's self-check then names pdns.service as the server.
func PowerDNSBindReads(zonesFile string) bool {
	pdns, file := readPDNSConf()
	if file == "" || path.Clean(pdns["bind-config"]) != path.Clean(zonesFile) {
		return false
	}
	// launch+= appends backends (PowerDNS 4.x); readPDNSFile keeps it under "launch+".
	for _, b := range strings.Split(pdns["launch"]+","+pdns["launch+"], ",") {
		b = strings.TrimSpace(b)
		if b == "bind" || strings.HasPrefix(b, "bind:") {
			return true
		}
	}
	return false
}

// MinNamedConfSettle is the shortest settle window named's config files
// get (D-48): ZONE_SETTLE=0 turns the window off for zone files, but a
// named.conf read the moment a panel truncated it would drop every zone
// it declares.
const MinNamedConfSettle = time.Second

// NamedConfSettle is the settle window for named.conf and its includes:
// ZONE_SETTLE, at least MinNamedConfSettle.
func NamedConfSettle(cfg config.Config) time.Duration {
	return max(time.Duration(cfg.ZoneSettle)*time.Second, MinNamedConfSettle)
}

func statRooted(p string) (fs.FileInfo, error) { return os.Stat(rooted(p)) }

// ZoneWatch is what the zone list helper's drop-ins say.
type ZoneWatch struct {
	// Watch are the directories the path unit watches (PathChanged=): those
	// of named.conf and of every include (as named names them and, for a
	// link, where it leads), and of every include pattern.
	Watch []string
	// ProtectHomeReadOnly: a config file is under /home, /root or /run/user.
	ProtectHomeReadOnly bool
	// Rejected are directories a unit file can't hold safely.
	Rejected []string
}

// PlanZoneWatch works out the zone list helper's drop-ins from a list.
func PlanZoneWatch(lst *zonelist.List) ZoneWatch {
	var w ZoneWatch
	if lst == nil || lst.Error != "" {
		return w
	}
	watch := map[string]bool{}
	rejected := map[string]bool{}
	add := func(d string) {
		d = path.Clean(d)
		if !unitSafe(d) {
			rejected[d] = true
			return
		}
		watch[d] = true
	}
	files := append([]string{lst.ZonesFile}, lst.ConfigFiles...)
	for _, u := range lst.Unreadable {
		files = append(files, u.Path)
	}
	for _, f := range files {
		add(path.Dir(f))
		// A link (Plesk's /etc/named.conf into its chroot): the panel writes
		// where it leads.
		if real, err := filepath.EvalSymlinks(rooted(f)); err == nil {
			real = filepath.ToSlash(real)
			if Root != "" {
				real = strings.TrimPrefix(real, filepath.ToSlash(filepath.Clean(Root)))
			}
			add(path.Dir(real))
		}
	}
	for _, p := range lst.Patterns {
		// The deepest directory of the pattern without a wildcard.
		d := path.Dir(p)
		for strings.ContainsAny(d, "*?[") {
			d = path.Dir(d)
		}
		add(d)
	}
	w.Watch = sortedKeys(watch)
	w.Rejected = sortedKeys(rejected)
	w.ProtectHomeReadOnly = UnderHome(files)
	return w
}

const zonesDropInHeader = "# Written by paneldns-agent (enrol, update-units, or export-zones run by hand\n" +
	"# as root), which rewrites it when named.conf's includes change. Don't edit:\n" +
	"# local changes go in another file in this directory.\n"

// PathDropIn renders the path unit's drop-in.
func (w ZoneWatch) PathDropIn() string {
	var b strings.Builder
	b.WriteString(zonesDropInHeader)
	b.WriteString("# The directories of named.conf and its includes.\n[Path]\n")
	for _, d := range w.Watch {
		b.WriteString("PathChanged=" + d + "\n")
	}
	return b.String()
}

// ServiceDropIn renders the service's drop-in, "" when none is needed.
func (w ZoneWatch) ServiceDropIn() string {
	if !w.ProtectHomeReadOnly {
		return ""
	}
	return zonesDropInHeader + "# named's configuration under a home directory: read-only, not hidden.\n[Service]\nProtectHome=read-only\n"
}

// DropIns maps each of the helper's drop-ins to its text ("" = remove it).
func (w ZoneWatch) DropIns() map[string]string {
	return map[string]string{ZonesPathDropIn: w.PathDropIn(), ZonesServiceDropIn: w.ServiceDropIn()}
}

// NamedConfPreflight checks named's configuration before PanelDNS is
// contacted: it must parse (read as root). A key statement in named.conf or
// in an include no longer stops enrolment (D-45: the agent never reads
// those files; the root helper exports only the zone list): it is reported
// on out. The ACL plan warns about such a file every local user can read.
func NamedConfPreflight(cfg config.Config, out io.Writer) error {
	if cfg.ZoneSource != config.SourceBIND {
		return nil
	}
	l := &namedconf.Loader{ReadFile: readRooted, Glob: globRooted, Chroot: cfg.Chroot}
	conf, err := namedconf.Read(l, cfg.ZonesFile, cfg.View)
	if err != nil {
		return fmt.Errorf("reading %s: %w", cfg.ZonesFile, err)
	}
	if out != nil && len(conf.InlineKeys) > 0 {
		locs := make([]string, len(conf.InlineKeys))
		for i, k := range conf.InlineKeys {
			locs[i] = k.String()
		}
		fmt.Fprintf(out, "  named's configuration holds key statements (%s); the agent never reads it: a root helper gives it the zone list only (paneldns-agent export-zones)\n", strings.Join(locs, ", "))
	}
	return nil
}
