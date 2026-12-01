package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/config"
	"github.com/hostingsimple/paneldns-agent/internal/enrol"
	"github.com/hostingsimple/paneldns-agent/internal/state"
	"github.com/hostingsimple/paneldns-agent/internal/zonelist"
)

// Seams for tests: the list root makes from named.conf, and where the zone
// list helper's drop-ins go.
var (
	buildZoneList      = enrol.ZoneList
	zonesPathDropIn    = enrol.ZonesPathDropIn
	zonesServiceDropIn = enrol.ZonesServiceDropIn
)

type exportOptions struct {
	settle    time.Duration // wait before each pass (the path unit: let the panel finish)
	maxPasses int
	// unsettledWait bounds the waits for named.conf to hold still in one
	// pass (D-48); 0 is defaultUnsettledWait.
	unsettledWait time.Duration
	noUnits       bool // the helper's unit: never rewrite unit files, only report
	noReload      bool // enrol: it reloads systemd itself
	out           io.Writer
	sleep         func(time.Duration)
}

// cmdExportZones is `paneldns-agent export-zones` (root; the zone list
// helper's unit, enrol, the package's upgrade step; D-45): named.conf read
// as root, the zone list written for the agent, which never reads
// named.conf itself.
func cmdExportZones(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("export-zones", stderr)
	configPath := fs.String("config", config.DefaultPath, "config file")
	stateDir := fs.String("state-dir", config.StateDir, "state directory")
	settle := fs.Duration("settle", 0, "wait this long before each pass, and pass again while the list keeps changing (the path unit)")
	noUnits := fs.Bool("no-units", false, "don't rewrite the helper's drop-ins; report when they are out of date (the helper's unit)")
	ifEnrolled := fs.Bool("if-enrolled", false, "do nothing, successfully, on a server that is not enrolled (the package's upgrade step)")
	if fs.Parse(args) != nil {
		return 2
	}
	if geteuid() != 0 {
		fmt.Fprintln(stderr, "paneldns-agent export-zones must run as root (only root reads named.conf, which may hold keys)")
		return 1
	}
	if *ifEnrolled {
		if _, err := os.Stat(filepath.Join(*stateDir, state.IdentityFile)); err != nil {
			return 0
		}
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintln(stderr, "paneldns-agent export-zones:", err)
		return 1
	}
	if !*noUnits {
		// By hand (not the helper's unit): name the file enrol detects.
		// The list is written as always, saying named.conf can't be read.
		if msg := zonesFileHint(cfg, *configPath, *stateDir); msg != "" {
			fmt.Fprintln(stderr, "paneldns-agent export-zones: note:", msg)
		}
	}
	_, gid, err := lookupAgentIDs()
	if err != nil {
		fmt.Fprintln(stderr, "paneldns-agent export-zones:", err)
		return 1
	}
	return runExportZones(cfg, *stateDir, gid, exportOptions{settle: *settle, maxPasses: 5, noUnits: *noUnits, out: stdout})
}

// runExportZones writes the zone list, passing again after a change while a
// settle time is set (events that arrive while the helper's oneshot runs
// merge into that run, so a change made meanwhile is caught by the next
// pass), then keeps the path unit's watch list current.
func runExportZones(cfg config.Config, stateDir string, gid int, o exportOptions) int {
	if o.sleep == nil {
		o.sleep = time.Sleep
	}
	if cfg.ZoneSource != config.SourceBIND {
		// No named.conf to read: no list, and nothing to watch.
		if err := zonelist.Remove(stateDir, rootUID); err != nil {
			fmt.Fprintln(o.out, "export-zones: error:", err)
			return 1
		}
		if !o.noUnits {
			if _, err := syncZoneUnits(enrol.ZoneWatch{}, false, o); err != nil {
				fmt.Fprintln(o.out, "export-zones: error:", err)
				return 1
			}
		}
		fmt.Fprintf(o.out, "export-zones: ZONE_SOURCE is %s; no zone list\n", cfg.ZoneSource)
		return 0
	}
	var (
		lst     *zonelist.List
		written bool
	)
	for pass := 1; pass <= max(1, o.maxPasses); pass++ {
		if o.settle > 0 {
			o.sleep(o.settle)
		}
		var err error
		lst, err = settledZoneList(cfg, o)
		if errors.Is(err, zonelist.ErrUnsettled) {
			return keepZoneList(stateDir, err, o)
		}
		data, err := zonelist.Marshal(lst)
		if err != nil {
			lst = &zonelist.List{Format: zonelist.Format, ZonesFile: cfg.ZonesFile, Chroot: cfg.Chroot, View: cfg.View, Error: err.Error()}
			if data, err = zonelist.Marshal(lst); err != nil {
				fmt.Fprintln(o.out, "export-zones: error:", err)
				return 1
			}
		}
		changed, err := zonelist.Export(stateDir, data, gid, rootUID)
		if err != nil {
			fmt.Fprintln(o.out, "export-zones: error:", err)
			return 1
		}
		written = written || changed
		if !changed || o.settle == 0 {
			break
		}
	}
	what := "unchanged"
	if written {
		what = "written"
	}
	if lst.Error != "" {
		// The agent refuses the listing while this stands (D-14), as it
		// refused a named.conf it couldn't parse itself.
		fmt.Fprintf(o.out, "export-zones: error: %s; the zone list says so (%s) and the agent reports nothing until it is fixed\n", lst.Error, what)
		return 1
	}
	view := ""
	if lst.ViewUsed != "" {
		view = ", view " + lst.ViewUsed
	}
	fmt.Fprintf(o.out, "export-zones: %d zones%s from %s; list %s\n", len(lst.Zones), view, cfg.ZonesFile, what)

	w := enrol.PlanZoneWatch(lst)
	for _, r := range w.Rejected {
		fmt.Fprintf(o.out, "export-zones: warning: %s is not watched (characters a unit file can't hold); the timer still refreshes the list\n", r)
	}
	if o.noUnits {
		if stale := staleDropIns(zoneDropIns(w)); len(stale) > 0 {
			fmt.Fprintf(o.out, "export-zones: warning: %s out of date (named.conf's includes changed); run paneldns-agent export-zones as root to update it\n", strings.Join(stale, ", "))
		}
		return 0
	}
	if _, err := syncZoneUnits(w, !o.noReload, o); err != nil {
		fmt.Fprintln(o.out, "export-zones: error:", err)
		return 1
	}
	return 0
}

// zoneDropIns maps the helper's drop-ins (at their seam paths) to their
// text ("" = remove).
func zoneDropIns(w enrol.ZoneWatch) map[string]string {
	if len(w.Watch) == 0 {
		return map[string]string{zonesPathDropIn: "", zonesServiceDropIn: ""}
	}
	return map[string]string{zonesPathDropIn: w.PathDropIn(), zonesServiceDropIn: w.ServiceDropIn()}
}

// syncZoneUnits writes the zone list helper's drop-ins where they changed
// and, with reload, reloads systemd and restarts the path unit if it runs.
func syncZoneUnits(w enrol.ZoneWatch, reload bool, o exportOptions) (bool, error) {
	changed, err := syncAgentUnits(zoneDropIns(w), o.out)
	if err != nil || !changed || !reload || !unitsSupported {
		return changed, err
	}
	// Not fatal: the list is written, and the timer refreshes it.
	if b, err := runSystemctl("daemon-reload"); err != nil {
		fmt.Fprintf(o.out, "warning: systemctl daemon-reload: %v: %s\n", err, strings.TrimSpace(string(b)))
	} else if b, err := runSystemctl("try-restart", enrol.ZonesPathUnit); err != nil {
		fmt.Fprintf(o.out, "warning: systemctl try-restart %s: %v: %s\n", enrol.ZonesPathUnit, err, strings.TrimSpace(string(b)))
	}
	return true, nil
}

// defaultUnsettledWait is how long one pass waits, in all, for named.conf
// and its includes to hold still (D-48): ISPConfig rewrites
// named.conf.local in place in well under a second; a file that keeps
// changing for longer is left to the next run.
const defaultUnsettledWait = 30 * time.Second

// settledZoneList makes the zone list from a read of named.conf that held
// still (D-48): a read during which a config file changed, or of a file
// changed within the settle window, is made again after the wait it asks
// for, for up to unsettledWait in all. The last zonelist.ErrUnsettled is
// returned when the files never held still.
func settledZoneList(cfg config.Config, o exportOptions) (*zonelist.List, error) {
	budget := o.unsettledWait
	if budget <= 0 {
		budget = defaultUnsettledWait
	}
	var waited time.Duration
	for {
		lst, err := buildZoneList(cfg)
		var u *zonelist.Unsettled
		if !errors.As(err, &u) || waited >= budget {
			return lst, err
		}
		wait := min(max(u.Wait, zonelist.MinRetry), budget-waited)
		o.sleep(wait)
		waited += wait
	}
}

// keepZoneList leaves the zone list written last in place when named.conf
// never held still (D-48): a list made from a half-written named.conf would
// lack zones, and the agent would report them deleted. The path unit runs
// the helper again on the panel's next write, and the timer within ten
// minutes. With no list written yet there is nothing to keep: an error.
func keepZoneList(stateDir string, err error, o exportOptions) int {
	if _, serr := os.Lstat(zonelist.Path(stateDir)); serr != nil {
		fmt.Fprintf(o.out, "export-zones: error: %v; no zone list written yet, try again when the panel has finished\n", err)
		return 1
	}
	fmt.Fprintf(o.out, "export-zones: warning: %v; the zone list written last is kept (the next change to named.conf, or the timer, writes a new one)\n", err)
	return 0
}

// zonesFileHint answers export-zones run by hand before enrolment with the
// shipped template's ZONES_FILE, which names a file this server doesn't
// have (/etc/named.conf on Debian, where named reads /etc/bind/named.conf):
// it names the file enrol detects. "" when there is nothing to say
// (enrolled, the file exists, or not BIND).
func zonesFileHint(cfg config.Config, configPath, stateDir string) string {
	if cfg.ZoneSource != config.SourceBIND || enrolled(stateDir) {
		return ""
	}
	if _, err := os.Stat(cfg.ZonesFile); err == nil {
		return ""
	}
	msg := fmt.Sprintf("ZONES_FILE=%s (in %s) does not exist, and this server is not enrolled", cfg.ZonesFile, configPath)
	d, err := detectForCheck()
	switch {
	case err != nil:
		return fmt.Sprintf("%s; enrol's detection found no named.conf either (%v): set ZONES_FILE by hand", msg, err)
	case d.ZoneSource != config.SourceBIND:
		return fmt.Sprintf("%s; enrol detects ZONE_SOURCE=%s here, which has no zone list: run paneldns-agent enrol", msg, d.ZoneSource)
	}
	set := "ZONES_FILE=" + d.ZonesFile
	if d.Chroot != "" {
		set += " and CHROOT=" + d.Chroot
	}
	return fmt.Sprintf("%s; named reads %s here (enrol sets it): set %s in %s and run export-zones again, or enrol, which does both", msg, d.ZonesFile, set, configPath)
}
