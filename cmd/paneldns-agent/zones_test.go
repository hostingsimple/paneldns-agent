package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/config"
	"github.com/hostingsimple/paneldns-agent/internal/enrol"
	"github.com/hostingsimple/paneldns-agent/internal/host"
	"github.com/hostingsimple/paneldns-agent/internal/namedconf"
	"github.com/hostingsimple/paneldns-agent/internal/zonelist"
)

// writeZoneList writes the zone list root would write for cfg into
// stateDir (tests of what the agent reads; D-45).
func writeZoneList(t *testing.T, stateDir string, cfg config.Config) {
	t.Helper()
	if lst := buildTestZoneList(cfg); lst.Error != "" {
		t.Fatal(lst.Error)
	}
	writeZoneListAny(t, stateDir, cfg)
}

func buildTestZoneList(cfg config.Config) *zonelist.List {
	l := &namedconf.Loader{ReadFile: os.ReadFile, Glob: filepath.Glob, Chroot: cfg.Chroot}
	return zonelist.Build(l, cfg.ZonesFile, cfg.Chroot, cfg.View)
}

// writeZoneListAny writes it even when it says root couldn't read named.conf.
func writeZoneListAny(t *testing.T, stateDir string, cfg config.Config) {
	t.Helper()
	data, err := zonelist.Marshal(buildTestZoneList(cfg))
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(zonelist.DirPath(stateDir), 0o750)
	if err := os.WriteFile(zonelist.Path(stateDir), data, 0o640); err != nil {
		t.Fatal(err)
	}
}

// pleskSecret is the (test-only) secret in the Plesk named.conf fixture.
const pleskSecret = "dGVzdC1vbmx5LW5vdC1hLXJlYWwta2V5"

// pleskTree lays out Plesk's chroot as measured (D-18): named.conf with the
// rndc key inline, an include inside options, a zone in /var.
func pleskTree(t *testing.T) (root, conf string) {
	t.Helper()
	root = filepath.ToSlash(t.TempDir())
	chroot := root + "/var/named/run-root"
	os.MkdirAll(chroot+"/etc", 0o755)
	os.MkdirAll(chroot+"/var", 0o755)
	b, err := os.ReadFile(filepath.Join("..", "..", "internal", "namedconf", "testdata", "plesk-named.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte(pleskSecret)) {
		t.Fatal("fixture lacks its secret")
	}
	os.WriteFile(chroot+"/etc/named.conf", b, 0o644)
	os.WriteFile(chroot+"/etc/named-user-options.conf", []byte("version \"none\";\n"), 0o644)
	os.WriteFile(chroot+"/var/plesk-a.example", []byte("$TTL 300\n@ IN SOA ns1.plesk-a.example. h.plesk-a.example. 1 3600 600 86400 300\n@ IN NS ns1.plesk-a.example.\n"), 0o644)
	conf = root + "/paneldns-agent.conf"
	os.WriteFile(conf, []byte("PANELDNS_URL=https://app.example.com\nZONES_FILE="+chroot+"/etc/named.conf\nCHROOT="+chroot+"\n"), 0o640)
	return root, conf
}

// TestExportZones: root's export from Plesk's stock named.conf has every
// zone and nothing of the key (the secret, the key's name, controls); it is
// rewritten only when it changed; the path unit's drop-in watches named.conf's
// directory; another source removes the list; non-root is refused.
func TestExportZones(t *testing.T) {
	rootSeams(t, host.PanelNone)
	rootDirs(t, false)
	withUnits(t)
	buildZoneList = func(cfg config.Config) (*zonelist.List, error) {
		// What enrol.ZoneList does, without enrol.Root.
		return zonelist.Build(&namedconf.Loader{ReadFile: os.ReadFile, Glob: filepath.Glob, Chroot: cfg.Chroot}, cfg.ZonesFile, cfg.Chroot, cfg.View), nil
	}
	root, conf := pleskTree(t)
	state := t.TempDir()
	var out bytes.Buffer
	if code := realMain([]string{"export-zones", "--config", conf, "--state-dir", state}, &out, &out); code != 0 {
		t.Fatalf("code %d: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "export-zones: 2 zones from") || !strings.Contains(out.String(), "list written") {
		t.Errorf("output %q", out.String())
	}
	b, err := os.ReadFile(zonelist.Path(state))
	if err != nil {
		t.Fatal(err)
	}
	for _, never := range []string{pleskSecret, "secret", "rndc-key", "hmac-md5", "controls", "953", "allow-recursion"} {
		if bytes.Contains(b, []byte(never)) {
			t.Errorf("the zone list holds %q:\n%s", never, b)
		}
	}
	lst, err := zonelist.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	chroot := root + "/var/named/run-root"
	if len(lst.Zones) != 2 || lst.Zones[1].Name != "plesk-a.example" || lst.Zones[1].File != chroot+"/var/plesk-a.example" || lst.Directory != chroot+"/var" {
		t.Fatalf("list %+v", lst)
	}
	fi, _ := os.Stat(zonelist.Path(state))
	if fi.Mode().Perm() != zonelist.FileMode {
		t.Errorf("list mode %#o", fi.Mode().Perm())
	}
	d, _ := os.ReadFile(zonesPathDropIn)
	if !strings.Contains(string(d), "PathChanged="+chroot+"/etc\n") {
		t.Errorf("path drop-in %q", d)
	}

	// Unchanged: not rewritten.
	out.Reset()
	if code := realMain([]string{"export-zones", "--config", conf, "--state-dir", state}, &out, &out); code != 0 || !strings.Contains(out.String(), "list unchanged") {
		t.Fatalf("again: %d %s", code, out.String())
	}
	// A new zone in named.conf (as Plesk adds a domain): in the list.
	f, _ := os.OpenFile(chroot+"/etc/named.conf", os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("zone \"plesk-b.example\" { type master; file \"plesk-b.example\"; };\n")
	f.Close()
	out.Reset()
	if code := realMain([]string{"export-zones", "--config", conf, "--state-dir", state}, &out, &out); code != 0 || !strings.Contains(out.String(), "3 zones") {
		t.Fatalf("new zone: %d %s", code, out.String())
	}
	// named.conf that doesn't parse: the list says so, the agent stops.
	os.WriteFile(chroot+"/etc/named.conf", []byte("zone \"x\" { type master;\n"), 0o644)
	out.Reset()
	if code := realMain([]string{"export-zones", "--config", conf, "--state-dir", state}, &out, &out); code != 1 {
		t.Fatalf("bad named.conf: code %d %s", code, out.String())
	}
	if b, _ := os.ReadFile(zonelist.Path(state)); !strings.Contains(string(b), `"error"`) || strings.Contains(string(b), "plesk-a.example") {
		t.Fatalf("error list %s", b)
	}
	// Another source: no list.
	os.WriteFile(conf, []byte("PANELDNS_URL=https://app.example.com\nZONE_SOURCE=powerdns-api\n"), 0o640)
	out.Reset()
	if code := realMain([]string{"export-zones", "--config", conf, "--state-dir", state}, &out, &out); code != 0 {
		t.Fatalf("powerdns: %d %s", code, out.String())
	}
	if _, err := os.Stat(zonelist.Path(state)); !os.IsNotExist(err) {
		t.Fatal("list kept for a PowerDNS source")
	}
	geteuid = func() int { return 1000 }
	if code := realMain([]string{"export-zones", "--config", conf, "--state-dir", state}, &out, &out); code != 1 {
		t.Fatalf("non-root: code %d", code)
	}
}

// The helper's unit passes --no-units: it reports a stale watch list and
// never writes unit files (it has no AF_UNIX to reach systemd anyway).
func TestExportZonesNoUnits(t *testing.T) {
	rootSeams(t, host.PanelNone)
	rootDirs(t, false)
	calls := withUnits(t)
	buildZoneList = func(cfg config.Config) (*zonelist.List, error) {
		return zonelist.Build(&namedconf.Loader{ReadFile: os.ReadFile, Glob: filepath.Glob, Chroot: cfg.Chroot}, cfg.ZonesFile, cfg.Chroot, cfg.View), nil
	}
	_, conf := pleskTree(t)
	state := t.TempDir()
	var out bytes.Buffer
	if code := realMain([]string{"export-zones", "--no-units", "--config", conf, "--state-dir", state}, &out, &out); code != 0 {
		t.Fatalf("code %d: %s", code, out.String())
	}
	if _, err := os.Stat(zonesPathDropIn); err == nil || len(*calls) != 0 {
		t.Fatalf("--no-units wrote units or ran systemctl %v", *calls)
	}
	if !strings.Contains(out.String(), "out of date") {
		t.Errorf("stale watch list not reported: %s", out.String())
	}
}

// TestExportZonesRefusesForeignDir: a zonelist/ the agent user owns (it
// owns the state directory around it) is never written to (D-42).
func TestExportZonesRefusesForeignDir(t *testing.T) {
	rootSeams(t, host.PanelNone)
	rootDirs(t, true)
	withUnits(t)
	buildZoneList = func(cfg config.Config) (*zonelist.List, error) {
		return zonelist.Build(&namedconf.Loader{ReadFile: os.ReadFile, Chroot: cfg.Chroot}, cfg.ZonesFile, cfg.Chroot, cfg.View), nil
	}
	_, conf := pleskTree(t)
	state := t.TempDir()
	os.Mkdir(zonelist.DirPath(state), 0o750)
	var out bytes.Buffer
	if code := realMain([]string{"export-zones", "--config", conf, "--state-dir", state}, &out, &out); code != 1 || !strings.Contains(out.String(), "not owned by root") {
		t.Fatalf("code %d: %s", code, out.String())
	}
	if _, err := os.Lstat(zonelist.Path(state)); err == nil {
		t.Fatal("list written into a directory root doesn't own")
	}
}

// TestZoneListUnitsAgree pins the zone list helper everywhere it is named
// (D-45): its unit may write only zonelist/, as root with CAP_DAC_READ_SEARCH
// alone and no network; the path unit and timer start it; the package ships
// them and makes the directory; the agent's and the write-back helper's
// units have it read-only; postinstall writes the list and enables the
// helper on an upgraded BIND server; removal disables it and drops its
// drop-ins.
func TestZoneListUnitsAgree(t *testing.T) {
	dir := config.StateDir + "/" + zonelist.Dir
	if zonelist.DirMode != 0o750 || zonelist.FileMode != 0o640 {
		t.Error("zone list modes")
	}
	svc := unitSettings(t, enrol.ZonesServiceUnit)
	for k, v := range map[string]string{
		"Type": "oneshot", "ExecStart": "/usr/bin/paneldns-agent export-zones --settle 2s --no-units",
		"User": "root", "Group": "paneldns-agent", "UMask": "0077",
		"CapabilityBoundingSet": "CAP_DAC_READ_SEARCH", "AmbientCapabilities": "",
		"NoNewPrivileges": "yes", "ProtectSystem": "strict", "ReadWritePaths": "-" + dir,
		"ProtectHome": "yes", "PrivateNetwork": "yes", "IPAddressDeny": "any", "StartLimitIntervalSec": "0",
	} {
		if len(svc[k]) != 1 || svc[k][0] != v {
			t.Errorf("zones unit: %s=%q, want %q", k, svc[k], v)
		}
	}
	if got := svc["RestrictAddressFamilies"]; !reflect.DeepEqual(got, []string{"AF_INET", "none"}) {
		t.Errorf("zones unit: RestrictAddressFamilies=%q, want AF_INET then none (D-38)", got)
	}
	if _, ok := svc["StateDirectory"]; ok {
		t.Error("zones unit: StateDirectory= set (it follows a link at the name, D-42)")
	}
	path := unitSettings(t, enrol.ZonesPathUnit)
	if !reflect.DeepEqual(path["PathChanged"], []string{config.DefaultPath}) || !reflect.DeepEqual(path["Unit"], []string{enrol.ZonesServiceUnit}) {
		t.Errorf("zones path unit %v", path)
	}
	timer := unitSettings(t, enrol.ZonesTimerUnit)
	if len(timer["OnUnitActiveSec"]) != 1 || !reflect.DeepEqual(timer["WantedBy"], []string{"timers.target"}) {
		t.Errorf("zones timer %v", timer)
	}
	agent := unitSettings(t, "paneldns-agent.service")
	if got := agent["ReadOnlyPaths"]; !reflect.DeepEqual(got, []string{"-" + config.StateDir + "/accounts", "-" + dir, "-" + config.StateDir + "/owners"}) {
		t.Errorf("agent unit: ReadOnlyPaths=%q", got)
	}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join("..", "..", name))
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(b), "\r\n", "\n")
	}
	gr := read(".goreleaser.yaml")
	if !strings.Contains(gr, "- dst: "+dir+"\n        type: dir\n        file_info: { mode: 0750, owner: root, group: paneldns-agent }\n") {
		t.Error(".goreleaser.yaml: no root:paneldns-agent 0750 directory entry for " + dir)
	}
	for _, u := range []string{enrol.ZonesPathUnit, enrol.ZonesServiceUnit, enrol.ZonesTimerUnit} {
		if !strings.Contains(gr, "dst: /usr/lib/systemd/system/"+u+"\n") || !strings.Contains(gr, "dst: "+u+"\n") {
			t.Errorf(".goreleaser.yaml doesn't ship %s in the packages and the tarball", u)
		}
	}
	post := read("packaging/scripts/postinstall.sh")
	for _, want := range []string{
		"/usr/bin/paneldns-agent export-zones --if-enrolled --no-units",
		"/usr/bin/paneldns-agent fix-acls --strip-only --no-units",
		"[ -f " + dir + "/" + zonelist.File + " ]",
		"systemctl enable " + enrol.ZonesPathUnit + " " + enrol.ZonesTimerUnit,
	} {
		if !strings.Contains(post, want) {
			t.Errorf("postinstall lacks %q", want)
		}
	}
	// The list is written before the agent restarts.
	if strings.Index(post, "export-zones") > strings.Index(post, "try-restart paneldns-agent.service") {
		t.Error("postinstall restarts the agent before writing the zone list")
	}
	if pre := read("packaging/scripts/preremove.sh"); !strings.Contains(pre, "disable --now "+enrol.ZonesPathUnit+" "+enrol.ZonesTimerUnit) {
		t.Error("preremove doesn't disable the zone list helper")
	}
	postrm := read("packaging/scripts/postremove.sh")
	for _, want := range []string{filepath.Dir(enrol.ZonesPathDropIn), filepath.Base(agentKeyConfDropIn)} {
		if !strings.Contains(postrm, filepath.ToSlash(want)) {
			t.Errorf("postremove doesn't remove %s", want)
		}
	}
}

// update-units (the package's upgrade step) writes the zone list helper's
// watch list and the agent's key-file drop-in from named.conf as root reads
// it.
func TestUpdateUnitsZoneDropIns(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("named.conf paths are Unix paths")
	}
	withUnits(t)
	buildZoneList = func(cfg config.Config) (*zonelist.List, error) {
		return zonelist.Build(&namedconf.Loader{ReadFile: os.ReadFile, Chroot: cfg.Chroot}, cfg.ZonesFile, cfg.Chroot, cfg.View), nil
	}
	root, conf := pleskTree(t)
	cfg, err := config.Load(conf)
	if err != nil {
		t.Fatal(err)
	}
	chroot := root + "/var/named/run-root"
	plan := &enrol.ACLPlan{Skipped: []string{chroot + "/etc/named.conf"}, KeyConfig: []string{chroot + "/etc/named.conf"}, Inaccessible: []string{chroot + "/etc/named.conf"}}
	var out bytes.Buffer
	if err := updateUnits(cfg, plan, &out, false); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(zonesPathDropIn); !strings.Contains(string(b), "PathChanged="+chroot+"/etc\n") {
		t.Errorf("zones path drop-in %q", b)
	}
	if b, _ := os.ReadFile(agentKeyConfDropIn); !strings.Contains(string(b), "InaccessiblePaths=-"+chroot+"/etc/named.conf\n") {
		t.Errorf("key drop-in %q", b)
	}
}

// D-48: a read of named.conf during which it changed (ISPConfig truncates
// named.conf.local and writes it again) is made again after the wait it
// asks for; one that never holds still keeps the list written last, and
// with no list yet nothing is written.
func TestExportZonesWaitsForNamedConf(t *testing.T) {
	rootSeams(t, host.PanelNone)
	rootDirs(t, false)
	withUnits(t)
	_, conf := pleskTree(t)
	cfg, err := config.Load(conf)
	if err != nil {
		t.Fatal(err)
	}
	good := zonelist.Build(&namedconf.Loader{ReadFile: os.ReadFile, Glob: filepath.Glob, Chroot: cfg.Chroot}, cfg.ZonesFile, cfg.Chroot, cfg.View)
	empty := &zonelist.List{Format: zonelist.Format, ZonesFile: cfg.ZonesFile, Chroot: cfg.Chroot, Directory: "/var", Zones: nil}
	unsettled := &zonelist.Unsettled{Path: "/etc/bind/named.conf.local", Wait: time.Second, During: true}
	calls := 0
	unsettledFor := 0
	buildZoneList = func(config.Config) (*zonelist.List, error) {
		calls++
		if calls <= unsettledFor {
			return empty, unsettled // the truncated moment: no zones
		}
		return good, nil
	}
	var slept time.Duration
	state := t.TempDir()
	var out bytes.Buffer
	run := func(n int) int {
		calls, unsettledFor, slept = 0, n, 0
		out.Reset()
		return runExportZones(cfg, state, -1, exportOptions{maxPasses: 1, noUnits: true, out: &out, sleep: func(d time.Duration) { slept += d }})
	}
	read := func() *zonelist.List {
		b, err := os.ReadFile(zonelist.Path(state))
		if err != nil {
			t.Fatal(err)
		}
		l, err := zonelist.Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}

	// Never still, no list yet: nothing written, an error.
	if code := run(1000); code != 1 || !strings.Contains(out.String(), "no zone list written yet") {
		t.Fatalf("code %d: %s", code, out.String())
	}
	if _, err := os.Lstat(zonelist.Path(state)); err == nil {
		t.Fatal("a list made from a changing named.conf was written")
	}
	if slept != defaultUnsettledWait {
		t.Fatalf("waited %s, want %s", slept, defaultUnsettledWait)
	}
	// Still after two retries: the full list, after the waits asked for.
	if code := run(2); code != 0 || calls != 3 || slept != 2*time.Second {
		t.Fatalf("code %d, calls %d, slept %s: %s", code, calls, slept, out.String())
	}
	if l := read(); len(l.Zones) != len(good.Zones) || len(l.Zones) == 0 {
		t.Fatalf("list %+v", l)
	}
	// Never still with a list written: it is kept as it was.
	before, _ := os.ReadFile(zonelist.Path(state))
	if code := run(1000); code != 0 || !strings.Contains(out.String(), "written last is kept") {
		t.Fatalf("code %d: %s", code, out.String())
	}
	if after, _ := os.ReadFile(zonelist.Path(state)); !bytes.Equal(before, after) {
		t.Fatalf("the list was replaced:\n%s", after)
	}
}
