package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hostingsimple/paneldns-agent/internal/config"
	"github.com/hostingsimple/paneldns-agent/internal/host"
	"github.com/hostingsimple/paneldns-agent/internal/owners"
	"github.com/hostingsimple/paneldns-agent/internal/writeback"
)

func ownersSeams(t *testing.T, answer string, err error) *int {
	t.Helper()
	old := queryCyberPanel
	t.Cleanup(func() { queryCyberPanel = old })
	calls := 0
	queryCyberPanel = func(context.Context) ([]byte, error) { calls++; return []byte(answer), err }
	return &calls
}

// D-47: on CyberPanel, export-owners writes the database's domain -> owner
// map as an owner file the agent reads; elsewhere it removes the export
// without asking any database; non-root is refused.
func TestExportOwners(t *testing.T) {
	rootSeams(t, host.PanelCyberPanel)
	rootDirs(t, false)
	calls := ownersSeams(t, "Z\texample.net\tadmin\nW\texample.net\tpdnslabowner\nZ\texample.org\tpdnslabowner\n", nil)
	dir := t.TempDir()
	conf := filepath.Join(dir, "paneldns-agent.conf")
	os.WriteFile(conf, []byte("PANELDNS_URL=https://app.example.com\nZONE_SOURCE=powerdns-api\n"), 0o640)
	var out bytes.Buffer
	if code := realMain([]string{"export-owners", "--config", conf, "--state-dir", dir}, &out, &out); code != 0 {
		t.Fatalf("code %d: %s", code, out.String())
	}
	f := &owners.File{Path: owners.ExportPath(dir)}
	if err := f.Reload(); err != nil {
		t.Fatal(err)
	}
	if u, _ := f.Owner("example.net"); u != "pdnslabowner" {
		t.Fatalf("example.net owner %q; output %s", u, out.String())
	}
	if !strings.Contains(out.String(), "2 domains with an owner") {
		t.Errorf("output %s", out.String())
	}

	// The database can't be read: an error, and the last export stays.
	*calls = 0
	queryCyberPanel = func(context.Context) ([]byte, error) { *calls++; return nil, errors.New("access denied") }
	if code := realMain([]string{"export-owners", "--config", conf, "--state-dir", dir}, &out, &out); code != 1 {
		t.Fatalf("query failed: code %d", code)
	}
	if _, err := os.Stat(owners.ExportPath(dir)); err != nil {
		t.Fatal("the last export was removed after a failed read")
	}

	// Another panel: the export is removed and no database is asked.
	*calls = 0
	panelName = func() string { return host.PanelCPanel }
	if code := realMain([]string{"export-owners", "--config", conf, "--state-dir", dir}, &out, &out); code != 0 || *calls != 0 {
		t.Fatalf("cPanel: code %d, %d queries", code, *calls)
	}
	if _, err := os.Stat(owners.ExportPath(dir)); err == nil {
		t.Fatal("export kept on another panel")
	}

	geteuid = func() int { return 1000 }
	if code := realMain([]string{"export-owners", "--config", conf, "--state-dir", dir}, &out, &out); code != 1 {
		t.Fatalf("non-root: code %d", code)
	}
}

// The owners unit, timer and directory agree with the code and the package
// (D-47, as D-41 and D-45).
func TestOwnersUnitsAgree(t *testing.T) {
	dir := config.StateDir + "/" + owners.ExportDir
	svc := unitSettings(t, "paneldns-agent-owners.service")
	for k, v := range map[string]string{
		"ExecStart": "/usr/bin/paneldns-agent export-owners", "ReadWritePaths": "-" + dir,
		"User": "root", "Group": "paneldns-agent", "UMask": "0077", "ProtectHome": "read-only",
		"RestrictAddressFamilies": "AF_UNIX", "PrivateNetwork": "yes", "CapabilityBoundingSet": "CAP_DAC_READ_SEARCH",
	} {
		if len(svc[k]) != 1 || svc[k][0] != v {
			t.Errorf("owners unit: %s=%q, want %q", k, svc[k], v)
		}
	}
	if _, ok := svc["StateDirectory"]; ok {
		t.Error("owners unit: StateDirectory= set (it follows a link at the name, D-42)")
	}
	timer := unitSettings(t, ownersTimerUnit)
	if len(timer["OnUnitActiveSec"]) != 1 || len(timer["WantedBy"]) != 1 || timer["WantedBy"][0] != "timers.target" {
		t.Errorf("owners timer %v", timer)
	}
	if owners.CyberPanelExport != dir+"/"+owners.ExportFile || owners.ExportDirMode != 0o750 || owners.ExportFileMode != 0o640 {
		t.Error("the export's path or modes differ from the units'")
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
	for _, u := range []string{"paneldns-agent-owners.service", ownersTimerUnit} {
		if !strings.Contains(gr, "dst: /usr/lib/systemd/system/"+u+"\n") || !strings.Contains(gr, "dst: "+u+"\n") {
			t.Errorf(".goreleaser.yaml doesn't ship %s", u)
		}
	}
	if pre := read("packaging/scripts/preremove.sh"); !strings.Contains(pre, "disable --now "+ownersTimerUnit) {
		t.Error("preremove doesn't disable the owners timer")
	}
}

// D-47: portal edits on CyberPanel go through the PowerDNS API it reads
// zones from; a PowerDNS server without a panel has no owners to check an
// edit against and answers unsupported, as other panels without an owner
// source do.
func TestWritebackApplierByPanel(t *testing.T) {
	old := panelName
	t.Cleanup(func() { panelName = old })
	cfg := config.Defaults()
	cfg.ZoneSource = config.SourcePowerDNSAPI
	src, err := newSource(cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a := &agent{cfg: cfg, src: src, stateDir: t.TempDir()}
	for panel, want := range map[string]string{
		host.PanelCyberPanel: "writeback.PowerDNSApplier", host.PanelNone: "writeback.Unsupported",
		host.PanelHestia: "writeback.Unsupported", host.PanelCPanel: "writeback.SpoolApplier",
	} {
		panelName = func() string { return panel }
		got := a.writebackApplier()
		var name string
		switch got.(type) {
		case writeback.PowerDNSApplier:
			name = "writeback.PowerDNSApplier"
		case writeback.Unsupported:
			name = "writeback.Unsupported"
		case writeback.SpoolApplier:
			name = "writeback.SpoolApplier"
		}
		if name != want {
			t.Errorf("%s: %T, want %s", panel, got, want)
		}
	}
}
