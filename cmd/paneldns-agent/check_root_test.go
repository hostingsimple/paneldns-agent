package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/hostingsimple/paneldns-agent/internal/config"
	"github.com/hostingsimple/paneldns-agent/internal/enrol"
	"github.com/hostingsimple/paneldns-agent/internal/zonelist"
)

// stubCheckRoot replaces the root seams for one test.
func stubCheckRoot(t *testing.T, euid int, run func(stdout, stderr io.Writer, args []string) (int, error)) *[]string {
	t.Helper()
	oldEuid, oldRun, oldRepair, oldDetect := geteuid, checkAsAgent, repairState, detectForCheck
	t.Cleanup(func() { geteuid, checkAsAgent, repairState, detectForCheck = oldEuid, oldRun, oldRepair, oldDetect })
	// Before enrolment root runs enrol's detection; never this host's.
	detectForCheck = func() (enrol.Detected, error) { return enrol.Detected{}, errors.New("no detection in tests") }
	var repaired []string
	geteuid = func() int { return euid }
	checkAsAgent = run
	repairState = func(dir string, _ io.Writer) error {
		repaired = append(repaired, dir)
		return nil
	}
	return &repaired
}

// TestCheckAsRootRunsAsAgent: as root, --check repairs the state files and
// re-runs itself as the agent user with the same arguments, returning its
// exit status (t105, D-34).
func TestCheckAsRootRunsAsAgent(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "identity.json"), []byte("{}"), 0o600) // enrolled
	var gotArgs []string
	repaired := stubCheckRoot(t, 0, func(stdout, _ io.Writer, args []string) (int, error) {
		gotArgs = args
		io.WriteString(stdout, "child ran")
		return 3, nil
	})
	args := []string{"--config", "/etc/x.conf", "--state-dir", dir, "--json"}
	var out, errb bytes.Buffer
	code := realMain(append([]string{"--check"}, args...), &out, &errb)
	if code != 3 || out.String() != "child ran" {
		t.Fatalf("code %d, out %q, err %q", code, out.String(), errb.String())
	}
	if !reflect.DeepEqual(gotArgs, args) {
		t.Fatalf("child args %v, want %v", gotArgs, args)
	}
	if !reflect.DeepEqual(*repaired, []string{dir}) {
		t.Fatalf("repaired %v, want [%s]", *repaired, dir)
	}
}

// TestCheckAsRootWithoutAgentUser: with no agent user, --check warns and
// runs in-process (as before).
func TestCheckAsRootWithoutAgentUser(t *testing.T) {
	stubCheckRoot(t, 0, func(io.Writer, io.Writer, []string) (int, error) { return 0, errNoAgentUser })
	var out, errb bytes.Buffer
	code := realMain([]string{"--check", "--config", filepath.Join(t.TempDir(), "missing.conf")}, &out, &errb)
	if code != 1 || !strings.Contains(out.String(), "FAIL") || !strings.Contains(errb.String(), "runs as root") {
		t.Fatalf("code %d, out %q, err %q", code, out.String(), errb.String())
	}
}

// TestCheckAsRootChildError: a child that can't start is an error, never
// a silent root run.
func TestCheckAsRootChildError(t *testing.T) {
	stubCheckRoot(t, 0, func(io.Writer, io.Writer, []string) (int, error) { return 0, errors.New("exec failed") })
	var out, errb bytes.Buffer
	code := realMain([]string{"--check", "--config", filepath.Join(t.TempDir(), "missing.conf")}, &out, &errb)
	if code != 1 || out.Len() != 0 || !strings.Contains(errb.String(), "exec failed") {
		t.Fatalf("code %d, out %q, err %q", code, out.String(), errb.String())
	}
}

// TestCheckNotRootRunsInProcess: an unprivileged --check (the service user,
// or enrol's self-check) never re-runs itself.
func TestCheckNotRootRunsInProcess(t *testing.T) {
	called := false
	repaired := stubCheckRoot(t, 1000, func(io.Writer, io.Writer, []string) (int, error) {
		called = true
		return 0, nil
	})
	var out bytes.Buffer
	code := realMain([]string{"--check", "--config", filepath.Join(t.TempDir(), "missing.conf")}, &out, &out)
	if code != 1 || called || len(*repaired) != 0 {
		t.Fatalf("code %d, called %v, repaired %v", code, called, *repaired)
	}
}

// Before enrolment, --check as root runs enrol's detection and hands what
// it found to the check run as the agent user, which shows the panel and
// checks the values enrol would write instead of the shipped template's:
// no /etc/userdomains on a server without cPanel, the detected named.conf.
func TestCheckBeforeEnrolUsesDetection(t *testing.T) {
	var gotArgs []string
	stubCheckRoot(t, 0, func(_, _ io.Writer, args []string) (int, error) {
		gotArgs = args
		return 0, nil
	})
	oldBuild, oldPanel := buildZoneList, panelName
	t.Cleanup(func() { buildZoneList, panelName = oldBuild, oldPanel })
	panelName = func() string { return "ispconfig" }
	detectForCheck = func() (enrol.Detected, error) {
		return enrol.Detected{ZoneSource: config.SourceBIND, ZonesFile: "/etc/bind/named.conf",
			Notes: []string{`no owner file for panel "ispconfig"; zones are sent without an owner`}}, nil
	}
	var builtFor string
	buildZoneList = func(cfg config.Config) (*zonelist.List, error) {
		builtFor = cfg.ZonesFile
		return &zonelist.List{Format: zonelist.Format, ZonesFile: cfg.ZonesFile, Zones: []zonelist.Zone{{Name: "ispclab1.test"}, {Name: "b.test"}}}, nil
	}
	dir := t.TempDir()
	conf := filepath.Join(dir, "paneldns-agent.conf")
	template, err := os.ReadFile(filepath.Join("..", "..", "packaging", "paneldns-agent.conf"))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(conf, template, 0o640)
	state := filepath.Join(dir, "state")
	os.Mkdir(state, 0o700)
	var out, errb bytes.Buffer
	if code := realMain([]string{"--check", "--config", conf, "--state-dir", state}, &out, &errb); code != 0 {
		t.Fatalf("code %d: %s", code, errb.String())
	}
	if len(gotArgs) != 6 || gotArgs[4] != "--pre-enrol" || builtFor != "/etc/bind/named.conf" {
		t.Fatalf("child args %v, zone list read for %q", gotArgs, builtFor)
	}
	pre, err := decodePreEnrol(gotArgs[5])
	if err != nil {
		t.Fatal(err)
	}
	if pre.Panel != "ispconfig" || pre.Values["ZONES_FILE"] != "/etc/bind/named.conf" || pre.Values["OWNERS_FILE"] != "" || pre.Zones != 2 {
		t.Fatalf("pre-enrol %+v", pre)
	}

	// The check run as the agent user (here, in process).
	geteuid = func() int { return 1000 }
	out.Reset()
	realMain(append([]string{"--check"}, gotArgs...), &out, &errb)
	text := out.String()
	for _, want := range []string{"detected panel: ispconfig", "ZONES_FILE=/etc/bind/named.conf", "/etc/bind/named.conf read as root: 2 primary zones", "no OWNERS_FILE set", "not enrolled yet"} {
		if !strings.Contains(text, want) {
			t.Errorf("report lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "/etc/userdomains") || strings.Contains(text, "/etc/named.conf:") {
		t.Errorf("report checks the template's values:\n%s", text)
	}

	// Enrolled: no detection, the config as it is.
	os.WriteFile(filepath.Join(state, "identity.json"), []byte("{}"), 0o600)
	geteuid = func() int { return 0 }
	gotArgs = nil
	realMain([]string{"--check", "--config", conf, "--state-dir", state}, &out, &errb)
	if len(gotArgs) != 4 {
		t.Fatalf("child args after enrolment %v", gotArgs)
	}
}

// export-zones run by hand before enrolment with the template's ZONES_FILE,
// which this server doesn't have, names the named.conf enrol detects (and
// writes the list saying named.conf can't be read, as always); the helper's
// unit (--no-units) doesn't run the detection.
func TestExportZonesBeforeEnrolNamesDetectedFile(t *testing.T) {
	rootSeams(t, "ispconfig")
	rootDirs(t, false)
	withUnits(t)
	oldDetect := detectForCheck
	t.Cleanup(func() { detectForCheck = oldDetect })
	detectForCheck = func() (enrol.Detected, error) {
		return enrol.Detected{ZoneSource: config.SourceBIND, ZonesFile: "/etc/bind/named.conf"}, nil
	}
	dir := t.TempDir()
	conf := filepath.Join(dir, "paneldns-agent.conf")
	const missing = "/nonexistent/paneldns-agent-test/named.conf"
	os.WriteFile(conf, []byte("PANELDNS_URL=https://app.example.com\nZONES_FILE="+missing+"\n"), 0o640)
	var out bytes.Buffer
	code := realMain([]string{"export-zones", "--config", conf, "--state-dir", t.TempDir()}, &out, &out)
	if code != 1 || !strings.Contains(out.String(), "named reads /etc/bind/named.conf here") || !strings.Contains(out.String(), "set ZONES_FILE=/etc/bind/named.conf in "+conf) {
		t.Fatalf("code %d: %s", code, out.String())
	}
	detected := false
	detectForCheck = func() (enrol.Detected, error) { detected = true; return enrol.Detected{}, errors.New("not here") }
	out.Reset()
	if code := realMain([]string{"export-zones", "--no-units", "--config", conf, "--state-dir", t.TempDir()}, &out, &out); code != 1 || detected {
		t.Fatalf("the unit's run: code %d, detection ran %v: %s", code, detected, out.String())
	}
}
