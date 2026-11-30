package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/accounts"
	"github.com/hostingsimple/paneldns-agent/internal/config"
	"github.com/hostingsimple/paneldns-agent/internal/host"
	"github.com/hostingsimple/paneldns-agent/internal/protocol"
	"github.com/hostingsimple/paneldns-agent/internal/writeback"
	"github.com/hostingsimple/paneldns-agent/internal/zonefile"
)

func rootSeams(t *testing.T, panel string) {
	t.Helper()
	oldEUID, oldPanel, oldIDs, oldRun, oldRead := geteuid, panelName, lookupAgentIDs, runWHMAPI1, helperZoneReader
	t.Cleanup(func() {
		geteuid, panelName, lookupAgentIDs, runWHMAPI1, helperZoneReader = oldEUID, oldPanel, oldIDs, oldRun, oldRead
	})
	// The helper reads zones as the agent user through systemd-run (D-44);
	// the tests read in process, as read-zone itself does.
	helperZoneReader = func(cfg config.Config, _ string) func(context.Context, string) (*zonefile.Canonical, error) {
		// The agent reads the zone list root writes (D-45); a named.conf
		// root can't read gives a list that says so, as export-zones writes.
		dir := t.TempDir()
		writeZoneListAny(t, dir, cfg)
		src, err := newSource(cfg, dir)
		if err != nil {
			t.Fatal(err)
		}
		return zoneReader(src)
	}
	geteuid = func() int { return 0 }
	panelName = func() string { return panel }
	lookupAgentIDs = func() (int, int, error) { return -1, -1, nil }
}

// rootDirs makes export-accounts take the test user's files for root's
// (rootUID), or, with foreign, for another user's. The export is written by
// descriptor (D-42), which only Linux has.
func rootDirs(t *testing.T, foreign bool) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("export-accounts runs on Linux only")
	}
	old := rootUID
	rootUID = os.Getuid()
	if foreign {
		rootUID++
	}
	t.Cleanup(func() { rootUID = old })
}

// TestExportAccounts: only with ACCOUNT_EMAILS=yes, only the address, to
// accounts/account-emails.json (D-41), never the 0.1.9 path; off removes
// the export (D-37).
func TestExportAccounts(t *testing.T) {
	rootSeams(t, host.PanelCPanel)
	rootDirs(t, false)
	dir := t.TempDir()
	users := t.TempDir()
	old := accounts.CPanelUsersDir
	accounts.CPanelUsersDir = users
	t.Cleanup(func() { accounts.CPanelUsersDir = old })
	os.WriteFile(filepath.Join(users, "alice"), []byte("PLAN=gold\nCONTACTEMAIL=alice@example.com\n"), 0o600)
	conf := filepath.Join(dir, "paneldns-agent.conf")

	os.WriteFile(conf, []byte("PANELDNS_URL=https://app.example.com\nACCOUNT_EMAILS=yes\n"), 0o640)
	var out bytes.Buffer
	if code := realMain([]string{"export-accounts", "--config", conf, "--state-dir", dir}, &out, &out); code != 0 {
		t.Fatalf("code %d: %s", code, out.String())
	}
	b, _ := os.ReadFile(filepath.Join(dir, "accounts", "account-emails.json"))
	if strings.TrimSpace(string(b)) != `{"alice":"alice@example.com"}` {
		t.Fatalf("export %s", b)
	}
	if _, err := os.Lstat(filepath.Join(dir, accounts.LegacyFile)); err == nil {
		t.Fatal("export written to the 0.1.9 path in the state directory")
	}

	os.WriteFile(conf, []byte("PANELDNS_URL=https://app.example.com\n"), 0o640)
	if code := realMain([]string{"export-accounts", "--config", conf, "--state-dir", dir}, &out, &out); code != 0 {
		t.Fatalf("off: code %d", code)
	}
	if _, err := os.Stat(accounts.Path(dir)); err == nil {
		t.Fatal("export kept with ACCOUNT_EMAILS off")
	}

	geteuid = func() int { return 1000 }
	if code := realMain([]string{"export-accounts", "--config", conf, "--state-dir", dir}, &out, &out); code != 1 {
		t.Fatalf("non-root: code %d", code)
	}
}

// TestExportAccountsRefusesForeignDir: an accounts/ the agent user owns (it
// owns the state directory around it) is never written to (D-41).
func TestExportAccountsRefusesForeignDir(t *testing.T) {
	rootSeams(t, host.PanelNone)
	rootDirs(t, true)
	dir := t.TempDir()
	os.Mkdir(accounts.DirPath(dir), 0o750)
	conf := filepath.Join(dir, "paneldns-agent.conf")
	os.WriteFile(conf, []byte("PANELDNS_URL=https://app.example.com\nACCOUNT_EMAILS=yes\n"), 0o640)
	var out bytes.Buffer
	if code := realMain([]string{"export-accounts", "--config", conf, "--state-dir", dir}, &out, &out); code != 1 {
		t.Fatalf("code %d: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "not owned by root") {
		t.Errorf("message: %s", out.String())
	}
	if _, err := os.Lstat(accounts.Path(dir)); err == nil {
		t.Fatal("export written into a directory root doesn't own")
	}
}

// TestAccountsDirAgrees pins the accounts directory everywhere it is named
// (D-41, D-42): the helper's unit may write only there, the package makes it
// root:paneldns-agent 0750 (not systemd), the agent's unit has it read-only,
// and postinstall makes it and removes a 0.1.9 export.
func TestAccountsDirAgrees(t *testing.T) {
	dir := config.StateDir + "/" + accounts.Dir
	acc := unitSettings(t, "paneldns-agent-accounts.service")
	for k, v := range map[string]string{
		"ReadWritePaths": "-" + dir,
		"User":           "root", "Group": "paneldns-agent", "UMask": "0077",
	} {
		if len(acc[k]) != 1 || acc[k][0] != v {
			t.Errorf("accounts unit: %s=%q, want %q", k, acc[k], v)
		}
	}
	// D-42: not StateDirectory=, which follows a link at the name.
	if _, ok := acc["StateDirectory"]; ok {
		t.Error("accounts unit: StateDirectory= set")
	}
	agent := unitSettings(t, "paneldns-agent.service")
	if got := agent["ReadOnlyPaths"]; len(got) != 3 || got[0] != "-"+dir {
		t.Errorf("agent unit: ReadOnlyPaths=%q, want -%s, the zone list's and the owner export's", got, dir)
	}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join("..", "..", name))
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(b), "\r\n", "\n")
	}
	if !strings.Contains(read(".goreleaser.yaml"), "- dst: "+dir+"\n        type: dir\n        file_info: { mode: 0750, owner: root, group: paneldns-agent }\n") {
		t.Error(".goreleaser.yaml: no root:paneldns-agent 0750 directory entry for " + dir)
	}
	post := read("packaging/scripts/postinstall.sh")
	// Made by the binary (D-42), never by install -d, which follows a link.
	if !strings.Contains(post, "\n/usr/bin/paneldns-agent prepare-state >/dev/null\n") {
		t.Error("postinstall doesn't make " + dir + " with prepare-state")
	}
	if strings.Contains(post, "install -d -m 0750 -o root -g paneldns-agent "+dir) {
		t.Error("postinstall makes " + dir + " with install -d")
	}
	if config.StateDir+"/"+accounts.Dir != dir || accounts.DirMode != 0o750 {
		t.Error("prepare-state makes another directory or mode")
	}
	if !strings.Contains(post, "\nrm -f "+config.StateDir+"/"+accounts.LegacyFile+" ") {
		t.Error("postinstall doesn't remove the 0.1.9 export")
	}
}

// TestApplyWritebacksRefusesWhenOff: with WRITEBACK off a spooled edit is
// never made, never read and never answered: it is removed, so the path
// unit doesn't fire again, and no result is written (D-36, D-42).
func TestApplyWritebacksRefusesWhenOff(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the root helper runs on Linux only")
	}
	rootSeams(t, host.PanelCPanel)
	rootDirs(t, false)
	lookupAgentIDs = func() (int, int, error) { return os.Getuid(), os.Getgid(), nil }
	called := false
	runWHMAPI1 = func(context.Context, []string) ([]byte, error) { called = true; return nil, nil }
	dir := t.TempDir()
	conf := filepath.Join(dir, "paneldns-agent.conf")
	os.WriteFile(conf, []byte("PANELDNS_URL=https://app.example.com\nZONES_FILE=/nonexistent/named.conf\n"), 0o640)
	w := protocol.Writeback{ID: 5, Nonce: "0123456789abcdef0123456789abcdef", Zone: "mapped.example", Owner: "alice", Action: "create",
		Name: "x", Type: "A", New: &protocol.WritebackRecord{Name: "x", Type: "A", Content: "192.0.2.1", TTL: 300}, ExpiresAt: time.Now().Add(time.Hour).Unix()}
	writeback.SpoolApplier{StateDir: dir}.Apply(context.Background(), w)

	var out bytes.Buffer
	if code := realMain([]string{"apply-writebacks", "--config", conf, "--state-dir", dir, "--helper-state-dir", filepath.Join(dir, "helper")}, &out, &out); code != 0 {
		t.Fatalf("code %d: %s", code, out.String())
	}
	if called {
		t.Fatal("whmapi1 ran with WRITEBACK off")
	}
	if !strings.Contains(out.String(), "WRITEBACK is off") || !strings.Contains(out.String(), "1 spooled edits removed unread") {
		t.Errorf("output: %s", out.String())
	}
	if _, err := os.Stat(filepath.Join(dir, writeback.OutboxDir)); err == nil {
		t.Fatal("a result was written with WRITEBACK off")
	}
	if _, err := os.Stat(filepath.Join(dir, writeback.InboxDir, "5.json")); err == nil {
		t.Fatal("spooled edit kept")
	}
}

// TestApplyWritebacksOn: with WRITEBACK on, the helper reads the agent's
// edit, checks it again and leaves the result in the outbox for the agent.
func TestApplyWritebacksOn(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the root helper runs on Linux only")
	}
	rootSeams(t, host.PanelCPanel)
	rootDirs(t, false)
	lookupAgentIDs = func() (int, int, error) { return os.Getuid(), os.Getgid(), nil }
	called := false
	runWHMAPI1 = func(context.Context, []string) ([]byte, error) { called = true; return nil, nil }
	dir := t.TempDir()
	conf := filepath.Join(dir, "paneldns-agent.conf")
	os.WriteFile(conf, []byte("PANELDNS_URL=https://app.example.com\nZONES_FILE=/nonexistent/named.conf\nWRITEBACK=yes\n"), 0o640)
	w := protocol.Writeback{ID: 6, Nonce: "0123456789abcdef0123456789abcdef", Zone: "mapped.example", Owner: "alice", Action: "create",
		Name: "x", Type: "A", New: &protocol.WritebackRecord{Name: "x", Type: "A", Content: "192.0.2.1", TTL: 300}, ExpiresAt: time.Now().Add(time.Hour).Unix()}
	writeback.SpoolApplier{StateDir: dir}.Apply(context.Background(), w)

	var out bytes.Buffer
	if code := realMain([]string{"apply-writebacks", "--config", conf, "--state-dir", dir, "--helper-state-dir", filepath.Join(dir, "helper")}, &out, &out); code != 0 {
		t.Fatalf("code %d: %s", code, out.String())
	}
	if called {
		t.Fatal("whmapi1 ran for an edit no owner file confirms")
	}
	b, err := os.ReadFile(filepath.Join(dir, writeback.OutboxDir, "6.json"))
	var res protocol.WritebackResult
	if err != nil || json.Unmarshal(b, &res) != nil || res.Status != protocol.WritebackFailed || res.Code != writeback.CodeNotOwner || res.Nonce != w.Nonce {
		t.Fatalf("result %s %v (%s)", b, err, out.String())
	}
	if _, err := os.Stat(filepath.Join(dir, writeback.InboxDir, "6.json")); err == nil {
		t.Fatal("spooled edit kept")
	}
}

// TestApplyWritebacksRootRecord (review L-2): the root helper keeps its own
// record of the ids it made, so an edit the agent spools again (its own
// record is the agent's to rewrite) is answered "replayed" and whmapi1 runs
// once; and the unit gives that record a root-only StateDirectory=.
func TestApplyWritebacksRootRecord(t *testing.T) {
	rootSeams(t, host.PanelCPanel)
	rootDirs(t, false)
	lookupAgentIDs = func() (int, int, error) { return os.Getuid(), os.Getgid(), nil }
	calls := 0
	runWHMAPI1 = func(_ context.Context, argv []string) ([]byte, error) {
		calls++
		return []byte(`{"metadata":{"result":1}}`), nil
	}
	dir := t.TempDir()
	zones := filepath.ToSlash(filepath.Join(dir, "zones"))
	os.Mkdir(zones, 0o755)
	os.WriteFile(zones+"/mapped.example.db", []byte("$TTL 300\n@ IN SOA ns1.mapped.example. h.mapped.example. 1 3600 600 86400 300\n@ IN NS ns1.mapped.example.\n@ IN A 192.0.2.10\n"), 0o644)
	os.WriteFile(zones+"/named.conf", []byte(`options { directory "`+zones+`"; };
zone "mapped.example" { type master; file "`+zones+`/mapped.example.db"; };
`), 0o644)
	os.WriteFile(zones+"/userdomains", []byte("mapped.example: alice\n"), 0o644)
	conf := filepath.Join(dir, "paneldns-agent.conf")
	os.WriteFile(conf, []byte("PANELDNS_URL=https://app.example.com\nZONES_FILE="+zones+"/named.conf\nOWNERS_FILE="+zones+"/userdomains\nWRITEBACK=yes\n"), 0o640)
	w := protocol.Writeback{ID: 8, Nonce: "0123456789abcdef0123456789abcdef", Zone: "mapped.example", Owner: "alice", Action: "create",
		Name: "x", Type: "A", New: &protocol.WritebackRecord{Name: "x", Type: "A", Content: "192.0.2.1", TTL: 300},
		RRSetHash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", ExpiresAt: time.Now().Add(time.Hour).Unix()}
	helper := filepath.Join(dir, "helper")
	run := func() protocol.WritebackResult {
		t.Helper()
		writeback.SpoolApplier{StateDir: dir}.Apply(context.Background(), w)
		var out bytes.Buffer
		if code := realMain([]string{"apply-writebacks", "--config", conf, "--state-dir", dir, "--helper-state-dir", helper}, &out, &out); code != 0 {
			t.Fatalf("code %d: %s", code, out.String())
		}
		b, err := os.ReadFile(filepath.Join(dir, writeback.OutboxDir, "8.json"))
		var res protocol.WritebackResult
		if err != nil || json.Unmarshal(b, &res) != nil {
			t.Fatalf("result %s %v (%s)", b, err, out.String())
		}
		os.Remove(filepath.Join(dir, writeback.OutboxDir, "8.json"))
		return res
	}
	if res := run(); res.Status != protocol.WritebackApplied || calls != 1 {
		t.Fatalf("first: %+v, whmapi1 ran %d times", res, calls)
	}
	if res := run(); res.Status != protocol.WritebackFailed || res.Code != writeback.CodeReplayed || calls != 1 {
		t.Fatalf("spooled again: %+v, whmapi1 ran %d times", res, calls)
	}
	wb := unitSettings(t, "paneldns-agent-writeback.service")
	if got := wb["StateDirectory"]; len(got) != 1 || got[0] != filepath.Base(writeback.HelperStateDir) {
		t.Errorf("writeback unit: StateDirectory=%q, want %s", got, filepath.Base(writeback.HelperStateDir))
	}
	if got := wb["StateDirectoryMode"]; len(got) != 1 || got[0] != "0700" {
		t.Errorf("writeback unit: StateDirectoryMode=%q, want 0700", got)
	}
}

// TestRootHelperUnitsOnSystemd239 pins what the two root helpers' units need
// on RHEL 8's systemd 239 (D-38): the accounts helper gets the ACL
// watcher's AF_INET-then-none pair, because 239 ignores
// RestrictAddressFamilies=none and would leave AF_UNIX (systemd's private
// socket) open to a root service; it keeps no network at all. The
// write-back helper's whmapi1 talks to cPanel's services on this server
// only, so its unit allows nothing but localhost (D-36, D-39).
func TestRootHelperUnitsOnSystemd239(t *testing.T) {
	acc := unitSettings(t, "paneldns-agent-accounts.service")
	if got := acc["RestrictAddressFamilies"]; !reflect.DeepEqual(got, []string{"AF_INET", "none"}) {
		t.Errorf("accounts: RestrictAddressFamilies=%q, want AF_INET then none", got)
	}
	for k, v := range map[string]string{
		"User": "root", "ExecStart": "/usr/bin/paneldns-agent export-accounts",
		"CapabilityBoundingSet": "CAP_DAC_READ_SEARCH", "AmbientCapabilities": "",
		"NoNewPrivileges": "yes", "ProtectSystem": "strict", "PrivateNetwork": "yes", "IPAddressDeny": "any",
	} {
		if len(acc[k]) != 1 || acc[k][0] != v {
			t.Errorf("accounts: %s=%q, want %q", k, acc[k], v)
		}
	}
	wb := unitSettings(t, "paneldns-agent-writeback.service")
	for k, v := range map[string]string{
		"User": "root", "ExecStart": "/usr/bin/paneldns-agent apply-writebacks", "NoNewPrivileges": "yes",
		"IPAddressDeny": "any", "IPAddressAllow": "localhost",
		// D-42's measurement on cPanel & WHM 11.138: whmapi1 hands the edit to
		// dnsadmin over its socket and writes nothing it needs, so the file
		// system is read-only but for the spool, and the helper keeps only
		// what taking the agent's spool and leaving its results needs.
		"ProtectSystem": "strict", "ReadWritePaths": "/var/lib/paneldns-agent",
		"CapabilityBoundingSet": "CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_CHOWN", "AmbientCapabilities": "",
		"PrivateTmp": "yes", "PrivateDevices": "yes", "ProtectHome": "yes",
		"RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6", "SystemCallFilter": "@system-service",
		"RestrictSUIDSGID": "yes", "RestrictNamespaces": "yes", "MemoryDenyWriteExecute": "yes",
	} {
		if len(wb[k]) != 1 || wb[k][0] != v {
			t.Errorf("writeback: %s=%q, want %q", k, wb[k], v)
		}
	}
	// The root helpers' directories (D-41, D-45, D-47) are not this helper's.
	if got := wb["ReadOnlyPaths"]; !reflect.DeepEqual(got, []string{"-/var/lib/paneldns-agent/accounts", "-/var/lib/paneldns-agent/zonelist", "-/var/lib/paneldns-agent/owners"}) {
		t.Errorf("writeback: ReadOnlyPaths=%q", got)
	}
	// No unit of the package may rely on "none" alone.
	ents, err := os.ReadDir(filepath.Join("..", "..", "packaging", "systemd"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".service") {
			continue
		}
		raf := unitSettings(t, e.Name())["RestrictAddressFamilies"]
		if len(raf) > 0 && raf[0] == "none" {
			t.Errorf("%s: RestrictAddressFamilies=none first, which systemd 239 ignores (D-38)", e.Name())
		}
	}
}
