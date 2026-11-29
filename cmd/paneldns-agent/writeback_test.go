package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/accounts"
	"github.com/hostingsimple/paneldns-agent/internal/host"
	"github.com/hostingsimple/paneldns-agent/internal/protocol"
	"github.com/hostingsimple/paneldns-agent/internal/writeback"
)

func rootSeams(t *testing.T, panel string) {
	t.Helper()
	oldEUID, oldPanel, oldIDs, oldRun := geteuid, panelName, lookupAgentIDs, runWHMAPI1
	t.Cleanup(func() { geteuid, panelName, lookupAgentIDs, runWHMAPI1 = oldEUID, oldPanel, oldIDs, oldRun })
	geteuid = func() int { return 0 }
	panelName = func() string { return panel }
	lookupAgentIDs = func() (int, int, error) { return -1, -1, nil }
}

// TestExportAccounts: only with ACCOUNT_EMAILS=yes, only the address; off
// removes the export (D-37).
func TestExportAccounts(t *testing.T) {
	rootSeams(t, host.PanelCPanel)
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
	b, _ := os.ReadFile(filepath.Join(dir, accounts.File))
	if strings.TrimSpace(string(b)) != `{"alice":"alice@example.com"}` {
		t.Fatalf("export %s", b)
	}

	os.WriteFile(conf, []byte("PANELDNS_URL=https://app.example.com\n"), 0o640)
	if code := realMain([]string{"export-accounts", "--config", conf, "--state-dir", dir}, &out, &out); code != 0 {
		t.Fatalf("off: code %d", code)
	}
	if _, err := os.Stat(filepath.Join(dir, accounts.File)); err == nil {
		t.Fatal("export kept with ACCOUNT_EMAILS off")
	}

	geteuid = func() int { return 1000 }
	if code := realMain([]string{"export-accounts", "--config", conf, "--state-dir", dir}, &out, &out); code != 1 {
		t.Fatalf("non-root: code %d", code)
	}
}

// TestApplyWritebacksRefusesWhenOff: a spooled edit is never made with
// WRITEBACK off, and its result says why (D-36).
func TestApplyWritebacksRefusesWhenOff(t *testing.T) {
	rootSeams(t, host.PanelCPanel)
	called := false
	runWHMAPI1 = func(context.Context, []string) ([]byte, error) { called = true; return nil, nil }
	dir := t.TempDir()
	conf := filepath.Join(dir, "paneldns-agent.conf")
	os.WriteFile(conf, []byte("PANELDNS_URL=https://app.example.com\nZONES_FILE=/nonexistent/named.conf\n"), 0o640)
	w := protocol.Writeback{ID: 5, Nonce: "0123456789abcdef0123456789abcdef", Zone: "mapped.example", Owner: "alice", Action: "create",
		Name: "x", Type: "A", New: &protocol.WritebackRecord{Name: "x", Type: "A", Content: "192.0.2.1", TTL: 300}, ExpiresAt: time.Now().Add(time.Hour).Unix()}
	writeback.SpoolApplier{StateDir: dir}.Apply(context.Background(), w)
	oldUID := fileUIDFunc
	fileUIDFunc = func(fs.FileInfo) int { return -1 }
	t.Cleanup(func() { fileUIDFunc = oldUID })

	var out bytes.Buffer
	if code := realMain([]string{"apply-writebacks", "--config", conf, "--state-dir", dir}, &out, &out); code != 0 {
		t.Fatalf("code %d: %s", code, out.String())
	}
	if called {
		t.Fatal("whmapi1 ran with WRITEBACK off")
	}
	b, err := os.ReadFile(filepath.Join(dir, writeback.OutboxDir, "5.json"))
	var res protocol.WritebackResult
	if err != nil || json.Unmarshal(b, &res) != nil || res.Status != protocol.WritebackFailed || res.Code != writeback.CodeUnsupported {
		t.Fatalf("result %s %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(dir, writeback.InboxDir, "5.json")); err == nil {
		t.Fatal("spooled edit kept")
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
		"CapabilityBoundingSet": "CAP_DAC_READ_SEARCH CAP_CHOWN", "AmbientCapabilities": "",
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
	} {
		if len(wb[k]) != 1 || wb[k][0] != v {
			t.Errorf("writeback: %s=%q, want %q", k, wb[k], v)
		}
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
