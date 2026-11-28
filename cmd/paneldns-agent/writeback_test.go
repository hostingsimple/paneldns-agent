package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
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
