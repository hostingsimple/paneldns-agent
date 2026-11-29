//go:build linux

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/hostingsimple/paneldns-agent/internal/accounts"
	"github.com/hostingsimple/paneldns-agent/internal/host"
)

// TestPrepareStateReplacesLink: a link the agent user left at accounts/
// is replaced by a real directory, and its target keeps its mode (D-41,
// D-42; install -d followed it).
func TestPrepareStateReplacesLink(t *testing.T) {
	rootSeams(t, host.PanelNone)
	lookupAgentIDs = func() (int, int, error) { return os.Getuid(), os.Getgid(), nil }
	old := rootUID
	rootUID = os.Getuid()
	t.Cleanup(func() { rootUID = old })
	dir := t.TempDir()
	target := t.TempDir()
	os.Chmod(target, 0o700)
	os.Symlink(target, filepath.Join(dir, accounts.Dir))
	var out bytes.Buffer
	if code := realMain([]string{"prepare-state", "--state-dir", dir}, &out, &out); code != 0 {
		t.Fatalf("code %d: %s", code, out.String())
	}
	fi, err := os.Lstat(filepath.Join(dir, accounts.Dir))
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != accounts.DirMode {
		t.Fatalf("accounts: %v %v", fi, err)
	}
	if tf, _ := os.Stat(target); tf.Mode().Perm() != 0o700 {
		t.Fatalf("the link's target became %v", tf.Mode().Perm())
	}
}
