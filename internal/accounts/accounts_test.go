package accounts

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestReadCPanelAndDirectAdmin(t *testing.T) {
	cp := t.TempDir()
	os.WriteFile(filepath.Join(cp, "alice"), []byte("PLAN=default\nCONTACTEMAIL=Alice@Example.COM, second@example.com\nIP=192.0.2.1\n"), 0o600)
	os.WriteFile(filepath.Join(cp, "bob"), []byte("CONTACTEMAIL=not an address\n"), 0o600)
	os.WriteFile(filepath.Join(cp, "bad user"), []byte("CONTACTEMAIL=x@example.com\n"), 0o600)
	os.Mkdir(filepath.Join(cp, "dir"), 0o700)
	m, err := ReadCPanel(cp)
	if err != nil || len(m) != 1 || m["alice"] != "alice@example.com" {
		t.Fatalf("cpanel: %v %v", m, err)
	}

	da := t.TempDir()
	os.MkdirAll(filepath.Join(da, "carol"), 0o700)
	os.WriteFile(filepath.Join(da, "carol", "user.conf"), []byte("email=carol@example.net\npackage=x\n"), 0o600)
	os.WriteFile(filepath.Join(da, "notadir"), []byte("email=x@example.net\n"), 0o600)
	m, err = ReadDirectAdmin(da)
	if err != nil || len(m) != 1 || m["carol"] != "carol@example.net" {
		t.Fatalf("directadmin: %v %v", m, err)
	}
}

func TestSymlinkNeverFollowed(t *testing.T) {
	cp := t.TempDir()
	target := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(target, []byte("CONTACTEMAIL=leak@example.com\n"), 0o600)
	if err := os.Symlink(target, filepath.Join(cp, "mallory")); err != nil {
		t.Skip("no symlinks here:", err)
	}
	m, _ := ReadCPanel(cp)
	if len(m) != 0 {
		t.Fatalf("followed a link: %v", m)
	}
}

func TestWriteLoadHash(t *testing.T) {
	p := filepath.Join(t.TempDir(), File)
	m := map[string]string{"b": "b@example.com", "a": "a@example.com"}
	if err := Write(p, m, -1); err != nil {
		t.Fatal(err)
	}
	got, err := Load(p)
	if err != nil || len(got) != 2 || Hash(got) != Hash(m) {
		t.Fatalf("load: %v %v", got, err)
	}
	if Hash(map[string]string{"a": "a@example.com"}) == Hash(m) {
		t.Fatal("hash ignores entries")
	}
	if got, err := Load(filepath.Join(t.TempDir(), "missing")); err != nil || len(got) != 0 {
		t.Fatalf("missing: %v %v", got, err)
	}
	if CleanEmail("x@localhost") != "" || CleanEmail(`"a b"@example.com`) != "" || CleanEmail("ok@example.org") != "ok@example.org" {
		t.Fatal("CleanEmail")
	}
}

// TestPaths: the export is accounts/account-emails.json in the state
// directory, not the state directory itself, where 0.1.9 put it and the
// root helper could not write (D-41).
func TestPaths(t *testing.T) {
	if got := filepath.ToSlash(Path("/var/lib/paneldns-agent")); got != "/var/lib/paneldns-agent/accounts/account-emails.json" {
		t.Errorf("Path = %s", got)
	}
	if got := filepath.ToSlash(DirPath("/var/lib/paneldns-agent")); got != "/var/lib/paneldns-agent/accounts" {
		t.Errorf("DirPath = %s", got)
	}
	if Path("/s") == filepath.Join("/s", LegacyFile) {
		t.Error("the export is still at the 0.1.9 path")
	}
	if DirMode != 0o750 || FileMode != 0o640 {
		t.Errorf("modes %#o %#o, want 0750 0640", DirMode, FileMode)
	}
}

// TestPrepareDir: made when missing; anything at the name that isn't a
// directory owned by root is never written to (the agent user owns the
// state directory around it).
func TestPrepareDir(t *testing.T) {
	root := func(fs.FileInfo) int { return 0 }
	state := t.TempDir()
	dir := DirPath(state)
	if err := PrepareDir(dir, -1, root); err != nil {
		t.Fatalf("missing: %v", err)
	}
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
		t.Fatalf("not made: %v", err)
	}
	if err := PrepareDir(dir, -1, root); err != nil {
		t.Fatalf("existing: %v", err)
	}
	if err := PrepareDir(dir, -1, func(fs.FileInfo) int { return 1000 }); err == nil {
		t.Error("accepted a directory the agent user owns")
	}

	file := filepath.Join(t.TempDir(), Dir)
	os.WriteFile(file, nil, 0o600)
	if err := PrepareDir(file, -1, root); err == nil {
		t.Error("accepted a file")
	}
	link := filepath.Join(t.TempDir(), Dir)
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Skip("no symlinks here:", err)
	}
	if err := PrepareDir(link, -1, root); err == nil {
		t.Error("accepted a link to a directory")
	}
}

// TestWriteReplacesTemporaryFile: a file left at the temporary name is
// replaced, never written through.
func TestWriteReplacesTemporaryFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, File)
	target := filepath.Join(t.TempDir(), "target")
	os.WriteFile(target, []byte("keep"), 0o600)
	if err := os.Symlink(target, p+".tmp"); err != nil {
		t.Skip("no symlinks here:", err)
	}
	if err := Write(p, map[string]string{"a": "a@example.com"}, -1); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Fatalf("wrote through the link: %q", b)
	}
	if m, err := Load(p); err != nil || m["a"] != "a@example.com" {
		t.Fatalf("export %v %v", m, err)
	}
}
