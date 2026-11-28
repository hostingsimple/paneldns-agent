package accounts

import (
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
	if err := Write(p, m, -1, -1); err != nil {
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
