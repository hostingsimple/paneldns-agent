//go:build linux

package owners

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// The tests run as an ordinary user, who stands in for root (rootUID).

var sample = Format(map[string]string{"example.net": "pdnslabowner"})

// D-47, as the zone list (D-45): under the unit's UMask=0077 the directory
// is 0750 and the export 0640 with the group asked for; an unchanged export
// is not rewritten (same inode); RemoveExport removes it.
func TestExportModes(t *testing.T) {
	old := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(old) })
	gid := os.Getgid()
	state := t.TempDir()
	if wrote, err := Export(state, sample, gid, os.Getuid()); err != nil || !wrote {
		t.Fatalf("wrote %v err %v", wrote, err)
	}
	for p, want := range map[string]fs.FileMode{ExportDirPath(state): ExportDirMode, ExportPath(state): ExportFileMode} {
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want || int(fi.Sys().(*syscall.Stat_t).Gid) != gid {
			t.Errorf("%s: mode %#o gid %d", p, fi.Mode().Perm(), fi.Sys().(*syscall.Stat_t).Gid)
		}
	}
	ino := func() uint64 {
		fi, _ := os.Lstat(ExportPath(state))
		return fi.Sys().(*syscall.Stat_t).Ino
	}
	first := ino()
	if wrote, err := Export(state, sample, gid, os.Getuid()); err != nil || wrote || ino() != first {
		t.Fatalf("unchanged export rewritten: %v %v", wrote, err)
	}
	f := &File{Path: ExportPath(state)}
	if err := f.Reload(); err != nil {
		t.Fatal(err)
	}
	if u, ok := f.Owner("example.net"); !ok || u != "pdnslabowner" {
		t.Fatalf("owner %q %v", u, ok)
	}
	if err := RemoveExport(state, os.Getuid()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(ExportPath(state)); err == nil {
		t.Fatal("export kept")
	}
}

// An owners/ the agent user owns, one writable by others, a file, or a link
// to a directory, and a state directory that is a link, are refused, and
// what a link points at is left alone (D-42).
func TestExportRefusesForeignDirs(t *testing.T) {
	state := t.TempDir()
	os.Mkdir(ExportDirPath(state), 0o750)
	if _, err := Export(state, sample, -1, os.Getuid()+1); err == nil {
		t.Error("accepted a directory the agent user owns")
	}
	state = t.TempDir()
	os.Mkdir(ExportDirPath(state), 0o700)
	os.Chmod(ExportDirPath(state), 0o777)
	if _, err := Export(state, sample, -1, os.Getuid()); err == nil {
		t.Error("accepted a directory writable by others")
	}
	state = t.TempDir()
	os.WriteFile(ExportDirPath(state), nil, 0o600)
	if _, err := Export(state, sample, -1, os.Getuid()); err == nil {
		t.Error("accepted a file")
	}
	state, victim := t.TempDir(), t.TempDir()
	os.Symlink(victim, ExportDirPath(state))
	if _, err := Export(state, sample, -1, os.Getuid()); err == nil {
		t.Error("accepted a link to a directory")
	}
	if err := RemoveExport(state, os.Getuid()); err == nil {
		t.Error("RemoveExport accepted a link to a directory")
	}
	if ents, _ := os.ReadDir(victim); len(ents) != 0 {
		t.Errorf("the link's target was written: %v", ents)
	}
	link := filepath.Join(t.TempDir(), "state")
	os.Symlink(t.TempDir(), link)
	if _, err := Export(link, sample, -1, os.Getuid()); err == nil {
		t.Error("accepted a state directory that is a link")
	}
}

// A link left at the export's name is replaced, never written through.
func TestExportReplacesLinkAtFile(t *testing.T) {
	state := t.TempDir()
	os.Mkdir(ExportDirPath(state), ExportDirMode)
	target := filepath.Join(t.TempDir(), "target")
	os.WriteFile(target, []byte("keep"), 0o600)
	os.Symlink(target, ExportPath(state))
	if _, err := Export(state, sample, -1, os.Getuid()); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Fatal("written through the link")
	}
	if fi, err := os.Lstat(ExportPath(state)); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("export %v %v", fi, err)
	}
}
