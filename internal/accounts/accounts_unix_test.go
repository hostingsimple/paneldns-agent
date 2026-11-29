//go:build unix

package accounts

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestWriteModesUnderUnitUmask: with the helper unit's UMask=0077 the
// directory is still 0750 and the export 0640, so the agent user reads it
// through its group (D-41); the group is the one asked for.
func TestWriteModesUnderUnitUmask(t *testing.T) {
	old := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(old) })
	gid := os.Getgid()
	dir := DirPath(t.TempDir())
	if err := PrepareDir(dir, gid, func(fs.FileInfo) int { return 0 }); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, File)
	if err := Write(p, map[string]string{"a": "a@example.com"}, gid); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]fs.FileMode{dir: DirMode, p: FileMode} {
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s: mode %#o, want %#o", path, fi.Mode().Perm(), want)
		}
		if st := fi.Sys().(*syscall.Stat_t); int(st.Gid) != gid {
			t.Errorf("%s: gid %d, want %d", path, st.Gid, gid)
		}
	}
	if _, err := os.Lstat(p + ".tmp"); err == nil {
		t.Error("temporary file left")
	}
}

// TestPrepareDirRefusesWritableByOthers: a directory the group or others
// can write is not the package's.
func TestPrepareDirRefusesWritableByOthers(t *testing.T) {
	root := func(fs.FileInfo) int { return 0 }
	for _, mode := range []fs.FileMode{0o770, 0o757, 0o777} {
		dir := DirPath(t.TempDir())
		os.Mkdir(dir, 0o700)
		os.Chmod(dir, mode)
		if err := PrepareDir(dir, -1, root); err == nil {
			t.Errorf("accepted %#o", mode)
		}
	}
}
