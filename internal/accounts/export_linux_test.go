//go:build linux

package accounts

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// The tests run as an ordinary user, who stands in for root: rootUID is
// the test's own uid, and another uid is "the agent user's".

func uid() int { return os.Getuid() }

// TestExportModesUnderUnitUmask: with the helper unit's UMask=0077 a
// directory made here is still 0750 and the export 0640, so the agent user
// reads it through its group (D-41); the group is the one asked for.
func TestExportModesUnderUnitUmask(t *testing.T) {
	old := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(old) })
	gid := os.Getgid()
	state := t.TempDir()
	if err := Export(state, map[string]string{"a": "a@example.com"}, gid, uid()); err != nil {
		t.Fatal(err)
	}
	dir, p := DirPath(state), Path(state)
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
	if m, err := Load(p); err != nil || m["a"] != "a@example.com" {
		t.Fatalf("export %v %v", m, err)
	}
	// Again, into the directory that is now there.
	if err := Export(state, map[string]string{"b": "b@example.com"}, gid, uid()); err != nil {
		t.Fatal(err)
	}
	if m, err := Load(p); err != nil || len(m) != 1 || m["b"] != "b@example.com" {
		t.Fatalf("second export %v %v", m, err)
	}
}

// TestExportRefusesForeignDirs: anything at accounts/ that isn't a real
// directory owned by root and writable by nobody else is never written to
// (the agent user owns the state directory around it), and what a link
// there points at is left alone.
func TestExportRefusesForeignDirs(t *testing.T) {
	m := map[string]string{"a": "a@example.com"}
	state := t.TempDir()
	os.Mkdir(DirPath(state), 0o750)
	if err := Export(state, m, -1, uid()+1); err == nil {
		t.Error("accepted a directory the agent user owns")
	}
	for _, mode := range []fs.FileMode{0o770, 0o757, 0o777} {
		state := t.TempDir()
		os.Mkdir(DirPath(state), 0o700)
		os.Chmod(DirPath(state), mode)
		if err := Export(state, m, -1, uid()); err == nil {
			t.Errorf("accepted %#o", mode)
		}
	}
	state = t.TempDir()
	os.WriteFile(DirPath(state), nil, 0o600)
	if err := Export(state, m, -1, uid()); err == nil {
		t.Error("accepted a file")
	}
	state, victim := t.TempDir(), t.TempDir()
	os.Chmod(victim, 0o711)
	if err := os.Symlink(victim, DirPath(state)); err != nil {
		t.Fatal(err)
	}
	if err := Export(state, m, -1, uid()); err == nil {
		t.Error("accepted a link to a directory")
	}
	assertUntouched(t, victim, 0o711)
	if err := RemoveExport(state, uid()); err == nil {
		t.Error("RemoveExport accepted a link to a directory")
	}
}

// TestExportReplacesLinks: a link left at the temporary or the final name
// is replaced, never written through.
func TestExportReplacesLinks(t *testing.T) {
	state := t.TempDir()
	os.Mkdir(DirPath(state), DirMode)
	target := filepath.Join(t.TempDir(), "target")
	os.WriteFile(target, []byte("keep"), 0o600)
	os.Symlink(target, Path(state)+".tmp")
	os.Symlink(target, Path(state))
	if err := Export(state, map[string]string{"a": "a@example.com"}, -1, uid()); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Fatalf("wrote through the link: %q", b)
	}
	if fi, err := os.Lstat(Path(state)); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("export not a regular file: %v %v", fi, err)
	}
}

// swapAt makes testHook replace accounts/ with a link to victim at stage,
// as the agent user can between any two steps of the helper.
func swapAt(t *testing.T, state, victim, stage string) {
	t.Helper()
	old := testHook
	t.Cleanup(func() { testHook = old })
	testHook = func(s string) {
		if s != stage {
			return
		}
		if err := os.Rename(DirPath(state), filepath.Join(state, "moved")); err != nil {
			t.Errorf("swap: %v", err)
		}
		if err := os.Symlink(victim, DirPath(state)); err != nil {
			t.Errorf("swap: %v", err)
		}
	}
}

func assertUntouched(t *testing.T, victim string, mode fs.FileMode) {
	t.Helper()
	fi, err := os.Lstat(victim)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != mode {
		t.Errorf("the link's target now has mode %#o, want %#o", fi.Mode().Perm(), mode)
	}
	ents, _ := os.ReadDir(victim)
	for _, e := range ents {
		if e.Name() == File || e.Name() == File+".tmp" {
			t.Errorf("written into the link's target: %s", e.Name())
		}
	}
}

// TestExportAfterCheckNeverFollowsSwap: accounts/ swapped for a link after
// it was checked (D-42): the export goes to the directory that was
// checked, never into the link's target.
func TestExportAfterCheckNeverFollowsSwap(t *testing.T) {
	state, victim := t.TempDir(), t.TempDir()
	os.Chmod(victim, 0o711)
	os.Mkdir(DirPath(state), DirMode)
	swapAt(t, state, victim, "checked")
	if err := Export(state, map[string]string{"a": "a@example.com"}, -1, uid()); err != nil {
		t.Fatal(err)
	}
	assertUntouched(t, victim, 0o711)
	if _, err := os.Lstat(filepath.Join(state, "moved", File)); err != nil {
		t.Errorf("export not in the checked directory: %v", err)
	}
}

// TestExportNewDirNeverFollowsSwap: a missing accounts/ is made and then
// swapped for a link before its mode and group are set: the link's target
// keeps its mode, and nothing is written.
func TestExportNewDirNeverFollowsSwap(t *testing.T) {
	state, victim := t.TempDir(), t.TempDir()
	os.Chmod(victim, 0o711)
	swapAt(t, state, victim, "made")
	if err := Export(state, map[string]string{"a": "a@example.com"}, os.Getgid(), uid()); err == nil {
		t.Error("exported through a link swapped in for the new directory")
	}
	assertUntouched(t, victim, 0o711)
}

// TestRemoveExportNeverFollowsSwap: with ACCOUNT_EMAILS off, the export is
// removed from the checked directory only, never from a link's target.
func TestRemoveExportNeverFollowsSwap(t *testing.T) {
	state, victim := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(victim, File), []byte("{}"), 0o600)
	os.Mkdir(DirPath(state), DirMode)
	os.WriteFile(Path(state), []byte("{}"), FileMode)
	swapAt(t, state, victim, "checked")
	if err := RemoveExport(state, uid()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(victim, File)); err != nil {
		t.Errorf("removed through the link: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(state, "moved", File)); err == nil {
		t.Error("the checked directory's export was kept")
	}
	if err := RemoveExport(t.TempDir(), uid()); err != nil {
		t.Errorf("missing accounts/: %v", err)
	}
}
