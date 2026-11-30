//go:build linux

package zonelist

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

var sample = []byte(`{"format":1}` + "\n")

// TestExportModesUnderUnitUmask: with the helper unit's UMask=0077 the
// directory made here is still 0750 and the list 0640, the group the one
// asked for, so the agent user reads it through its group (D-45); an
// unchanged list is not rewritten (same inode), a changed one is.
func TestExportModesUnderUnitUmask(t *testing.T) {
	old := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(old) })
	gid := os.Getgid()
	state := t.TempDir()
	if changed, err := Export(state, sample, gid, uid()); err != nil || !changed {
		t.Fatalf("changed %v err %v", changed, err)
	}
	for p, want := range map[string]fs.FileMode{DirPath(state): DirMode, Path(state): FileMode} {
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s: mode %#o, want %#o", p, fi.Mode().Perm(), want)
		}
		if st := fi.Sys().(*syscall.Stat_t); int(st.Gid) != gid {
			t.Errorf("%s: gid %d, want %d", p, st.Gid, gid)
		}
	}
	ino := func() uint64 {
		fi, _ := os.Lstat(Path(state))
		return fi.Sys().(*syscall.Stat_t).Ino
	}
	first := ino()
	if changed, err := Export(state, sample, gid, uid()); err != nil || changed || ino() != first {
		t.Fatalf("unchanged list rewritten: changed %v err %v", changed, err)
	}
	if changed, err := Export(state, []byte(`{"format":1,"zones":[]}`+"\n"), gid, uid()); err != nil || !changed || ino() == first {
		t.Fatalf("changed list not rewritten: changed %v err %v", changed, err)
	}
	if _, err := os.Lstat(Path(state) + ".tmp"); err == nil {
		t.Error("temporary file left")
	}
}

// TestExportRefusesForeignDirs: anything at zonelist/ that isn't a real
// directory owned by root and writable by nobody else is never written to
// (the agent user owns the state directory around it), and what a link
// there points at is left alone; the same for a link at the state
// directory itself.
func TestExportRefusesForeignDirs(t *testing.T) {
	state := t.TempDir()
	os.Mkdir(DirPath(state), 0o750)
	if _, err := Export(state, sample, -1, uid()+1); err == nil {
		t.Error("accepted a directory the agent user owns")
	}
	for _, mode := range []fs.FileMode{0o770, 0o757, 0o777} {
		state := t.TempDir()
		os.Mkdir(DirPath(state), 0o700)
		os.Chmod(DirPath(state), mode)
		if _, err := Export(state, sample, -1, uid()); err == nil {
			t.Errorf("accepted %#o", mode)
		}
	}
	state = t.TempDir()
	os.WriteFile(DirPath(state), nil, 0o600)
	if _, err := Export(state, sample, -1, uid()); err == nil {
		t.Error("accepted a file")
	}
	state, victim := t.TempDir(), t.TempDir()
	os.Chmod(victim, 0o711)
	if err := os.Symlink(victim, DirPath(state)); err != nil {
		t.Fatal(err)
	}
	if _, err := Export(state, sample, -1, uid()); err == nil {
		t.Error("accepted a link to a directory")
	}
	assertUntouched(t, victim, 0o711)
	if err := Remove(state, uid()); err == nil {
		t.Error("Remove accepted a link to a directory")
	}
	link := filepath.Join(t.TempDir(), "state")
	os.Symlink(victim, link)
	if _, err := Export(link, sample, -1, uid()); err == nil {
		t.Error("accepted a state directory that is a link")
	}
	assertUntouched(t, victim, 0o711)
}

// TestExportReplacesLinks: a link left at the temporary or the final name
// is replaced, never written through, and never read as the current list.
func TestExportReplacesLinks(t *testing.T) {
	state := t.TempDir()
	os.Mkdir(DirPath(state), DirMode)
	target := filepath.Join(t.TempDir(), "target")
	os.WriteFile(target, sample, 0o640) // the same bytes: still replaced
	os.Symlink(target, Path(state)+".tmp")
	os.Symlink(target, Path(state))
	if changed, err := Export(state, sample, -1, uid()); err != nil || !changed {
		t.Fatalf("changed %v err %v", changed, err)
	}
	if b, _ := os.ReadFile(target); string(b) != string(sample) {
		t.Fatalf("wrote through the link: %q", b)
	}
	if fi, err := os.Lstat(Path(state)); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("list not a regular file: %v %v", fi, err)
	}
}

// A FIFO at the list's name: the agent's read refuses it without blocking.
func TestLoadRefusesFIFO(t *testing.T) {
	p := filepath.Join(t.TempDir(), File)
	if err := syscall.Mkfifo(p, 0o640); err != nil {
		t.Skip(err)
	}
	if _, err := Load(p); err == nil {
		t.Fatal("read a FIFO")
	}
}

// swapAt makes testHook replace zonelist/ with a link to victim at stage,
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

// zonelist/ swapped for a link after it was checked (D-42): the list goes
// to the directory that was checked, never into the link's target.
func TestExportAfterCheckNeverFollowsSwap(t *testing.T) {
	state, victim := t.TempDir(), t.TempDir()
	os.Chmod(victim, 0o711)
	os.Mkdir(DirPath(state), DirMode)
	swapAt(t, state, victim, "checked")
	if _, err := Export(state, sample, -1, uid()); err != nil {
		t.Fatal(err)
	}
	assertUntouched(t, victim, 0o711)
	if _, err := os.Lstat(filepath.Join(state, "moved", File)); err != nil {
		t.Errorf("list not in the checked directory: %v", err)
	}
}

// A missing zonelist/ is made and then swapped for a link before its mode
// and group are set: the link's target keeps its mode, nothing is written.
func TestExportNewDirNeverFollowsSwap(t *testing.T) {
	state, victim := t.TempDir(), t.TempDir()
	os.Chmod(victim, 0o711)
	swapAt(t, state, victim, "made")
	if _, err := Export(state, sample, os.Getgid(), uid()); err == nil {
		t.Error("exported through a link swapped in for the new directory")
	}
	assertUntouched(t, victim, 0o711)
}

// Remove (a source other than BIND) removes from the checked directory
// only, never from a link's target; a missing directory is nothing to do.
func TestRemoveNeverFollowsSwap(t *testing.T) {
	state, victim := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(victim, File), sample, 0o600)
	os.Mkdir(DirPath(state), DirMode)
	os.WriteFile(Path(state), sample, FileMode)
	swapAt(t, state, victim, "checked")
	if err := Remove(state, uid()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(victim, File)); err != nil {
		t.Errorf("removed through the link: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(state, "moved", File)); err == nil {
		t.Error("the checked directory's list was kept")
	}
	if err := Remove(t.TempDir(), uid()); err != nil {
		t.Errorf("missing zonelist/: %v", err)
	}
}
