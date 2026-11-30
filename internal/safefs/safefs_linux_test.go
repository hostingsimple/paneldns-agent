//go:build linux

package safefs

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func gidOf(t *testing.T, p string) int {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return int(fi.Sys().(*syscall.Stat_t).Gid)
}

// otherGroup is a group the test user is in besides its primary one: a
// chown to it is visible without root.
func otherGroup(t *testing.T) int {
	groups, _ := os.Getgroups()
	for _, g := range groups {
		if g != os.Getgid() {
			return g
		}
	}
	t.Skip("the test user is in no second group, so a chown can't be observed")
	return 0
}

// ChownFiles changes the file it checked: a hard link to another file
// renamed into place between the check and the change is not what gets
// chowned (review L-4; the old code checked with Lstat and chowned by
// name).
func TestChownFilesChangesWhatItChecked(t *testing.T) {
	g := otherGroup(t)
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	os.WriteFile(victim, nil, 0o600)
	os.WriteFile(filepath.Join(dir, "state.json"), nil, 0o600)
	before := gidOf(t, victim)
	afterCheck = func(name string) {
		// The swap: a second name for victim, renamed over the checked one.
		os.Link(victim, filepath.Join(dir, "swap"))
		os.Rename(filepath.Join(dir, "swap"), filepath.Join(dir, name))
	}
	t.Cleanup(func() { afterCheck = func(string) {} })
	d, err := OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := ChownFiles(d, []string{"state.json"}, -1, g, nil); err != nil {
		t.Fatal(err)
	}
	if got := gidOf(t, victim); got != before {
		t.Fatalf("the file renamed into place was chowned (gid %d -> %d)", before, got)
	}
}

func TestChownFilesSkipsLinksAndHardLinks(t *testing.T) {
	g := otherGroup(t)
	dir := t.TempDir()
	victim := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(victim, nil, 0o600)
	before := gidOf(t, victim)
	os.Symlink(victim, filepath.Join(dir, "a"))
	os.Link(victim, filepath.Join(dir, "b"))
	d, _ := OpenDir(dir)
	defer d.Close()
	changed, err := ChownFiles(d, []string{"a", "b", "missing"}, -1, g, nil)
	if err != nil || len(changed) != 0 {
		t.Fatalf("changed %v %v", changed, err)
	}
	if gidOf(t, victim) != before {
		t.Fatal("chowned through a link")
	}
}

// Ensure replaces a link at the name with a real directory and never
// changes the link's target.
func TestEnsureReplacesLink(t *testing.T) {
	dir := t.TempDir()
	target := t.TempDir()
	os.Chmod(target, 0o755)
	os.Symlink(target, filepath.Join(dir, "accounts"))
	d, _ := OpenDir(dir)
	defer d.Close()
	if err := Ensure(d, "accounts", 0o750, -1, -1); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(filepath.Join(dir, "accounts"))
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o750 {
		t.Fatalf("accounts: %v %v", fi, err)
	}
	if tf, _ := os.Stat(target); tf.Mode().Perm() != 0o755 {
		t.Fatalf("the link's target became %v", tf.Mode().Perm())
	}
	// A file at the name is replaced too; an existing directory is kept.
	os.Remove(filepath.Join(dir, "accounts"))
	os.WriteFile(filepath.Join(dir, "accounts"), nil, 0o600)
	if err := Ensure(d, "accounts", 0o750, -1, -1); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "accounts", "keep"), nil, 0o600)
	if err := Ensure(d, "accounts", 0o750, -1, -1); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "accounts", "keep")); err != nil {
		t.Fatal("an existing directory was replaced")
	}
}

// ReadRegular refuses a FIFO at once (a plain open would block until a
// writer came) and anything else that isn't a regular file.
func TestReadRegularRefusesFIFO(t *testing.T) {
	p := filepath.Join(t.TempDir(), "zone.db")
	if err := syscall.Mkfifo(p, 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := ReadRegular(p, 1<<20); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a FIFO was read")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadRegular blocked on a FIFO")
	}
	if _, err := ReadRegular("/dev/null", 1<<20); err == nil {
		t.Fatal("a device was read")
	}
	big := filepath.Join(t.TempDir(), "big")
	os.WriteFile(big, make([]byte, 100), 0o644)
	if _, err := ReadRegular(big, 99); err == nil {
		t.Fatal("over the limit read")
	}
	if b, err := ReadRegular(big, 100); err != nil || len(b) != 100 {
		t.Fatalf("%d %v", len(b), err)
	}
}

func TestDirNeverFollowsLinks(t *testing.T) {
	dir := t.TempDir()
	elsewhere := t.TempDir()
	os.WriteFile(filepath.Join(elsewhere, "f"), []byte("x"), 0o600)
	os.Symlink(filepath.Join(elsewhere, "f"), filepath.Join(dir, "f"))
	os.Symlink(elsewhere, filepath.Join(dir, "d"))
	d, err := OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, _, err := d.Open("f"); !errors.Is(err, syscall.ELOOP) {
		t.Errorf("Open through a link: %v", err)
	}
	if _, err := d.OpenDir("d"); err == nil {
		t.Error("OpenDir through a link")
	}
	if _, err := d.Create("f", 0o600); err == nil {
		t.Error("Create over a link")
	}
	if fi, err := d.Lstat("f"); err != nil || fi.Mode&fs.ModeSymlink == 0 {
		t.Errorf("Lstat: %v %v", fi, err)
	}
	if _, err := OpenDir(filepath.Join(dir, "d")); err == nil {
		t.Error("OpenDir of a path ending in a link")
	}
	for _, bad := range []string{"", ".", "..", "a/b"} {
		if _, _, err := d.Open(bad); err == nil {
			t.Errorf("Open(%q) allowed", bad)
		}
	}
}

// TestEnsureMovesForeignDirAside (second review): a directory at the name
// that the wanted owner doesn't own (the agent user made it before the
// package did) is moved aside with what was planted in it, and a new, empty
// one made, never adopted with its contents.
func TestEnsureMovesForeignDirAside(t *testing.T) {
	parent := t.TempDir()
	planted := filepath.Join(parent, "accounts", "account-emails.json.tmp")
	if err := os.MkdirAll(planted, 0o700); err != nil {
		t.Fatal(err)
	}
	d, err := OpenDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	want := os.Getuid() + 1 // not the test user, who made the directory
	err = Ensure(d, "accounts", 0o750, want, -1)
	if os.Getuid() == 0 && err != nil {
		t.Fatal(err)
	}
	// Not root: the new directory can't be given away (EPERM), but it is
	// already the new one.
	ents, rerr := os.ReadDir(filepath.Join(parent, "accounts"))
	if rerr != nil || len(ents) != 0 {
		t.Fatalf("accounts/ kept what was planted in it: %v %v (Ensure: %v)", ents, rerr, err)
	}
	moved, _ := filepath.Glob(filepath.Join(parent, "accounts.replaced-*", "account-emails.json.tmp"))
	if len(moved) != 1 {
		t.Fatalf("the old directory wasn't moved aside: %v", moved)
	}
	if os.Getuid() == 0 {
		if fi, err := d.Lstat("accounts"); err != nil || fi.UID != want || fi.Mode.Perm() != 0o750 {
			t.Fatalf("new accounts/: %+v %v", fi, err)
		}
	}
}
