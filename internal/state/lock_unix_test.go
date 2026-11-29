//go:build unix

package state

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// A link the agent user planted at .lock is never followed when root takes
// the lock (enrol's SetEpoch, D-42): the link's target is neither created
// nor opened, and the sequence isn't written.
func TestLockNeverThroughLink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "nologin")
	if err := os.Symlink(target, filepath.Join(dir, LockFile)); err != nil {
		t.Fatal(err)
	}
	s := &Sequence{Path: filepath.Join(dir, SequenceFile)}
	if err := s.SetEpoch(7); err == nil {
		t.Fatal("SetEpoch took a lock through a link")
	}
	if _, err := os.Lstat(target); err == nil {
		t.Fatal("the link's target was created")
	}
}

// A FIFO at .lock is refused at once instead of blocking the open.
func TestLockRefusesFIFO(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, LockFile), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &Sequence{Path: filepath.Join(dir, SequenceFile)}
	if err := s.SetEpoch(7); err == nil {
		t.Fatal("SetEpoch locked a FIFO")
	}
}
