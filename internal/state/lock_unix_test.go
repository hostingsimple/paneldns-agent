//go:build unix

package state

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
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

// TestLockWaitIsBounded (second review): a lock another process holds and
// never releases (the agent user can) makes the taker fail after LockWait
// with a clear error, instead of waiting for ever (root's enrol).
func TestLockWaitIsBounded(t *testing.T) {
	dir := t.TempDir()
	holder, err := os.OpenFile(filepath.Join(dir, LockFile), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	if err := syscall.Flock(int(holder.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	old := LockWait
	LockWait = 300 * time.Millisecond
	t.Cleanup(func() { LockWait = old })
	s := &Sequence{Path: filepath.Join(dir, SequenceFile)}
	done := make(chan error, 1)
	go func() { done <- s.SetEpoch(7) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "held the sequence lock") {
			t.Fatalf("SetEpoch: %v, want the bounded-wait error", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("SetEpoch still waiting for the lock after 5s")
	}
	// Released: taken at once.
	syscall.Flock(int(holder.Fd()), syscall.LOCK_UN)
	if err := s.SetEpoch(7); err != nil {
		t.Fatalf("after release: %v", err)
	}
}
