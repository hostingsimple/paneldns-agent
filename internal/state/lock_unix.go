//go:build unix

package state

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

// LockWait bounds how long lockFile waits for the sequence lock; lockPoll
// is how often it tries.
var (
	LockWait = 30 * time.Second
	lockPoll = 50 * time.Millisecond
)

// lockFile takes an exclusive flock on path, creating it (0600). Root takes
// it too (enrol's SetEpoch) in a directory the agent user owns, so the name
// is never followed (O_NOFOLLOW: a link there is refused, its target never
// created or opened), the open never blocks (a FIFO), and only a regular
// file is locked (D-42).
func lockFile(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0o600)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file", path)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	// Never an unbounded wait: the agent user can hold the lock as long as
	// it likes, and root (enrol) must not hang on it (second review). Every
	// holder keeps it only while it writes sequence.json.
	deadline := time.Now().Add(LockWait)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			f.Close()
			return nil, err
		}
		if time.Now().After(deadline) {
			f.Close()
			return nil, fmt.Errorf("%s: another process has held the sequence lock for more than %s (is a paneldns-agent --check or the service stuck?)", path, LockWait)
		}
		time.Sleep(lockPoll)
	}
	return func() {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}
