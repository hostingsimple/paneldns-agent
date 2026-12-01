// Package filestamp is what the settle checks compare about a file (docs/
// DECISIONS.md D-46, D-48): its size, mtime and, on Linux, ctime, device
// and inode. ctime can't be set back by a writer (touch -d sets mtime
// only), and a new inode is a file renamed into place.
package filestamp

import (
	"io/fs"
	"time"
)

// Stamp is one look at a file. Two looks at an unchanged file are equal.
type Stamp struct {
	Exists       bool
	Err          string // why the file couldn't be looked at (missing included)
	Size         int64
	MTime, CTime int64 // nanoseconds
	Dev, Ino     uint64
}

// Of makes a stamp from a stat's answer. A file that is missing, or can't
// be looked at, is a stamp too: one that appears or goes away between two
// looks is a change.
func Of(fi fs.FileInfo, err error) Stamp {
	if err != nil {
		return Stamp{Err: err.Error()}
	}
	s := Stamp{Exists: true, Size: fi.Size(), MTime: fi.ModTime().UnixNano()}
	s.CTime, s.Dev, s.Ino, _ = Sys(fi)
	return s
}

// Changed is the later of the file's mtime and ctime: when it was last
// written, as far as the settle window is concerned.
func (s Stamp) Changed() time.Time {
	return time.Unix(0, max(s.MTime, s.CTime))
}

// Recent reports whether the file changed less than window before now. A
// time more than window in the future is a clock that was set back, not a
// write: waiting for it would stop everything until the clock caught up.
// It returns how long until the file has been still for window.
func (s Stamp) Recent(now time.Time, window time.Duration) (bool, time.Duration) {
	if !s.Exists || window <= 0 {
		return false, 0
	}
	age := now.Sub(s.Changed())
	if age < window && age > -window {
		return true, window - age
	}
	return false, 0
}
