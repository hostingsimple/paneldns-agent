package source

import (
	"errors"
	"fmt"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/filestamp"
)

// ErrUnsettled means a zone's files were written within the settle window,
// or changed while they were read (docs/DECISIONS.md D-46). It is not a
// read failure: the zone keeps its last content and is read again on a
// later scan. Panels that rewrite a zone file in place, record by record
// (HestiaCP's update_domain_zone truncates the file and appends one record
// per loop iteration), would otherwise be read half-written.
var ErrUnsettled = errors.New("the zone's files are being written")

// DefaultSettle is the settle window ZONE_SETTLE defaults to.
const DefaultSettle = 3 * time.Second

// fileStamp is what the settle window and the re-read check compare: size,
// mtime, and (on Linux) ctime, device and inode. ctime can't be set back by
// a writer (touch -d sets mtime only), and a new inode is a file renamed
// into place.
type fileStamp struct {
	path         string
	exists       bool
	errText      string
	size         int64
	mtime, ctime int64
	dev, ino     uint64
}

func (b *BIND) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

func (b *BIND) stampOf(p string) fileStamp {
	s := fileStamp{path: p}
	fi, err := b.stat(p)
	if err != nil {
		// A file that is missing, or can't be looked at, is compared as
		// such: one that appears or goes away during a read is a change.
		s.errText = stamp(nil, err)
		return s
	}
	s.exists, s.size, s.mtime = true, fi.Size(), fi.ModTime().UnixNano()
	s.ctime, s.dev, s.ino, _ = filestamp.Sys(fi)
	return s
}

func (b *BIND) stamps(paths []string) []fileStamp {
	out := make([]fileStamp, 0, len(paths))
	for _, p := range paths {
		out = append(out, b.stampOf(p))
	}
	return out
}

// checkSettled refuses to read while one of the files was changed less
// than Settle ago (its mtime or ctime, whichever is later). A time more than
// Settle in the future is a clock that was set back, not a write: waiting
// for it would stop the zone until the clock caught up.
func (b *BIND) checkSettled(st []fileStamp) error {
	if b.Settle <= 0 {
		return nil
	}
	now := b.now().UnixNano()
	for _, s := range st {
		if !s.exists {
			continue
		}
		age := now - max(s.mtime, s.ctime)
		if age < int64(b.Settle) && age > -int64(b.Settle) {
			return fmt.Errorf("%w: %s was changed less than %s ago; it is read on a later scan", ErrUnsettled, s.path, b.Settle)
		}
	}
	return nil
}

// changedSince returns the first file whose stamp differs from before
// ("" when none does).
func (b *BIND) changedSince(before []fileStamp) string {
	for _, s := range before {
		if b.stampOf(s.path) != s {
			return s.path
		}
	}
	return ""
}
