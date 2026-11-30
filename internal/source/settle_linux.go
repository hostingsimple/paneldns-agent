//go:build linux

package source

import (
	"io/fs"
	"syscall"
)

// sysStamp returns a file's ctime (nanoseconds), device and inode, which
// fs.FileInfo leaves in Sys(). ok is false when the platform has none.
func sysStamp(fi fs.FileInfo) (ctime int64, dev, ino uint64, ok bool) {
	st, isStat := fi.Sys().(*syscall.Stat_t)
	if !isStat {
		return 0, 0, 0, false
	}
	return st.Ctim.Sec*1e9 + st.Ctim.Nsec, uint64(st.Dev), st.Ino, true
}
