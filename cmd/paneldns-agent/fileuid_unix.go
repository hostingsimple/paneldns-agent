//go:build unix

package main

import (
	"io/fs"
	"syscall"
)

// fileUID is a file's owner uid (-1 when unknown).
func fileUID(fi fs.FileInfo) int {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid)
	}
	return -1
}
