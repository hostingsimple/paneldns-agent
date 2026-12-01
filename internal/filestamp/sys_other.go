//go:build !linux

package filestamp

import "io/fs"

// Sys has no ctime or inode off Linux (the agent runs on Linux only); the
// settle checks use size and mtime there.
func Sys(fs.FileInfo) (ctime int64, dev, ino uint64, ok bool) { return 0, 0, 0, false }
