//go:build !linux

package source

import "io/fs"

// sysStamp has no ctime or inode off Linux (the agent runs on Linux only);
// the settle window and the re-read check use size and mtime there.
func sysStamp(fs.FileInfo) (ctime int64, dev, ino uint64, ok bool) { return 0, 0, 0, false }
