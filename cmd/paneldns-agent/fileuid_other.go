//go:build !unix

package main

import "io/fs"

// fileUID has no owner outside Unix (development builds): never the agent's.
func fileUID(fs.FileInfo) int { return -1 }
