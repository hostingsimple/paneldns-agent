//go:build linux

package source

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Review L-7: a FIFO at a zone or $INCLUDE name is refused at once; a plain
// open would wait for a writer and stop the whole scan.
func TestReadZoneFileFIFO(t *testing.T) {
	p := filepath.Join(t.TempDir(), "inc.db")
	if err := syscall.Mkfifo(p, 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := (&BIND{}).readZoneFile(p); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a FIFO was read as a zone file")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("readZoneFile blocked on a FIFO")
	}
}
