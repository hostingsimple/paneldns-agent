//go:build linux

package enrol

import (
	"syscall"
	"testing"
	"time"
)

// Review L-5: enrol and fix-acls read zone files and their $INCLUDEs as
// root before deciding what to trust. A FIFO at an included name (left by
// someone who can write a zone directory) must not hang them: it is
// reported and skipped at once.
func TestZoneIncludesFIFODoesNotBlock(t *testing.T) {
	withRoot(t, map[string]string{
		"/var/named/example.com.db": "$INCLUDE inc.db\n",
	})
	if err := syscall.Mkfifo(Root+"/var/named/inc.db", 0o644); err != nil {
		t.Fatal(err)
	}
	type result struct {
		files, warns []string
		err          error
	}
	done := make(chan result, 1)
	go func() {
		f, w, err := zoneIncludes("/var/named/example.com.db", "/var/named", "", []string{"/var/named"})
		done <- result{f, w, err}
	}()
	select {
	case r := <-done:
		if len(r.files) != 0 {
			t.Fatalf("a FIFO was planned as an included file: %v", r.files)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("zoneIncludes blocked on a FIFO")
	}
}
