//go:build linux

package source

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func settleTree(t *testing.T, zone string) (*BIND, ZoneRef, string) {
	t.Helper()
	zones := t.TempDir()
	write(t, zones+"/example.com.db", zone)
	write(t, zones+"/named.conf", "options { directory \""+zones+"\"; };\nzone \"example.com\" { type master; file \""+zones+"/example.com.db\"; };\n")
	b := &BIND{ConfFile: zones + "/named.conf", NoCompilezone: true}
	l, err := b.List(context.Background())
	if err != nil || len(l.Zones) != 1 {
		t.Fatalf("list: %v %+v", err, l)
	}
	return b, l.Zones[0], zones + "/example.com.db"
}

// D-46: the settle window looks at ctime too, which a writer can't set
// back: a file whose mtime was put an hour in the past just now is still
// being written as far as the agent is concerned.
func TestBINDSettleUsesCtime(t *testing.T) {
	b, ref, file := settleTree(t, "$TTL 300\n@ IN SOA ns1.example.com. h.example.com. 1 3600 600 86400 300\n@ IN NS ns1.example.com.\n")
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(file, old, old); err != nil {
		t.Fatal(err)
	}
	b.Settle = 3 * time.Second
	if _, err := b.Read(context.Background(), ref); !errors.Is(err, ErrUnsettled) {
		t.Fatalf("mtime set back, ctime now: %v, want ErrUnsettled", err)
	}
	b.Now = func() time.Time { return time.Now().Add(4 * time.Second) }
	if _, err := b.Read(context.Background(), ref); err != nil {
		t.Fatalf("still for the window: %v", err)
	}
}

// D-46: a file replaced by a rename during the read (a new inode, the same
// size and mtime) is a change.
func TestBINDRenamedIntoPlaceDuringReadIsAChange(t *testing.T) {
	text := "$TTL 300\n@ IN SOA ns1.example.com. h.example.com. 1 3600 600 86400 300\n@ IN NS ns1.example.com.\n"
	b, ref, file := settleTree(t, text)
	fi, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	b.ReadFile = func(p string) ([]byte, error) {
		data, err := os.ReadFile(p)
		if p == file {
			write(t, file+".new", text)
			os.Chtimes(file+".new", fi.ModTime(), fi.ModTime())
			if err := os.Rename(file+".new", file); err != nil {
				t.Fatal(err)
			}
		}
		return data, err
	}
	if _, err := b.Read(context.Background(), ref); !errors.Is(err, ErrUnsettled) {
		t.Fatalf("renamed during the read: %v, want ErrUnsettled", err)
	}
}

// The task's case on a real file and the real clock: a zone file truncated
// and rewritten one record at a time by another goroutine, as HestiaCP's
// update_domain_zone does, is never read half-written. The appends are 20
// ms apart, the window 500 ms.
func TestBINDSlowRewriteRealFile(t *testing.T) {
	const records = 23
	full := func(serial int) string {
		var s strings.Builder
		fmt.Fprintf(&s, "$TTL 300\n@ IN SOA ns1.example.com. h.example.com. %d 3600 900 604800 300\n@ IN NS ns1.example.com.\n", serial)
		for i := 0; i < records; i++ {
			fmt.Fprintf(&s, "r%d IN A 192.0.2.%d\n", i, i+1)
		}
		return s.String()
	}
	b, ref, file := settleTree(t, full(1))
	b.Settle = 500 * time.Millisecond
	b.Now = func() time.Time { return time.Now().Add(time.Hour) } // the first version is settled
	if _, err := b.Read(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	b.Now = nil

	done := make(chan error, 1)
	go func() {
		f, err := os.OpenFile(file, os.O_WRONLY|os.O_TRUNC, 0) // > "$zn_conf"
		if err != nil {
			done <- err
			return
		}
		defer f.Close()
		for _, l := range strings.SplitAfter(full(2), "\n") {
			if _, err := f.WriteString(l); err != nil {
				done <- err
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		done <- nil
	}()
	putOff := 0
	for running := true; running; {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			running = false
		default:
		}
		rrs, err := b.Read(context.Background(), ref)
		switch {
		case errors.Is(err, ErrUnsettled):
			putOff++
		case err != nil:
			t.Errorf("read failed instead of being put off: %v", err)
		case len(rrs) != records+2:
			t.Fatalf("a half-written zone was read: %d of %d records", len(rrs), records+2)
		}
	}
	if putOff == 0 {
		t.Fatal("no read was put off while the file was written")
	}
	time.Sleep(600 * time.Millisecond)
	rrs, err := b.Read(context.Background(), ref)
	if err != nil || len(rrs) != records+2 || rrs[0].Data[2].Text != "2" {
		t.Fatalf("after the rewrite: %d records, %v", len(rrs), err)
	}
}
