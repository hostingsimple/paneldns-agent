package source

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeClock is the settle window's clock in tests.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Add(d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
	return c.t
}

func settleZone(t *testing.T, m memFS, b *BIND) ZoneRef {
	t.Helper()
	l, err := b.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, z := range l.Zones {
		if z.Name == "example.com" {
			return z
		}
	}
	t.Fatal("example.com not listed")
	return ZoneRef{}
}

// D-46: a zone whose file, journal or $INCLUDE changed less than the settle
// window ago is put off (ErrUnsettled), and read once it has been still.
func TestBINDSettleWindow(t *testing.T) {
	written := time.Unix(1795000000, 0) // newFS's mtimes
	for _, tt := range []struct {
		name    string
		change  func(m memFS, at time.Time)
		after   time.Duration // how long after the change the read is
		settled bool
	}{
		{"zone file just written", func(m memFS, at time.Time) { m["/var/named/example.com.db"].mtime = at }, time.Second, false},
		{"zone file still for the window", func(m memFS, at time.Time) { m["/var/named/example.com.db"].mtime = at }, 3 * time.Second, true},
		{"include just written", func(m memFS, at time.Time) { m["/var/named/inc/www.db"].mtime = at }, 2 * time.Second, false},
		{"journal just written", func(m memFS, at time.Time) {
			m.put("/var/named/example.com.db.jnl", "x")
			m["/var/named/example.com.db.jnl"].mtime = at
		}, 0, false},
		// A file time far ahead is a clock set back, not a write: waiting
		// for it would stop the zone until the clock caught up.
		{"clock set back an hour", func(m memFS, at time.Time) { m["/var/named/example.com.db"].mtime = at.Add(time.Hour) }, 0, true},
		{"slightly in the future", func(m memFS, at time.Time) { m["/var/named/example.com.db"].mtime = at.Add(time.Second) }, 0, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := newFS()
			clock := &fakeClock{t: written.Add(time.Hour)}
			b := m.bind(&BIND{ConfFile: "/etc/named.conf", NoCompilezone: true, Settle: 3 * time.Second, Now: clock.Now})
			tt.change(m, clock.Now())
			clock.Add(tt.after)
			ref := settleZone(t, m, b)
			_, err := b.Read(context.Background(), ref)
			if tt.settled {
				if err != nil && !strings.Contains(err.Error(), "journal") {
					t.Fatalf("settled zone not read: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrUnsettled) {
				t.Fatalf("read %v, want ErrUnsettled", err)
			}
		})
	}
}

// Settle 0 turns the window off; the check during the read still holds.
func TestBINDSettleOff(t *testing.T) {
	m := newFS()
	clock := &fakeClock{t: time.Unix(1795000000, 0)}
	b := m.bind(&BIND{ConfFile: "/etc/named.conf", NoCompilezone: true, Now: clock.Now})
	if _, err := b.Read(context.Background(), settleZone(t, m, b)); err != nil {
		t.Fatalf("window off, just-written zone not read: %v", err)
	}
}

// D-46: a read during which the zone file changed is discarded, whether the
// read itself succeeded (a cut-short file that still parses: SOA and NS,
// already with the new serial) or failed (named-compilezone's "has no NS
// records"), never reported as the zone's content or as a read failure.
func TestBINDDiscardsReadThatRaced(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("compile fails %v", fail), func(t *testing.T) {
			m := newFS()
			b := m.bind(&BIND{ConfFile: "/etc/named.conf", Compilezone: "/usr/sbin/named-compilezone"})
			b.Run = func(ctx context.Context, argv []string) ([]byte, []byte, error) {
				// The panel appends a record while named-compilezone reads.
				f := m["/var/named/example.com.db"]
				f.data += "mail IN A 192.0.2.25\n"
				f.mtime = f.mtime.Add(time.Millisecond)
				if fail {
					return nil, []byte("zone example.com/IN: has no NS records"), errors.New("exit status 1")
				}
				return []byte("example.com. 300 IN SOA ns1.example.com. h.example.com. 2026112002 3600 900 604800 300\nexample.com. 300 IN NS ns1.example.com.\n"), nil, nil
			}
			_, err := b.Read(context.Background(), settleZone(t, m, b))
			if !errors.Is(err, ErrUnsettled) || !strings.Contains(err.Error(), "changed while it was read") {
				t.Fatalf("raced read: %v, want ErrUnsettled", err)
			}
			// Nothing changes during the next read: it is taken.
			b.Run = func(ctx context.Context, argv []string) ([]byte, []byte, error) {
				return []byte("example.com. 300 IN SOA ns1.example.com. h.example.com. 2026112002 3600 900 604800 300\nexample.com. 300 IN NS ns1.example.com.\nmail.example.com. 300 IN A 192.0.2.25\n"), nil, nil
			}
			if rrs, err := b.Read(context.Background(), settleZone(t, m, b)); err != nil || len(rrs) != 3 {
				t.Fatalf("still zone: %d records, %v", len(rrs), err)
			}
		})
	}
}

// A file that appears, goes away or is replaced (a new inode on Linux,
// here a new size) during the read is a change too; a zone file that is
// missing before and after is still the read failure it always was (D-11:
// retried every scan, never a deletion).
func TestBINDMissingZoneFileIsAReadError(t *testing.T) {
	m := newFS()
	b := m.bind(&BIND{ConfFile: "/etc/named.conf", NoCompilezone: true, Settle: 3 * time.Second})
	ref := settleZone(t, m, b)
	delete(m, "/var/named/example.com.db")
	_, err := b.Read(context.Background(), ref)
	if err == nil || errors.Is(err, ErrUnsettled) {
		t.Fatalf("missing zone file: %v, want a read error", err)
	}
}

// The task's case: a zone file rewritten slowly, in place, by another
// goroutine (HestiaCP truncates the file and appends one record per loop
// iteration; 23 records took 7.3 s, measured 2026-11-30) is never read
// mid-write. The clock is the test's: each append stamps the file with it
// and moves it on by 300 ms, so the result doesn't depend on scheduling.
func TestBINDSlowRewriteNeverReadMidWrite(t *testing.T) {
	const records = 23
	full := func(serial int) string {
		var s strings.Builder
		fmt.Fprintf(&s, "$TTL 300\n@ IN SOA ns1.example.com. h.example.com. %d 3600 900 604800 300\n@ IN NS ns1\n", serial)
		for i := 0; i < records; i++ {
			fmt.Fprintf(&s, "r%d IN A 192.0.2.%d\n", i, i+1)
		}
		return s.String()
	}
	var mu sync.Mutex
	m := newFS()
	m.put("/var/named/example.com.db", full(1))
	clock := &fakeClock{t: time.Unix(1795000000, 0).Add(time.Hour)}
	b := m.bind(&BIND{ConfFile: "/etc/named.conf", NoCompilezone: true, Settle: 3 * time.Second, Now: clock.Now})
	read, stat := b.ReadFile, b.Stat
	b.ReadFile = func(p string) ([]byte, error) { mu.Lock(); defer mu.Unlock(); return read(p) }
	b.Stat = func(p string) (fs.FileInfo, error) {
		mu.Lock()
		defer mu.Unlock()
		fi, err := stat(p)
		if err != nil {
			return nil, err
		}
		f := *fi.(fakeFI).f // a copy: the writer changes the file afterwards
		return fakeFI{p, &f}, nil
	}
	ref := settleZone(t, m, b)

	done := make(chan struct{})
	go func() {
		defer close(done)
		lines := strings.SplitAfter(full(2), "\n")
		mu.Lock()
		m["/var/named/example.com.db"].data = "" // > "$zn_conf"
		m["/var/named/example.com.db"].mtime = clock.Now()
		mu.Unlock()
		for _, l := range lines {
			mu.Lock()
			f := m["/var/named/example.com.db"]
			f.data += l
			f.mtime = clock.Now()
			mu.Unlock()
			clock.Add(300 * time.Millisecond)
			time.Sleep(time.Millisecond)
		}
	}()
	accepted, putOff := 0, 0
	check := func() {
		rrs, err := b.Read(context.Background(), ref)
		switch {
		case errors.Is(err, ErrUnsettled):
			putOff++
		case err != nil:
			t.Errorf("read failed instead of being put off: %v", err)
		case len(rrs) != records+2:
			t.Errorf("a half-written zone was read: %d of %d records", len(rrs), records+2)
		default:
			accepted++
		}
	}
	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
			check()
		}
	}
	// Still for the window: read, complete, with the new serial.
	check()
	clock.Add(3 * time.Second)
	rrs, err := b.Read(context.Background(), ref)
	if err != nil || len(rrs) != records+2 || len(rrs[0].Data) < 3 || rrs[0].Data[2].Text != "2" {
		t.Fatalf("after the rewrite: %d records, %v", len(rrs), err)
	}
	if putOff == 0 {
		t.Fatal("no read was put off while the file was written")
	}
	t.Logf("%d reads put off, %d accepted while writing", putOff, accepted)
}
