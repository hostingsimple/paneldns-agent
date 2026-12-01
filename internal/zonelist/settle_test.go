package zonelist

import (
	"errors"
	"fmt"
	"io/fs"
	"math/rand"
	"os"
	"path"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/namedconf"
)

// fakeFS is named.conf and its includes in memory, with the stamps a stat
// shows (size and mtime; no ctime or inode, as off Linux), a clock, and a
// hook run on every look at a file: the panel's writes happen there, so a
// test can put them between the stat and the read of a file.
type fakeFS struct {
	files map[string]*fakeFile
	now   time.Time
	hook  func()
}

type fakeFile struct {
	data  string
	mtime time.Time
}

type fakeInfo struct {
	name string
	f    *fakeFile
}

func (i fakeInfo) Name() string       { return path.Base(i.name) }
func (i fakeInfo) Size() int64        { return int64(len(i.f.data)) }
func (i fakeInfo) Mode() fs.FileMode  { return 0o644 }
func (i fakeInfo) ModTime() time.Time { return i.f.mtime }
func (i fakeInfo) IsDir() bool        { return false }
func (i fakeInfo) Sys() any           { return nil }

func (f *fakeFS) look() {
	if f.hook != nil {
		f.hook()
	}
}

func (f *fakeFS) write(p, data string) {
	f.files[p] = &fakeFile{data: data, mtime: f.now}
}

func (f *fakeFS) stat(p string) (fs.FileInfo, error) {
	f.look()
	ff, ok := f.files[p]
	if !ok {
		return nil, &fs.PathError{Op: "stat", Path: p, Err: fs.ErrNotExist}
	}
	return fakeInfo{p, ff}, nil
}

func (f *fakeFS) loader() *namedconf.Loader {
	return &namedconf.Loader{
		ReadFile: func(p string) ([]byte, error) {
			f.look()
			ff, ok := f.files[p]
			if !ok {
				return nil, &fs.PathError{Op: "open", Path: p, Err: os.ErrNotExist}
			}
			return []byte(ff.data), nil
		},
		Glob: func(pattern string) ([]string, error) {
			f.look()
			var out []string
			for p := range f.files {
				if ok, _ := path.Match(pattern, p); ok {
					out = append(out, p)
				}
			}
			sort.Strings(out)
			return out, nil
		},
	}
}

func (f *fakeFS) settle(window time.Duration) Settle {
	return Settle{Window: window, Stat: f.stat, Now: func() time.Time { return f.now }}
}

const ispMain = "options { directory \"/var/cache/bind\"; };\ninclude \"/etc/bind/named.conf.local\";\n"

// ispLocal is named.conf.local as ISPConfig writes it: one zone statement
// per zone, its file /etc/bind/pri.<zone>.
func ispLocal(n int) string {
	var b strings.Builder
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&b, "zone \"isp%d.test\" {\n\ttype master;\n\tallow-transfer {none;};\n\tfile \"/etc/bind/pri.isp%d.test\";\n};\n\n", i, i)
	}
	return b.String()
}

func newISPConfigFS(n int) *fakeFS {
	f := &fakeFS{files: map[string]*fakeFile{}, now: time.Unix(1795000000, 0)}
	f.write("/etc/bind/named.conf", ispMain)
	f.write("/etc/bind/named.conf.local", ispLocal(n))
	f.now = f.now.Add(time.Hour)
	return f
}

// D-48: ISPConfig truncates named.conf.local and writes it again in
// place. A read that lands in the truncated moment has none of its zones;
// the re-stat after the parse sees the file change and the list is never
// fit to write.
func TestBuildSettledTruncatedMidRead(t *testing.T) {
	f := newISPConfigFS(3)
	const local = "/etc/bind/named.conf.local"
	full := f.files[local].data
	// The panel truncates the file right after the helper stamped it, and
	// finishes its write after the read.
	stamped := false
	f.hook = func() {
		f.now = f.now.Add(time.Millisecond)
		switch {
		case !stamped:
		case f.files[local].data == full:
			f.write(local, "") // truncated: the read below gets nothing
		default:
			f.write(local, full) // written again: the re-stat sees it
		}
	}
	orig := f.stat
	stat := func(p string) (fs.FileInfo, error) {
		fi, err := orig(p)
		if p == local && !stamped {
			stamped = true
		}
		return fi, err
	}
	s := Settle{Window: time.Second, Stat: stat, Now: func() time.Time { return f.now }}
	lst, err := BuildSettled(f.loader(), s, "/etc/bind/named.conf", "", "")
	var u *Unsettled
	if !errors.As(err, &u) || !errors.Is(err, ErrUnsettled) || !u.During || u.Path != local {
		t.Fatalf("err %v (%#v), list %v", err, u, names(lst))
	}
	if len(lst.Zones) != 0 {
		t.Fatalf("the read was meant to land in the truncated moment: %v", names(lst))
	}
}

// D-48: a file truncated and not yet written again when it is stamped and
// read looks the same before and after; the settle window is what holds
// it: changed less than the window ago, the list is not used. Once the
// files have been still for the window the list is read.
func TestBuildSettledWindow(t *testing.T) {
	f := newISPConfigFS(3)
	f.write("/etc/bind/named.conf.local", "") // just truncated
	lst, err := BuildSettled(f.loader(), f.settle(time.Second), "/etc/bind/named.conf", "", "")
	var u *Unsettled
	if !errors.As(err, &u) || u.During || u.Path != "/etc/bind/named.conf.local" || u.Wait != time.Second {
		t.Fatalf("err %v (%#v), list %v", err, u, names(lst))
	}
	f.now = f.now.Add(400 * time.Millisecond)
	f.write("/etc/bind/named.conf.local", ispLocal(3)) // written
	f.now = f.now.Add(300 * time.Millisecond)
	if _, err := BuildSettled(f.loader(), f.settle(time.Second), "/etc/bind/named.conf", "", ""); !errors.As(err, &u) || u.Wait != 700*time.Millisecond {
		t.Fatalf("err %v (%#v)", err, u)
	}
	f.now = f.now.Add(700 * time.Millisecond)
	lst, err = BuildSettled(f.loader(), f.settle(time.Second), "/etc/bind/named.conf", "", "")
	if err != nil || len(lst.Zones) != 3 || lst.Error != "" {
		t.Fatalf("err %v, list %v %s", err, names(lst), lst.Error)
	}
	// A clock set back (a file time far in the future) doesn't hold it.
	f.now = f.now.Add(-time.Hour)
	if _, err := BuildSettled(f.loader(), f.settle(time.Second), "/etc/bind/named.conf", "", ""); err != nil {
		t.Fatalf("clock set back: %v", err)
	}
}

// D-48: an include matched by a pattern that appears during the read, and
// an include that goes away, are changes too.
func TestBuildSettledIncludesComeAndGo(t *testing.T) {
	f := newISPConfigFS(1)
	f.write("/etc/bind/named.conf", ispMain+"include \"/etc/bind/zones.d/*.conf\";\n")
	f.write("/etc/bind/zones.d/a.conf", "zone \"a.test\" { type master; file \"/etc/bind/pri.a.test\"; };\n")
	f.now = f.now.Add(time.Hour)
	reads := 0
	f.hook = func() {
		reads++
		if reads == 6 { // after the pattern was matched
			f.write("/etc/bind/zones.d/b.conf", "zone \"b.test\" { type master; file \"/etc/bind/pri.b.test\"; };\n")
		}
	}
	if _, err := BuildSettled(f.loader(), f.settle(time.Second), "/etc/bind/named.conf", "", ""); !errors.Is(err, ErrUnsettled) {
		t.Fatalf("a new include during the read: %v", err)
	}
	f.hook = nil
	f.now = f.now.Add(time.Hour)
	lst, err := BuildSettled(f.loader(), f.settle(time.Second), "/etc/bind/named.conf", "", "")
	got := names(lst)
	sort.Strings(got)
	if err != nil || strings.Join(got, ",") != "a.test,b.test,isp1.test" {
		t.Fatalf("err %v, list %v", err, names(lst))
	}
	// named.conf.local removed during the read.
	reads = 0
	f.hook = func() {
		reads++
		if reads == 5 { // after it was read
			delete(f.files, "/etc/bind/named.conf.local")
		}
	}
	if _, err := BuildSettled(f.loader(), f.settle(time.Second), "/etc/bind/named.conf", "", ""); !errors.Is(err, ErrUnsettled) {
		t.Fatalf("an include removed during the read: %v", err)
	}
}

// D-48, as measured on the ISPConfig lab box (2,537 reads over 55
// rewrites, none caught mid-write): a panel rewriting named.conf.local in
// place, truncating it and writing it back in pieces, at random moments
// between and during the helper's reads (simulated, so every interleaving
// is reachable and the test is quick and repeatable). Every list fit to
// write has every zone.
func TestBuildSettledStress(t *testing.T) {
	const zones, rounds = 40, 3000
	f := newISPConfigFS(zones)
	const local = "/etc/bind/named.conf.local"
	full := ispLocal(zones)
	rng := rand.New(rand.NewSource(48))
	type event struct {
		at   time.Time
		data string
	}
	var queue []event
	schedule := func(from time.Time) {
		// Truncate, then write it back in pieces, each a few milliseconds
		// apart, sometimes much longer (a stalled writer), though never
		// longer than the window: a writer that pauses mid-write for longer
		// than any window can't be told from one that finished, which is
		// what the engine's second listing is for (D-48).
		t := from
		queue = append(queue, event{t, ""})
		cut := 0
		for cut < len(full) {
			cut = min(len(full), cut+1+rng.Intn(len(full)/2+1))
			gap := time.Duration(rng.Intn(5)) * time.Millisecond
			if rng.Intn(20) == 0 {
				gap = time.Duration(rng.Intn(900)) * time.Millisecond
			}
			t = t.Add(gap)
			queue = append(queue, event{t, full[:cut]})
		}
	}
	f.hook = func() {
		f.now = f.now.Add(time.Duration(rng.Intn(3000)) * time.Microsecond)
		for len(queue) > 0 && !queue[0].at.After(f.now) {
			f.files[local] = &fakeFile{data: queue[0].data, mtime: queue[0].at}
			queue = queue[1:]
		}
	}
	accepted, putOff, rewrites := 0, 0, 0
	for i := 0; i < rounds; i++ {
		if len(queue) == 0 && rng.Intn(3) == 0 {
			schedule(f.now.Add(time.Duration(rng.Intn(200)) * time.Millisecond))
			rewrites++
		}
		lst, err := BuildSettled(f.loader(), f.settle(time.Second), "/etc/bind/named.conf", "", "")
		switch {
		case errors.Is(err, ErrUnsettled):
			putOff++
		case err != nil:
			t.Fatal(err)
		case len(lst.Zones) != zones || lst.Error != "":
			t.Fatalf("round %d: a list fit to write has %d of %d zones (%s)", i, len(lst.Zones), zones, lst.Error)
		default:
			accepted++
		}
		f.now = f.now.Add(time.Duration(rng.Intn(1500)) * time.Millisecond)
	}
	if accepted == 0 || putOff == 0 || rewrites < 100 {
		t.Fatalf("%d accepted, %d put off over %d rewrites: the test no longer exercises both", accepted, putOff, rewrites)
	}
	t.Logf("%d reads over %d rewrites: %d accepted (all complete), %d put off", rounds, rewrites, accepted, putOff)
}
