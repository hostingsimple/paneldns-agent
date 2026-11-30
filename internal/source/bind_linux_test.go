//go:build linux

package source

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/safefs"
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

// D-44 (the second review's R2-4, the first's L-7): an $INCLUDE target is
// read below its allowed root without following a link at any component
// under that root, by the pre-check and by the built-in parser, so a link
// put in a zone directory can't make the reader open a file elsewhere.
func TestIncludeLinksRefused(t *testing.T) {
	for _, tt := range []struct {
		name  string
		setup func(t *testing.T, zones, outside string)
		ok    bool
	}{
		{"plain file", func(t *testing.T, zones, _ string) {
			mkdir(t, zones+"/inc")
			write(t, zones+"/inc/www.db", "www 300 IN A 192.0.2.80\n")
		}, true},
		{"link to a file outside", func(t *testing.T, zones, outside string) {
			mkdir(t, zones+"/inc")
			symlink(t, outside+"/secret", zones+"/inc/www.db")
		}, false},
		{"link to a file inside", func(t *testing.T, zones, _ string) {
			mkdir(t, zones+"/inc")
			write(t, zones+"/real.db", "www 300 IN A 192.0.2.80\n")
			symlink(t, zones+"/real.db", zones+"/inc/www.db")
		}, false},
		{"linked directory", func(t *testing.T, zones, outside string) {
			mkdir(t, outside+"/inc")
			write(t, outside+"/inc/www.db", "www 300 IN A 192.0.2.80\n")
			symlink(t, outside+"/inc", zones+"/inc")
		}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			base := t.TempDir()
			zones, outside := base+"/zones", base+"/outside"
			mkdir(t, zones)
			mkdir(t, outside)
			write(t, outside+"/secret", "secret 300 IN TXT \"not for the agent\"\n")
			write(t, zones+"/example.com.db", "$TTL 300\n@ IN SOA ns1.example.com. h.example.com. 1 3600 600 86400 300\n@ IN NS ns1.example.com.\n$INCLUDE inc/www.db\n")
			write(t, zones+"/named.conf", "options { directory \""+zones+"\"; };\nzone \"example.com\" { type master; file \""+zones+"/example.com.db\"; };\n")
			tt.setup(t, zones, outside)
			b := &BIND{ConfFile: zones + "/named.conf", NoCompilezone: true}
			l, err := b.List(context.Background())
			if err != nil || len(l.Zones) != 1 {
				t.Fatalf("list: %v %+v", err, l)
			}
			rrs, err := b.Read(context.Background(), l.Zones[0])
			if tt.ok {
				if err != nil || len(rrs) != 3 {
					t.Fatalf("read: %v (%d records)", err, len(rrs))
				}
				return
			}
			if err == nil || !errors.Is(err, safefs.ErrLink) && !strings.Contains(err.Error(), "symbolic link") {
				t.Fatalf("a linked $INCLUDE was read: %v %v", err, rrs)
			}
			if strings.Contains(err.Error(), "not for the agent") {
				t.Fatalf("the link's target is in the error: %v", err)
			}
		})
	}
	// The built-in parser's own reader, past the pre-check (a link swapped in
	// after it): refused there too.
	base := t.TempDir()
	write(t, base+"/secret", "x")
	mkdir(t, base+"/z")
	symlink(t, base+"/secret", base+"/z/inc.db")
	if _, err := (&BIND{}).readInclude(base+"/z", base+"/z/inc.db"); !errors.Is(err, safefs.ErrLink) {
		t.Fatalf("readInclude followed a link: %v", err)
	}
}

func mkdir(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func symlink(t *testing.T, target, p string) {
	t.Helper()
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
}
