package namedconf

import (
	"strings"
	"testing"
)

// Review L-10: one file included many times at every level multiplies the
// work with depth (no loop, so loop detection doesn't stop it). A load is
// capped at MaxFiles files and MaxTotalBytes bytes.
func TestLoadCapsTotalIncludes(t *testing.T) {
	main := strings.Repeat(`include "/etc/a.conf";`+"\n", 40)
	a := strings.Repeat(`include "/etc/b.conf";`+"\n", 40)
	b := `options { directory "/var/named"; };` + "\n"
	f := fakeFS{"/etc/named.conf": &main, "/etc/a.conf": &a, "/etc/b.conf": &b}
	_, err := f.loader("").Load("/etc/named.conf")
	if err == nil || !strings.Contains(err.Error(), "through includes") {
		t.Fatalf("1,641 files loaded: %v", err)
	}
	// A normal number of includes still loads.
	few := strings.Repeat(`include "/etc/b.conf";`+"\n", 3)
	f = fakeFS{"/etc/named.conf": &few, "/etc/b.conf": &b}
	if _, err := f.loader("").Load("/etc/named.conf"); err != nil {
		t.Fatal(err)
	}
}
