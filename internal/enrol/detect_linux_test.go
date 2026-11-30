//go:build linux

package enrol

import (
	"os"
	"path/filepath"
	"testing"
)

// Plesk on Debian 12, as measured on Plesk Obsidian 18.0.82: /etc/named.conf
// is Plesk's link into /var/named/run-root (no /etc/sysconfig/named, no
// named-chroot.service), and Debian's own /etc/bind/named.conf is unused.
func TestDetectSourcePleskDebianLink(t *testing.T) {
	withRoot(t, map[string]string{
		"/var/named/run-root/etc/named.conf": "options { directory \"/var\"; };",
		"/etc/bind/named.conf":               "",
		"/etc/default/named":                 "OPTIONS=\" -t /var/named/run-root  -c /etc/named.conf -u bind -n 2\"\n",
	})
	if err := os.Symlink(filepath.Join(Root, "var/named/run-root/etc/named.conf"), filepath.Join(Root, "etc/named.conf")); err != nil {
		t.Fatal(err)
	}
	d, err := DetectSource()
	if err != nil {
		t.Fatal(err)
	}
	if d.ZonesFile != "/var/named/run-root/etc/named.conf" || d.Chroot != "/var/named/run-root" {
		t.Fatalf("got ZONES_FILE %s CHROOT %q", d.ZonesFile, d.Chroot)
	}
}
