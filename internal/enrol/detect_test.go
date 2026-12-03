package enrol

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func withRoot(t *testing.T, files map[string]string) {
	t.Helper()
	dir := t.TempDir()
	for p, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		os.MkdirAll(filepath.Dir(full), 0o755)
		os.WriteFile(full, []byte(content), 0o644)
	}
	Root = filepath.ToSlash(dir)
	t.Cleanup(func() { Root = "" })
}

func TestDetectSource(t *testing.T) {
	tests := []struct {
		name    string
		files   map[string]string
		source  string
		file    string
		chroot  string
		api     string
		key     string
		wantErr string
	}{
		{name: "rhel named", files: map[string]string{"/etc/named.conf": ""}, source: "bind", file: "/etc/named.conf"},
		{name: "debian named", files: map[string]string{"/etc/bind/named.conf": ""}, source: "bind", file: "/etc/bind/named.conf"},
		{name: "sysconfig chroot", files: map[string]string{
			"/etc/sysconfig/named":                 "ROOTDIR=\"/var/named/run-root\"\n",
			"/var/named/run-root/etc/named.conf":   "",
			"/etc/named.conf.placeholder-not-used": "",
		}, source: "bind", file: "/var/named/run-root/etc/named.conf", chroot: "/var/named/run-root"},
		{name: "named-chroot unit", files: map[string]string{
			"/etc/systemd/system/multi-user.target.wants/named-chroot.service": "",
			"/var/named/chroot/etc/named.conf":                                 "",
			"/etc/named.conf":                                                  "",
		}, source: "bind", file: "/var/named/chroot/etc/named.conf", chroot: "/var/named/chroot"},
		{name: "pdns bind backend", files: map[string]string{
			"/etc/pdns/pdns.conf": "launch=bind\nbind-config=/etc/named.conf\n",
			"/etc/named.conf":     "",
		}, source: "bind", file: "/etc/named.conf"},
		{name: "pdns api", files: map[string]string{
			"/etc/powerdns/pdns.conf":     "api=yes\napi-key=plainkey\nwebserver-address=0.0.0.0\nwebserver-port=8082\ninclude-dir=/etc/powerdns/pdns.d\n",
			"/etc/powerdns/pdns.d/x.conf": "webserver-port=8083\n",
		}, source: "powerdns-api", api: "http://127.0.0.1:8083", key: "plainkey"},
		{name: "pdns api off", files: map[string]string{"/etc/powerdns/pdns.conf": "api=no\n"}, wantErr: "api=no"},
		{name: "pdns hashed key", files: map[string]string{"/etc/powerdns/pdns.conf": "api=yes\napi-key=$scrypt$ln=10,p=1,r=8$abc\n"}, wantErr: "hashed"},
		{name: "pdns non-loopback", files: map[string]string{"/etc/powerdns/pdns.conf": "api=yes\napi-key=k\nwebserver-address=192.0.2.5\n"}, wantErr: "loopback"},
		{name: "nothing", files: map[string]string{}, wantErr: "no named.conf"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withRoot(t, tt.files)
			d, err := DetectSource()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("want %q, got %v (%+v)", tt.wantErr, err, d)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if d.ZoneSource != tt.source || d.ZonesFile != tt.file || d.Chroot != tt.chroot || d.PDNSAPIURL != tt.api || d.PDNSAPIKey != tt.key {
				t.Fatalf("got %+v", d)
			}
		})
	}
}

// P1 on fusion: a stale DirectAdmin /etc/named.conf next to the /etc/bind/named.conf the running
// named (no -c) reads by its compiled-in default.
func TestDetectSourcePrefersRunningNamed(t *testing.T) {
	stubVersion := func(t *testing.T, out string) {
		t.Helper()
		old := namedVersionOutput
		namedVersionOutput = func() ([]byte, error) { return []byte(out), nil }
		t.Cleanup(func() { namedVersionOutput = old })
	}
	tests := []struct {
		name, cmdline, version, want, note string
	}{
		{"compiled-in default", "/usr/sbin/named\x00-f\x00-u\x00bind\x00",
			"BIND 9.18.39-0ubuntu0.24.04.9-Ubuntu\n  named configuration:  /etc/bind/named.conf\n  rndc configuration:   /etc/bind/rndc.conf\n",
			"/etc/bind/named.conf", "also found, not used: /etc/named.conf"},
		{"explicit -c", "/usr/sbin/named\x00-u\x00named\x00-c\x00/etc/named.conf\x00",
			"  named configuration:  /etc/bind/named.conf\n", "/etc/named.conf", "also found, not used: /etc/bind/named.conf"},
		{"joined -c", "named\x00-c/etc/bind/named.conf\x00", "", "/etc/bind/named.conf", "(named -c)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withRoot(t, map[string]string{
				"/etc/named.conf":      "options { directory \"/var/named\"; };",
				"/etc/bind/named.conf": "",
				"/proc/2831/comm":      "named\n",
				"/proc/2831/cmdline":   tt.cmdline,
				"/proc/2831/status":    "Name:\tnamed\nUid:\t0\t0\t0\t0\n",
				"/proc/77/comm":        "sshd\n",
			})
			stubVersion(t, tt.version)
			d, err := DetectSource()
			if err != nil {
				t.Fatal(err)
			}
			if d.ZoneSource != "bind" || d.ZonesFile != tt.want {
				t.Fatalf("got %s %s, want bind %s", d.ZoneSource, d.ZonesFile, tt.want)
			}
			if !strings.Contains(strings.Join(d.Notes, "\n"), tt.note) {
				t.Fatalf("notes %q lack %q", d.Notes, tt.note)
			}
		})
	}
}

// A local user can start a process called "named" with a -c of their own;
// only a named running as root or as the named/bind user counts. Here the
// real named (no -c, Debian) runs as bind and an impostor as uid 1001.
func TestDetectSourceIgnoresImpostorNamed(t *testing.T) {
	withRoot(t, map[string]string{
		"/etc/passwd":             "root:x:0:0::/root:/bin/sh\nbind:x:113:118::/var/cache/bind:/usr/sbin/nologin\nmallory:x:1001:1001::/home/mallory:/bin/bash\n",
		"/etc/bind/named.conf":    "",
		"/home/mallory/evil.conf": "zone \"example.com\" { type primary; file \"/etc/shadow\"; };",
		"/proc/1001/comm":         "named\n",
		"/proc/1001/cmdline":      "/home/mallory/named\x00-c\x00/home/mallory/evil.conf\x00",
		"/proc/1001/status":       "Name:\tnamed\nUid:\t1001\t1001\t1001\t1001\n",
		"/proc/2831/comm":         "named\n",
		"/proc/2831/cmdline":      "/usr/sbin/named\x00-f\x00-u\x00bind\x00",
		"/proc/2831/status":       "Name:\tnamed\nUid:\t113\t113\t113\t113\n",
	})
	old := namedVersionOutput
	namedVersionOutput = func() ([]byte, error) { return []byte("  named configuration:  /etc/bind/named.conf\n"), nil }
	t.Cleanup(func() { namedVersionOutput = old })
	d, err := DetectSource()
	if err != nil {
		t.Fatal(err)
	}
	if d.ZonesFile != "/etc/bind/named.conf" {
		t.Fatalf("ZONES_FILE %s: an impostor named chose the config", d.ZonesFile)
	}
}

func TestDetectSourceNamedNotRunningNotesTheChoice(t *testing.T) {
	withRoot(t, map[string]string{"/etc/named.conf": "", "/etc/bind/named.conf": "", "/proc/77/comm": "sshd\n"})
	d, err := DetectSource()
	if err != nil {
		t.Fatal(err)
	}
	if d.ZonesFile != "/etc/named.conf" || !strings.Contains(strings.Join(d.Notes, "\n"), "check ZONES_FILE") {
		t.Fatalf("got %s, notes %q", d.ZonesFile, d.Notes)
	}
}

// pdns.conf is read as PowerDNS reads it (arguments.cc): a bare boolean key
// ("api") is on, only "no" and "off" are off, and a "#" after white space
// starts a comment. Values PowerDNS reads as on that look meant as off are
// refused, and the refusal says whether api was missing or off.
func TestDetectSourcePowerDNSAPISwitch(t *testing.T) {
	const rest = "api-key=plainkey\nwebserver-port=8081\n"
	tests := []struct {
		name, apiLine string
		want          string // "" = on; else part of the error
	}{
		{"bare api", "api\n", ""},
		{"bare api with spaces", "  api  \n", ""},
		{"api=yes", "api=yes\n", ""},
		{"api = yes with spaces", "api = yes\n", ""},
		{"api=YES", "api=YES\n", ""},
		{"api=true", "api=true\n", ""},
		{"api=1", "api=1\n", ""},
		{"trailing comment", "api=yes  # on\n", ""},
		{"trailing comment after a tab", "api=yes\t# on\n", ""},
		{"bare api, trailing comment", "api # enable\n", ""},
		{"continued line", "api=\\\nyes\n", ""},
		{"api=no", "api=no\n", "HTTP API is off (api=no)"},
		{"api=off", "api=off\n", "HTTP API is off (api=off)"},
		{"api=no, trailing comment", "api=no # disabled\n", "HTTP API is off (api=no)"},
		{"hash in the value is not a comment", "api=no#x\n", "api=no#x, which PowerDNS reads as on"},
		{"api=false", "api=false\n", "api=false, which PowerDNS reads as on"},
		{"api=0", "api=0\n", "api=0, which PowerDNS reads as on"},
		{"api=No", "api=No\n", "api=No, which PowerDNS reads as on"},
		{"commented # api", "# api\n", "doesn't set api"},
		{"commented #api=yes", "#api=yes\n", "doesn't set api"},
		{"absent", "", "doesn't set api"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withRoot(t, map[string]string{"/etc/powerdns/pdns.conf": tt.apiLine + rest})
			d, err := DetectSource()
			if tt.want != "" {
				if err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Fatalf("want an error with %q, got %v (%+v)", tt.want, err, d)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if d.ZoneSource != "powerdns-api" || d.PDNSAPIURL != "http://127.0.0.1:8081" || d.PDNSAPIKey != "plainkey" {
				t.Fatalf("got %+v", d)
			}
		})
	}
	// Comments after other values too.
	withRoot(t, map[string]string{"/etc/powerdns/pdns.conf": "api=yes\napi-key=plainkey # the key\nwebserver-address=127.0.0.1 # loopback\n"})
	if d, err := DetectSource(); err != nil || d.PDNSAPIKey != "plainkey" || d.PDNSAPIURL != "http://127.0.0.1:8081" {
		t.Fatalf("got %+v %v", d, err)
	}
}

// A bare boolean in an include-dir file overrides an earlier api=no, as it
// does in PowerDNS (later settings win).
func TestDetectSourcePowerDNSBareAPIInIncludeDir(t *testing.T) {
	withRoot(t, map[string]string{
		"/etc/powerdns/pdns.conf":       "api=no\napi-key=plainkey\ninclude-dir=/etc/powerdns/pdns.d\n",
		"/etc/powerdns/pdns.d/api.conf": "api\n",
	})
	d, err := DetectSource()
	if err != nil {
		t.Fatal(err)
	}
	if d.ZoneSource != "powerdns-api" {
		t.Fatalf("got %+v", d)
	}
}

// Plesk on Debian 12 (Plesk Obsidian 18.0.82, measured): named runs as
// `named -f -t /var/named/run-root -c /etc/named.conf -u bind -n 2`, so its
// config is /var/named/run-root/etc/named.conf, while Debian's own unused
// /etc/bind/named.conf sits beside it. Without Plesk's /etc/named.conf link
// (here absent) the running named's -t still gives the chroot.
func TestDetectSourceRunningNamedChroot(t *testing.T) {
	stub := func(t *testing.T, out string) {
		t.Helper()
		old := namedVersionOutput
		namedVersionOutput = func() ([]byte, error) { return []byte(out), nil }
		t.Cleanup(func() { namedVersionOutput = old })
	}
	tests := []struct{ name, cmdline, version, chroot string }{
		{"plesk -t -c", "/usr/sbin/named\x00-f\x00-t\x00/var/named/run-root\x00-c\x00/etc/named.conf\x00-u\x00bind\x00-n\x002\x00", "", "/var/named/run-root"},
		{"joined -t", "/usr/sbin/named\x00-t/var/named/run-root/\x00-c/etc/named.conf\x00", "", "/var/named/run-root"},
		{"-t and the default config", "/usr/sbin/named\x00-t\x00/var/named/run-root\x00-u\x00bind\x00", "  named configuration:  /etc/named.conf\n", "/var/named/run-root"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withRoot(t, map[string]string{
				"/var/named/run-root/etc/named.conf": "options { directory \"/var\"; };",
				"/etc/bind/named.conf":               "",
				"/etc/passwd":                        "root:x:0:0::/root:/bin/sh\nbind:x:106:114::/var/cache/bind:/usr/sbin/nologin\n",
				"/proc/40488/comm":                   "named\n",
				"/proc/40488/cmdline":                tt.cmdline,
				"/proc/40488/status":                 "Name:\tnamed\nUid:\t106\t106\t106\t106\n",
			})
			stub(t, tt.version)
			d, err := DetectSource()
			if err != nil {
				t.Fatal(err)
			}
			if d.ZonesFile != "/var/named/run-root/etc/named.conf" || d.Chroot != tt.chroot {
				t.Fatalf("got ZONES_FILE %s CHROOT %q, want /var/named/run-root/etc/named.conf %q (notes %q)", d.ZonesFile, d.Chroot, tt.chroot, d.Notes)
			}
			if !strings.Contains(strings.Join(d.Notes, "\n"), "chrooted in /var/named/run-root") {
				t.Fatalf("notes %q don't name the chroot", d.Notes)
			}
		})
	}
}

// A -t of "/" or a relative one is no chroot.
func TestNamedChroot(t *testing.T) {
	for in, want := range map[string]string{"": "", "/": "", "//": "", "run-root": "", "/var/named/run-root/": "/var/named/run-root", "/var/named/../named/run-root": "/var/named/run-root"} {
		if got := namedChroot(in); got != want {
			t.Errorf("namedChroot(%q) = %q, want %q", in, got, want)
		}
	}
}

// D-49: root records in the zone list whether PowerDNS's bind backend reads
// the named.conf the list was made from.
func TestPowerDNSBindReads(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  bool
	}{
		{"cpanel", map[string]string{"/etc/pdns/pdns.conf": "launch=bind\nbind-config=/etc/named.conf\n"}, true},
		{"named instance", map[string]string{"/etc/pdns/pdns.conf": "launch=gmysql,bind:main\nbind-config=/etc/named.conf\n"}, true},
		{"launch+=", map[string]string{"/etc/powerdns/pdns.conf": "launch=gmysql\nlaunch+=bind\nbind-config=/etc//named.conf\n"}, true},
		{"other named.conf", map[string]string{"/etc/pdns/pdns.conf": "launch=bind\nbind-config=/etc/pdns/named.conf\n"}, false},
		{"bind-config but no bind backend", map[string]string{"/etc/pdns/pdns.conf": "launch=gmysql\nbind-config=/etc/named.conf\n"}, false},
		{"commented out", map[string]string{"/etc/pdns/pdns.conf": "# launch=bind\nbind-config=/etc/named.conf\n"}, false},
		{"no pdns.conf", map[string]string{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withRoot(t, tt.files)
			if got := PowerDNSBindReads("/etc/named.conf"); got != tt.want {
				t.Fatalf("PowerDNSBindReads = %v, want %v", got, tt.want)
			}
		})
	}
}
