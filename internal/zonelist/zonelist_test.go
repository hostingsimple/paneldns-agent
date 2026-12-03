package zonelist

import (
	"bytes"
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/hostingsimple/paneldns-agent/internal/namedconf"
)

// memLoader reads named.conf and its includes from files (host paths);
// a nil entry can't be read.
func memLoader(files map[string]*string, chroot string) *namedconf.Loader {
	return &namedconf.Loader{
		Chroot: chroot,
		ReadFile: func(p string) ([]byte, error) {
			s, ok := files[p]
			if !ok {
				return nil, os.ErrNotExist
			}
			if s == nil {
				return nil, os.ErrPermission
			}
			return []byte(*s), nil
		},
		Glob: func(pattern string) ([]string, error) {
			var out []string
			for p := range files {
				if ok, _ := path.Match(pattern, p); ok {
					out = append(out, p)
				}
			}
			return out, nil
		},
	}
}

func fixture(t *testing.T, name string) *string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "namedconf", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	return &s
}

func str(s string) *string { return &s }

func names(l *List) []string {
	var out []string
	for _, z := range l.Zones {
		out = append(out, z.Name)
	}
	return out
}

// TestNoSecretInTheList: whatever named.conf and its includes hold, the
// list has zone data only. Plesk's real named.conf (rndc key inline,
// controls), cPanel's (key in a separate include, controls), a key inside
// a view, `named-checkconf -p` output with its key, and a DirectAdmin-style
// key in an include that also declares zones; the secrets, key names,
// algorithms and the controls block never reach the output.
func TestNoSecretInTheList(t *testing.T) {
	const plesk = "/var/named/run-root"
	rndc := `key "rndc-key" { algorithm hmac-sha256; secret "Y3BhbmVsLXRlc3Qtc2VjcmV0"; };`
	tests := []struct {
		name    string
		files   map[string]*string
		conf    string
		chroot  string
		view    string
		zones   []string
		secrets []string
	}{
		{"plesk", map[string]*string{
			plesk + "/etc/named.conf":              fixture(t, "plesk-named.conf"),
			plesk + "/etc/named-user-options.conf": str("version \"none\";\n"),
		}, plesk + "/etc/named.conf", plesk, "", []string{"0.0.127.in-addr.arpa", "plesk-a.example"},
			[]string{"dGVzdC1vbmx5LW5vdC1hLXJlYWwta2V5", "rndc-key", "hmac-md5", "controls", "953"}},
		{"cpanel", map[string]*string{
			"/etc/named.conf":       fixture(t, "cpanel-named.conf"),
			"/etc/rndc.key":         &rndc,
			"/etc/named.conf.zones": fixture(t, "named.conf.zones"),
			"/etc/named.d/a.conf":   fixture(t, "glob-a.conf"),
		}, "/etc/named.conf", "", "", []string{"localhost", "0.0.127.in-addr.arpa", "example.com", "example.net", "included.example.com", "glob-a.example.com"},
			[]string{"Y3BhbmVsLXRlc3Qtc2VjcmV0", "rndc-key", "hmac-sha256", "controls", "953"}},
		{"key in a view", map[string]*string{
			"/etc/bind/named.conf": str(`view "external" { key "xfer" { algorithm hmac-sha512; secret "dmlldy1zZWNyZXQ="; };
zone "example.org" { type master; file "/var/cache/bind/example.org.db"; allow-transfer { key "xfer"; }; }; };`),
		}, "/etc/bind/named.conf", "", "", []string{"example.org"},
			[]string{"dmlldy1zZWNyZXQ=", "xfer", "hmac-sha512", "allow-transfer"}},
		{"named-checkconf -p", map[string]*string{
			"/etc/named.conf": fixture(t, "checkconf-p.conf"),
		}, "/etc/named.conf", "", "", []string{"example.com", "example.net"},
			[]string{"????", "rndc-key", "hmac-sha256"}},
		{"directadmin-style include with a key and zones", map[string]*string{
			"/etc/bind/named.conf": str(`options { directory "/etc/bind"; }; include "/etc/bind/named.conf.local";`),
			"/etc/bind/named.conf.local": str(`key "da-transfer" { algorithm hmac-sha256; secret "ZGEtc2VjcmV0"; };
zone "da.example" { type master; file "/etc/bind/da.example.db"; };`),
		}, "/etc/bind/named.conf", "", "", []string{"da.example"},
			[]string{"ZGEtc2VjcmV0", "da-transfer"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := Build(memLoader(tt.files, tt.chroot), tt.conf, tt.chroot, tt.view)
			if l.Error != "" {
				t.Fatal(l.Error)
			}
			if !reflect.DeepEqual(names(l), tt.zones) {
				t.Fatalf("zones %v, want %v", names(l), tt.zones)
			}
			b, err := Marshal(l)
			if err != nil {
				t.Fatal(err)
			}
			for _, never := range append(tt.secrets, "secret", "algorithm", `"key`) {
				if bytes.Contains(b, []byte(never)) {
					t.Errorf("the list holds %q:\n%s", never, b)
				}
			}
			// The fields are the list's own: nothing else can appear.
			var raw map[string]json.RawMessage
			json.Unmarshal(b, &raw)
			for k := range raw {
				if !knownField[k] {
					t.Errorf("unexpected field %q", k)
				}
			}
		})
	}
}

var knownField = map[string]bool{
	"format": true, "zones_file": true, "chroot": true, "view": true, "error": true, "view_used": true,
	"views": true, "directory": true, "pid_file": true, "zones": true, "skipped": true, "other_views": true,
	"config_files": true, "patterns": true, "unreadable": true,
}

// What the BIND source used from named.conf survives the round trip: the
// view chosen, zones only in other views, named's directory and pid file,
// the chroot applied to every path, includes and patterns, an include root
// couldn't read.
func TestRoundTrip(t *testing.T) {
	files := map[string]*string{
		"/etc/bind/named.conf": fixture(t, "views-named.conf"),
	}
	l := Build(memLoader(files, ""), "/etc/bind/named.conf", "", "")
	b, _ := Marshal(l)
	got, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	conf, err := namedconf.Read(memLoader(files, ""), "/etc/bind/named.conf", "")
	if err != nil {
		t.Fatal(err)
	}
	c := got.Conf()
	if c.View != "external" || c.View != conf.View || !reflect.DeepEqual(c.Zones, conf.Zones) || !reflect.DeepEqual(c.OtherViews, conf.OtherViews) ||
		c.Directory != conf.Directory || c.Skipped != conf.Skipped || !reflect.DeepEqual(c.Views, conf.Views) {
		t.Fatalf("round trip:\n%+v\nwant\n%+v", c, conf)
	}
	// VIEW chosen by the admin.
	if l := Build(memLoader(files, ""), "/etc/bind/named.conf", "", "internal"); l.ViewUsed != "internal" || len(l.Zones) != 3 || l.View != "internal" {
		t.Fatalf("VIEW=internal: %+v", l)
	}

	const chroot = "/var/named/chroot"
	cfiles := map[string]*string{
		chroot + "/etc/named.conf": str(`include "/etc/named.rfc1912.zones"; include "/etc/zones.d/*.conf"; include "/etc/named.keys";
options { directory "/var/named"; pid-file "/run/named/named.pid"; };
zone "a.example" { type master; file "a.example.db"; journal "/var/named/j/a.jnl"; };`),
		chroot + "/etc/named.rfc1912.zones": str(`zone "b.example" { type master; file "data/b.example.db"; masterfile-format raw; };`),
		chroot + "/etc/zones.d/c.conf":      str(`zone "c.example" { type master; file "/var/named/c.example.db"; check-names warn; };`),
		chroot + "/etc/named.keys":          nil, // unreadable even here
	}
	l = Build(memLoader(cfiles, chroot), chroot+"/etc/named.conf", chroot, "")
	if l.Error != "" {
		t.Fatal(l.Error)
	}
	want := []Zone{
		{Name: "b.example", File: chroot + "/var/named/data/b.example.db", Journal: chroot + "/var/named/data/b.example.db.jnl", CheckNames: "fail", Integrity: "local", Format: "raw", DeclaredIn: chroot + "/etc/named.rfc1912.zones"},
		{Name: "c.example", File: chroot + "/var/named/c.example.db", Journal: chroot + "/var/named/c.example.db.jnl", CheckNames: "warn", Integrity: "local", Format: "text", DeclaredIn: chroot + "/etc/zones.d/c.conf"},
		{Name: "a.example", File: chroot + "/var/named/a.example.db", Journal: chroot + "/var/named/j/a.jnl", CheckNames: "fail", Integrity: "local", Format: "text", DeclaredIn: chroot + "/etc/named.conf"},
	}
	if !reflect.DeepEqual(l.Zones, want) {
		t.Fatalf("zones %+v", l.Zones)
	}
	if l.PidFile != chroot+"/run/named/named.pid" || l.Directory != chroot+"/var/named" {
		t.Fatalf("pid file %s directory %s", l.PidFile, l.Directory)
	}
	if !reflect.DeepEqual(l.ConfigFiles, []string{chroot + "/etc/named.conf", chroot + "/etc/named.rfc1912.zones", chroot + "/etc/zones.d/c.conf"}) {
		t.Fatalf("config files %v", l.ConfigFiles)
	}
	if !reflect.DeepEqual(l.Patterns, []string{chroot + "/etc/zones.d/*.conf"}) {
		t.Fatalf("patterns %v", l.Patterns)
	}
	if len(l.Unreadable) != 1 || l.Unreadable[0].Path != chroot+"/etc/named.keys" || !l.Unreadable[0].Denied {
		t.Fatalf("unreadable %+v", l.Unreadable)
	}
	b, _ = Marshal(l)
	got, err = Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if c := got.Conf(); len(c.Includes) != 1 || c.Includes[0].Readable || !c.Includes[0].Denied {
		t.Fatalf("unreadable include lost: %+v", c.Includes)
	}
}

// A named.conf root can't read or parse gives a list with an error and no
// zones; the same output for the same list, so an unchanged list is never
// rewritten.
func TestBuildErrorAndStableOutput(t *testing.T) {
	l := Build(memLoader(map[string]*string{"/etc/named.conf": str(`zone "x" { type master; file "x.db";`)}, ""), "/etc/named.conf", "", "")
	if l.Error == "" || len(l.Zones) != 0 {
		t.Fatalf("list %+v", l)
	}
	if l = Build(memLoader(nil, ""), "/etc/named.conf", "", ""); !strings.Contains(l.Error, "/etc/named.conf") {
		t.Fatalf("missing named.conf: %+v", l)
	}
	files := map[string]*string{"/etc/bind/named.conf": fixture(t, "views-named.conf")}
	a, _ := Marshal(Build(memLoader(files, ""), "/etc/bind/named.conf", "", ""))
	for range 5 {
		if b, _ := Marshal(Build(memLoader(files, ""), "/etc/bind/named.conf", "", "")); !bytes.Equal(a, b) {
			t.Fatal("the same named.conf gave another list")
		}
	}
}

// Parse refuses what the agent can't use safely: its values become
// named-compilezone's arguments and paths it opens.
func TestParseRefuses(t *testing.T) {
	good := `{"format":1,"zones_file":"/etc/named.conf","chroot":"","view":"","view_used":"","views":null,"directory":"/var/named","pid_file":"","zones":[{"name":"a.example","file":"/var/named/a.db","journal":"/var/named/a.db.jnl","check_names":"fail","integrity":"local","format":"text","declared_in":"/etc/named.conf"}],"skipped":0,"other_views":null,"config_files":["/etc/named.conf"],"patterns":null,"unreadable":null}`
	if _, err := Parse([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"unknown field":       strings.Replace(good, `"skipped":0`, `"skipped":0,"secret":"x"`, 1),
		"another format":      strings.Replace(good, `"format":1`, `"format":2`, 1),
		"relative zone file":  strings.Replace(good, `"file":"/var/named/a.db"`, `"file":"a.db"`, 1),
		"relative directory":  strings.Replace(good, `"directory":"/var/named"`, `"directory":"var"`, 1),
		"option":              strings.Replace(good, `"check_names":"fail"`, `"check_names":"-x"`, 1),
		"format option":       strings.Replace(good, `"format":"text"`, `"format":"text -o /tmp/x"`, 1),
		"zone name":           strings.Replace(good, `"name":"a.example"`, `"name":"a example"`, 1),
		"empty zone name":     strings.Replace(good, `"name":"a.example"`, `"name":""`, 1),
		"relative pid file":   strings.Replace(good, `"pid_file":""`, `"pid_file":"x.pid"`, 1),
		"not json":            "zone a.example",
		"trailing statements": good + ` key "x" { secret "y"; };`,
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	old := maxSize
	maxSize = 100
	t.Cleanup(func() { maxSize = old })
	if _, err := Parse([]byte(good)); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("oversized list: %v", err)
	}
	if _, err := Marshal(&List{Format: Format, Directory: "/var/named", ZonesFile: strings.Repeat("x", 200)}); err == nil {
		t.Error("Marshal wrote an oversized list")
	}
}

// More zones than the agent holds: an error list, never a cut one.
func TestMaxZones(t *testing.T) {
	old := maxZones
	maxZones = 2
	t.Cleanup(func() { maxZones = old })
	l := Build(memLoader(map[string]*string{"/etc/named.conf": str(`zone "a" { type master; file "/a"; }; zone "b" { type master; file "/b"; }; zone "c" { type master; file "/c"; };`)}, ""), "/etc/named.conf", "", "")
	if !strings.Contains(l.Error, "more than 2 zones") || len(l.Zones) != 0 {
		t.Fatalf("list %+v", l)
	}
}

// The agent's read: a missing list says how to make one.
func TestLoadMissing(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "zones.json"))
	if err == nil || !strings.Contains(err.Error(), "export-zones") {
		t.Fatalf("got %v", err)
	}
}

// D-49: the PowerDNS bind flag survives the file and reaches the agent's Conf.
func TestPowerDNSBindFlag(t *testing.T) {
	l := &List{Format: Format, ZonesFile: "/etc/named.conf", Directory: "/var/named", PowerDNSBind: true}
	data, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"powerdns_bind":true`) {
		t.Fatalf("not in the file: %s", data)
	}
	back, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if !back.Conf().PowerDNSBind {
		t.Fatal("flag lost on the way to Conf")
	}
	off, _ := json.Marshal(&List{Format: Format})
	if strings.Contains(string(off), "powerdns_bind") {
		t.Fatalf("written when off: %s", off)
	}
}
