package check

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/config"
	"github.com/hostingsimple/paneldns-agent/internal/namedconf"
	"github.com/hostingsimple/paneldns-agent/internal/owners"
	"github.com/hostingsimple/paneldns-agent/internal/protocol"
	"github.com/hostingsimple/paneldns-agent/internal/source"
	"github.com/hostingsimple/paneldns-agent/internal/state"
	"github.com/hostingsimple/paneldns-agent/internal/zonefile"
	"github.com/hostingsimple/paneldns-agent/internal/zonelist"
)

type fakeSrc struct {
	zones map[string]string
	other map[string][]string
}

func (f *fakeSrc) Kind() string { return "bind" }
func (f *fakeSrc) List(ctx context.Context) (*source.Listing, error) {
	l := &source.Listing{Backend: "bind", View: "external", Other: f.other, Skipped: 1}
	for _, n := range []string{"example.com", "example.net", "localhost", "broken.example.com"} {
		if _, ok := f.zones[n]; ok {
			l.Zones = append(l.Zones, source.ZoneRef{Name: n, Fingerprint: "x"})
		}
	}
	return l, nil
}
func (f *fakeSrc) Read(ctx context.Context, z source.ZoneRef) ([]zonefile.RR, error) {
	return zonefile.Parse([]byte(f.zones[z.Name]), zonefile.Options{Origin: z.Name})
}
func (f *fakeSrc) Running(ctx context.Context) (source.Running, string) {
	return source.RunningYes, "pid 1"
}

const zone = "$TTL 300\n@ IN SOA ns1.example.net. h.example.net. 5 1 1 1 1\n@ IN A 192.0.2.1\n@ IN RRSIG A 13 2 300 20261201000000 20261101000000 1 example.com. AA==\n"

func baseEnv(t *testing.T) Env {
	cfg := config.Defaults()
	cfg.URL = "https://app.example.com"
	dir := t.TempDir()
	ownersPath := filepath.Join(dir, "domainowners")
	os.WriteFile(ownersPath, []byte("example.com: exampleuser\n"), 0o644)
	st := state.New()
	st.Zones["example.net"] = &state.Zone{Status: protocol.StatusRefused, Reason: "public_suffix: refused"}
	st.Zones["broken.example.com"] = &state.Zone{Error: "named-compilezone failed: bad owner"}
	st.ScanCompletedAt = 1795000000
	return Env{
		ConfigPath: "/etc/paneldns-agent.conf", StateDir: "/var/lib/paneldns-agent",
		Config:   &cfg,
		Identity: &state.Identity{SourceID: "17", KeyID: "4"},
		State:    st,
		Source:   &fakeSrc{zones: map[string]string{"example.com": zone, "example.net": zone, "localhost": zone}, other: map[string][]string{"intranet.example.com": {"internal"}}},
		Owners:   &owners.File{Path: ownersPath},
		Heartbeat: func(ctx context.Context, r *protocol.HeartbeatRequest) (*protocol.HeartbeatResponse, error) {
			if !r.Check {
				t.Error("check heartbeat without check=true")
			}
			return &protocol.HeartbeatResponse{ClusterName: "Brand A", SourceName: "web1", LatestVersion: "0.1.0"}, nil
		},
		ServerDate: func() (time.Time, time.Time) {
			n := time.Unix(1795000000, 0)
			return n, n.Add(30 * time.Second)
		},
		Lookup: func(ctx context.Context, host string) error { return nil },
		Stat: func(p string) (FileMode, error) {
			if strings.HasSuffix(p, ".conf") {
				return FileMode{Mode: 0o640, User: "root", Group: "paneldns-agent"}, nil
			}
			return FileMode{Mode: 0o600, User: "paneldns-agent", Group: "paneldns-agent"}, nil
		},
	}
}

func messages(r *Result, st Status) string {
	var s []string
	for _, i := range r.Items {
		if i.Status == st {
			s = append(s, i.Message)
		}
	}
	return strings.Join(s, "\n")
}

func TestCheckHealthy(t *testing.T) {
	env := baseEnv(t)
	r := Run(context.Background(), env)
	fails := messages(r, Fail)
	// The only failure is the zone the service could not read.
	if !strings.Contains(fails, "1 zones failed to read") || strings.Count(fails, "\n") != 0 {
		t.Fatalf("failures:\n%s", fails)
	}
	var out bytes.Buffer
	r.WriteText(&out)
	text := out.String()
	for _, want := range []string{
		"view in use: external",
		"intranet.example.com (in view internal, not synced)",
		"system zones skipped",
		"signed at the source",
		"1 of 2 zones have an owner",
		"zones refused by PanelDNS: example.net: public_suffix",
		`setup "Brand A", server "web1"`,
		"clock skew 30s",
		"key accepted, epoch current, IP allowlist passed",
		"/etc/paneldns-agent.conf mode 0640",
		"Result: FAILED",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("report lacks %q:\n%s", want, text)
		}
	}
	var buf bytes.Buffer
	if err := r.WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	var decoded Result
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil || len(decoded.Items) != len(r.Items) {
		t.Fatalf("json round trip: %v", err)
	}
}

func TestCheckFailures(t *testing.T) {
	tests := []struct {
		name   string
		modify func(e *Env)
		want   string
	}{
		{"not enrolled", func(e *Env) { e.IdentErr = errors.New("this server is not enrolled") }, "not enrolled"},
		{"bad key", func(e *Env) { e.KeyErr = state.ErrKeyMode }, "key file must have mode 0600"},
		{"config mode", func(e *Env) {
			e.Stat = func(p string) (FileMode, error) { return FileMode{Mode: 0o644, User: "root", Group: "root"}, nil }
		}, "must be 0640 root:paneldns-agent"},
		{"ip refused", func(e *Env) {
			e.Heartbeat = func(context.Context, *protocol.HeartbeatRequest) (*protocol.HeartbeatResponse, error) {
				return nil, &protocol.APIError{Status: 403, Code: protocol.ErrIPRefused, IP: "192.0.2.77", Path: protocol.PathHeartbeat}
			}
		}, "came from 192.0.2.77"},
		{"unreachable", func(e *Env) {
			e.Heartbeat = func(context.Context, *protocol.HeartbeatRequest) (*protocol.HeartbeatResponse, error) {
				return nil, &protocol.APIError{Path: protocol.PathHeartbeat, Err: errors.New("connection refused")}
			}
		}, "not reachable over HTTPS"},
		{"dns", func(e *Env) { e.Lookup = func(context.Context, string) error { return errors.New("no such host") } }, "IPAddressAllow"},
		{"clock", func(e *Env) {
			e.ServerDate = func() (time.Time, time.Time) { n := time.Unix(1795000000, 0); return n, n.Add(-5 * time.Minute) }
		}, "clock skew 5m0s"},
		{"below minimum", func(e *Env) {
			e.Heartbeat = func(context.Context, *protocol.HeartbeatRequest) (*protocol.HeartbeatResponse, error) {
				return &protocol.HeartbeatResponse{MinimumVersion: "9.0.0", MinimumGraceUntil: 1796000000}, nil
			}
		}, "update required by 2026-11-30"},
		{"owner file missing", func(e *Env) { e.Owners = &owners.File{Path: "/nonexistent/domainowners"} }, "owner file"},
		{"acl reset", func(e *Env) {
			e.OpenCheck = func(string) error { return fs.ErrPermission }
			e.Source = &source.BIND{ConfFile: "/x"} // listing fails: no such file
		}, "listing zones"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := baseEnv(t)
			env.State.Zones = map[string]*state.Zone{}
			tt.modify(&env)
			r := Run(context.Background(), env)
			if !r.Failed() || !strings.Contains(messages(r, Fail), tt.want) {
				t.Fatalf("want a failure containing %q, got:\n%s", tt.want, messages(r, Fail))
			}
		})
	}
	r := Run(context.Background(), Env{ConfigPath: "/x.conf", ConfigErr: errors.New("PANELDNS_URL: not set")})
	if !r.Failed() || !strings.Contains(messages(r, Fail), "PANELDNS_URL") {
		t.Fatal("config error not reported")
	}
}

func TestCheckZone(t *testing.T) {
	env := baseEnv(t)
	env.Zone = "Example.COM."
	r := Run(context.Background(), env)
	if r.Failed() || r.Zone == nil {
		t.Fatalf("zone dump failed: %+v", r.Items)
	}
	if !strings.HasPrefix(r.Zone.Text, "$ORIGIN example.com.\n") || !r.Zone.SignedAtSource || r.Zone.Stripped != 1 || r.Zone.Serial != 5 || !strings.HasPrefix(r.Zone.Hash, "sha256:") {
		t.Fatalf("dump %+v", r.Zone)
	}
	env.Zone = "intranet.example.com"
	if r := Run(context.Background(), env); !strings.Contains(messages(r, Fail), "only in view internal") {
		t.Fatal("other-view zone not explained")
	}
	env.Zone = "missing.example.com"
	if r := Run(context.Background(), env); !strings.Contains(messages(r, Fail), "not a primary zone") {
		t.Fatal("missing zone not reported")
	}
}

// D-45: a BIND source reading the zone list says so, and the helper units
// that keep it current are checked: off is a warning, never a failure.
func TestCheckZoneList(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("zone paths with a drive letter don't resolve like Unix paths")
	}
	dir := filepath.ToSlash(t.TempDir())
	os.WriteFile(dir+"/example.com.db", []byte(zone), 0o644)
	os.WriteFile(dir+"/named.conf", []byte(`key "rndc-key" { secret "c2VjcmV0"; };
options { directory "`+dir+`"; };
zone "example.com" { type master; file "example.com.db"; };`), 0o644)
	lst := zonelist.Build(&namedconf.Loader{ReadFile: os.ReadFile}, dir+"/named.conf", "", "")
	data, _ := zonelist.Marshal(lst)
	os.Remove(dir + "/named.conf") // the agent can't read it; it doesn't need to
	listPath := dir + "/zones.json"
	os.WriteFile(listPath, data, 0o640)
	for _, tt := range []struct {
		name   string
		active string
		status Status
		want   string
	}{
		{"running", "active", OK, "zone list helper paneldns-agent-zones.path and paneldns-agent-zones.timer: active, enabled"},
		{"off", "inactive", Warn, "systemctl enable --now paneldns-agent-zones.path paneldns-agent-zones.timer"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			env := baseEnv(t)
			env.Source = &source.BIND{ConfFile: dir + "/named.conf", ZoneList: listPath}
			env.Systemctl = func(args ...string) (string, error) {
				switch args[0] {
				case "is-active":
					return tt.active, nil
				}
				return "enabled", nil
			}
			r := Run(context.Background(), env)
			if got := messages(r, tt.status); !strings.Contains(got, tt.want) {
				t.Fatalf("%s messages lack %q:\n%s", tt.status, tt.want, got)
			}
			if got := messages(r, Info); !strings.Contains(got, "zones from "+listPath) {
				t.Fatalf("no zone list line:\n%s", got)
			}
			if got := messages(r, OK); !strings.Contains(got, "1 zones to sync") {
				t.Fatalf("zones not listed from the list:\n%s", got)
			}
		})
	}
}

func TestCheckACLWatcher(t *testing.T) {
	dir := filepath.ToSlash(t.TempDir())
	os.MkdirAll(dir+"/hosted", 0o755)
	os.WriteFile(dir+"/named.conf", []byte(`options { directory "`+dir+`"; };
zone "example.com" { type master; file "example.com.db"; };
zone "example.net" { type master; file "`+dir+`/hosted/example.net.db"; };`), 0o644)
	os.WriteFile(dir+"/example.com.db", []byte(zone), 0o644)
	os.WriteFile(dir+"/hosted/example.net.db", []byte(zone), 0o644)
	dropIn := dir + "/watch.conf"
	tests := []struct {
		name            string
		active, enabled string
		err             error
		watched         string // drop-in contents ("" = missing)
		status          Status
		want            string
	}{
		{"active and watching all", "active", "enabled", nil, "[Path]\nPathChanged=" + dir + "\nPathChanged=" + dir + "/hosted\n", OK, "ACL watcher paneldns-agent-acl.path: active, enabled"},
		{"inactive", "inactive", "disabled", errors.New("exit status 3"), "", Warn, "inactive, disabled; zone files the panel creates may stay unreadable"},
		{"not installed", "inactive", "Failed to get unit file state for paneldns-agent-acl.path: No such file or directory", errors.New("exit 1"), "", Warn, "inactive, not installed"},
		{"failed (trigger limit)", "failed", "enabled", errors.New("exit status 3"), "", Warn, "systemctl enable --now paneldns-agent-acl.path"},
		{"a zone directory not watched", "active", "enabled", nil, "[Path]\nPathChanged=" + dir + "\n", Warn, "zone directories the ACL watcher doesn't watch: " + dir + "/hosted; as root run: paneldns-agent fix-acls"},
		{"no systemd", "", "", errors.New(`exec: "systemctl": executable file not found`), "", Info, "can't ask systemd"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if runtime.GOOS == "windows" && tt.watched != "" {
				t.Skip("named.conf paths with a drive letter don't resolve like Unix paths")
			}
			env := baseEnv(t)
			env.Source = &source.BIND{ConfFile: dir + "/named.conf"}
			env.Systemctl = func(args ...string) (string, error) {
				if args[1] != ACLPathUnit {
					t.Errorf("asked about %v", args)
				}
				if args[0] == "is-active" {
					return tt.active, tt.err
				}
				return tt.enabled, tt.err
			}
			os.Remove(dropIn)
			if tt.watched != "" {
				os.WriteFile(dropIn, []byte(tt.watched), 0o644)
			}
			env.WatchDropIn, env.ReadFile = dropIn, os.ReadFile
			r := Run(context.Background(), env)
			if got := messages(r, tt.status); !strings.Contains(got, tt.want) {
				t.Fatalf("%s messages lack %q:\n%s", tt.status, tt.want, got)
			}
			for _, i := range r.Items {
				if i.Status == Fail && strings.Contains(i.Message, "ACL watcher") {
					t.Fatalf("watcher state must not fail --check: %s", i.Message)
				}
			}
		})
	}
}

func TestCheckUnreadableHintNamesFixACLs(t *testing.T) {
	env := baseEnv(t)
	dir := filepath.ToSlash(t.TempDir())
	os.WriteFile(dir+"/named.conf", []byte(`options { directory "`+dir+`"; };
zone "example.com" { type master; file "example.com.db"; };`), 0o644)
	os.WriteFile(dir+"/example.com.db", []byte(zone), 0o644)
	env.Source = &source.BIND{ConfFile: dir + "/named.conf"}
	env.OpenCheck = func(string) error { return fs.ErrPermission }
	r := Run(context.Background(), env)
	if !strings.Contains(messages(r, Fail), "1 zone files are not readable by the agent") || !strings.Contains(messages(r, Fail), "as root run: paneldns-agent fix-acls") {
		t.Fatalf("failures:\n%s", messages(r, Fail))
	}
}

// Review L-9: a check PanelDNS requested reports zones only in other views
// as a count; a check the admin runs still names them.
func TestRequestedCheckCountsOtherViewZones(t *testing.T) {
	env := baseEnv(t)
	r := Run(context.Background(), env)
	if !strings.Contains(messages(r, Info), "intranet.example.com") {
		t.Fatalf("the admin's check doesn't name the other-view zone: %s", messages(r, Info))
	}
	env = baseEnv(t)
	env.Requested = true
	r = Run(context.Background(), env)
	if got := messages(r, Info); strings.Contains(got, "intranet.example.com") || !strings.Contains(got, "1 zones only in other views") {
		t.Fatalf("requested check: %s", got)
	}
}

// On a PowerDNS API server there are no zone files, so --check doesn't
// advise the ACL watcher, whatever systemd says about it.
func TestCheckACLWatcherNotForPowerDNS(t *testing.T) {
	env := baseEnv(t)
	env.Source = &source.PowerDNS{BaseURL: "http://127.0.0.1:1", KeyFile: filepath.Join(t.TempDir(), "absent")}
	env.Systemctl = func(args ...string) (string, error) { return "inactive", errors.New("exit status 3") }
	r := Run(context.Background(), env)
	for _, i := range r.Items {
		if strings.Contains(i.Message, "ACL watcher") || strings.Contains(i.Message, ACLPathUnit) {
			t.Fatalf("ACL watcher advice on a PowerDNS server: %s", i.Message)
		}
	}
}

// Each section is printed once, also when a later check adds to a section
// printed earlier (the unit drop-ins' line in [config] came after [zones]
// and printed a second [config] heading).
func TestWriteTextPrintsEachSectionOnce(t *testing.T) {
	r := &Result{Version: "test"}
	r.add("config", OK, "parsed")
	r.add("zones", OK, "listed")
	r.add("config", Warn, "unit drop-ins out of date")
	var out bytes.Buffer
	r.WriteText(&out)
	text := out.String()
	if strings.Count(text, "[config]") != 1 || strings.Count(text, "[zones]") != 1 {
		t.Fatalf("a heading printed twice:\n%s", text)
	}
	if strings.Index(text, "unit drop-ins") > strings.Index(text, "[zones]") {
		t.Fatalf("a [config] item printed under [zones]:\n%s", text)
	}
}

// Before enrolment (a --check run as root hands over what enrol would
// detect): the panel and the values enrol would write are shown, the zones
// are those root read from the detected named.conf, the template's owner
// file and the missing zone list, ACL watcher and enrolment are not
// failures, and the export-zones hint names the detected named.conf.
func TestCheckPreEnrol(t *testing.T) {
	env := baseEnv(t)
	cfg := config.Defaults()
	cfg.URL = "https://app.example.com"
	cfg.ZonesFile, cfg.OwnersFile = "/etc/bind/named.conf", "" // as loadCheckConfig makes it
	env.Config = &cfg
	env.Identity, env.IdentErr, env.State = nil, errors.New("not enrolled"), nil
	env.Owners = nil
	env.Source = &source.BIND{ConfFile: cfg.ZonesFile, ZoneList: filepath.Join(t.TempDir(), "zonelist", "zones.json")}
	env.Systemctl = func(args ...string) (string, error) { return "inactive", nil }
	env.PreEnrol = &PreEnrol{
		Panel:  "ispconfig",
		Values: map[string]string{"ZONE_SOURCE": "bind", "ZONES_FILE": "/etc/bind/named.conf", "CHROOT": "", "OWNERS_FILE": ""},
		Notes:  []string{"no owner file for panel \"ispconfig\"; zones are sent without an owner"},
		Zones:  12,
	}
	r := Run(context.Background(), env)
	if fails := messages(r, Fail); fails != "" {
		t.Fatalf("failures before enrolment:\n%s", fails)
	}
	var out bytes.Buffer
	r.WriteText(&out)
	text := out.String()
	for _, want := range []string{
		"[enrol]",
		"detected panel: ispconfig",
		`enrol would set ZONE_SOURCE=bind ZONES_FILE=/etc/bind/named.conf CHROOT="" OWNERS_FILE=""`,
		"/etc/bind/named.conf read as root: 12 primary zones",
		"set ZONES_FILE=/etc/bind/named.conf in /etc/paneldns-agent.conf and run paneldns-agent export-zones",
		"no OWNERS_FILE set",
		"not enrolled yet: as root run paneldns-agent enrol",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("report lacks %q:\n%s", want, text)
		}
	}
	for _, never := range []string{"/etc/userdomains", "/etc/named.conf:", "ACL watcher", "zone list helper"} {
		if strings.Contains(text, never) {
			t.Errorf("report has %q before enrolment:\n%s", never, text)
		}
	}

	// root couldn't read the detected named.conf: that is a failure.
	env.PreEnrol.ZonesErr = "reading /etc/bind/named.conf: open: no such file or directory"
	if fails := messages(Run(context.Background(), env), Fail); !strings.Contains(fails, "reading /etc/bind/named.conf as root") {
		t.Fatalf("failures:\n%s", fails)
	}
	// Detection failed: enrol would stop, and the report says so.
	env.PreEnrol = &PreEnrol{Panel: "none", DetectErr: "no named.conf and no pdns.conf found"}
	if fails := messages(Run(context.Background(), env), Fail); !strings.Contains(fails, "enrol would stop here") {
		t.Fatalf("failures:\n%s", fails)
	}
}

// unsettledSrc reports a zone as being written (source.ErrUnsettled) for its
// first `busy` reads, as a zone whose file enrol's fix-acls just touched.
type unsettledSrc struct {
	fakeSrc
	busy  map[string]int
	reads map[string]int
}

func (u *unsettledSrc) Read(ctx context.Context, z source.ZoneRef) ([]zonefile.RR, error) {
	u.reads[z.Name]++
	if u.reads[z.Name] <= u.busy[z.Name] {
		return nil, fmt.Errorf("%w: /var/named/%s.db was changed less than 3s ago; it is read on a later scan", source.ErrUnsettled, z.Name)
	}
	return u.fakeSrc.Read(ctx, z)
}

// D-49: enrol's self-check ran a second after fix-acls changed every zone
// file's ctime, and reported each sampled zone as a failure.
func TestCheckWaitsOutTheSettleWindow(t *testing.T) {
	env := baseEnv(t)
	src := &unsettledSrc{
		fakeSrc: fakeSrc{zones: map[string]string{"example.com": zone, "example.net": zone}},
		busy:    map[string]int{"example.com": 1, "example.net": 99},
		reads:   map[string]int{},
	}
	env.Source = src
	var slept []time.Duration
	env.Sleep = func(d time.Duration) { slept = append(slept, d) }
	r := Run(context.Background(), env)

	if len(slept) != 1 || slept[0] != source.DefaultSettle+500*time.Millisecond {
		t.Fatalf("waited %v, want once for the settle window", slept)
	}
	if src.reads["example.com"] != 2 || src.reads["example.net"] != 2 {
		t.Fatalf("reads %v, want each unsettled zone read twice", src.reads)
	}
	ok, warn, fail := messages(r, OK), messages(r, Warn), messages(r, Fail)
	if !strings.Contains(ok, "example.com: ") {
		t.Fatalf("the zone that settled is not OK:\n%s", ok)
	}
	if !strings.Contains(warn, "example.net: the zone's files are being written") {
		t.Fatalf("the zone still being written is not a warning:\n%s", warn)
	}
	failed := "\n" + fail
	if strings.Contains(failed, "\nexample.com:") || strings.Contains(failed, "\nexample.net:") {
		t.Fatalf("an unsettled zone failed the check:\n%s", fail)
	}
}

// A settled source never waits.
func TestCheckNoWaitWhenSettled(t *testing.T) {
	env := baseEnv(t)
	env.Sleep = func(d time.Duration) { t.Fatalf("waited %v with nothing unsettled", d) }
	Run(context.Background(), env)
}
