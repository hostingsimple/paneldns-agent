package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/config"
	"github.com/hostingsimple/paneldns-agent/internal/zonefile"
)

// D-44: read-zone prints the zone's canonical lines, as a push reads it,
// and never runs as root.
func TestReadZone(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the agent reads zones on Linux only (absolute paths)")
	}
	old := geteuid
	t.Cleanup(func() { geteuid = old })
	dir := filepath.ToSlash(t.TempDir())
	os.WriteFile(dir+"/mapped.example.db", []byte("$TTL 300\n@ IN SOA ns1.mapped.example. h.mapped.example. 1 3600 600 86400 300\n@ IN NS ns1.mapped.example.\nwww IN TXT \"a+b %22 & c\"\n"), 0o644)
	os.WriteFile(dir+"/named.conf", []byte(`options { directory "`+dir+`"; };
zone "mapped.example" { type master; file "`+dir+`/mapped.example.db"; };
`), 0o644)
	conf := dir + "/paneldns-agent.conf"
	os.WriteFile(conf, []byte("PANELDNS_URL=https://app.example.com\nZONES_FILE="+dir+"/named.conf\n"), 0o640)
	cfg, err := config.Load(conf)
	if err != nil {
		t.Fatal(err)
	}
	writeZoneList(t, dir, cfg) // the agent reads the list root writes (D-45)

	geteuid = func() int { return 0 }
	var out, errb bytes.Buffer
	if code := realMain([]string{"read-zone", "--config", conf, "mapped.example"}, &out, &errb); code == 0 || out.Len() != 0 {
		t.Fatalf("read-zone ran as root: %d %q", code, out.String())
	}
	geteuid = func() int { return 1000 }
	for _, bad := range []string{"-x", "Mapped.Example", "a..b", "x;y", "mapped.example."} {
		if code := realMain([]string{"read-zone", "--config", conf, "--", bad}, &out, &errb); code == 0 {
			t.Errorf("read-zone took zone %q", bad)
		}
	}
	out.Reset()
	if code := realMain([]string{"read-zone", "--config", conf, "--state-dir", dir, "mapped.example"}, &out, &errb); code != 0 {
		t.Fatalf("code %d: %s", code, errb.String())
	}
	c, err := parseReadZone(out.Bytes(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := `www.mapped.example. 300 IN TXT "a+b %22 & c"`; !strings.Contains(strings.Join(c.Lines, "\n"), want) {
		t.Fatalf("lines %q lack %q", c.Lines, want)
	}
}

// What root takes from the child: JSON of the expected shape only, and an
// error message cut short with its control characters made visible, since
// it reaches the edit's result and the journal.
func TestParseReadZone(t *testing.T) {
	if _, err := parseReadZone([]byte(`{"lines":["a"],"extra":1}`), nil, nil); err == nil {
		t.Error("unknown field accepted")
	}
	if _, err := parseReadZone([]byte(`not json`), nil, nil); err == nil {
		t.Error("garbage accepted")
	}
	b, _ := json.Marshal(readZoneOutput{Lines: []string{"x. 300 IN A 192.0.2.1"}})
	if c, err := parseReadZone(b, nil, nil); err != nil || len(c.Lines) != 1 {
		t.Errorf("good output: %v %v", c, err)
	}
	long := "read-zone: zone x: \x1b]52;c;aGk=\x07 " + strings.Repeat("secret-token ", 100) + "\nsecond line"
	_, err := parseReadZone(nil, []byte(long), errors.New("exit status 1"))
	if err == nil {
		t.Fatal("a failed read gave a zone")
	}
	msg := err.Error()
	if strings.ContainsAny(msg, "\x1b\x07\n") || strings.Contains(msg, "second line") || len(msg) > maxReadZoneError+8 || strings.HasPrefix(msg, "read-zone:") {
		t.Errorf("message not made safe and short: %q", msg)
	}
	if _, err := parseReadZone(nil, nil, errors.New("exit status 1")); err == nil || err.Error() != "exit status 1" {
		t.Errorf("no stderr: %v", err)
	}
}

// cPanel rewrites a zone file without the agent's ACL on every edit, so the
// helper's agent-user read waits a little for the ACL watcher, on
// "permission denied" only.
func TestRetryDenied(t *testing.T) {
	calls := 0
	read := func(_ context.Context, _ string) (*zonefile.Canonical, error) {
		calls++
		if calls < 3 {
			return nil, errors.New("named-compilezone failed: loading from master file x.db failed: permission denied")
		}
		return &zonefile.Canonical{}, nil
	}
	if _, err := retryDenied(read, time.Second, time.Millisecond)(context.Background(), "x"); err != nil || calls != 3 {
		t.Fatalf("after %d reads: %v", calls, err)
	}
	calls = 0
	other := func(_ context.Context, _ string) (*zonefile.Canonical, error) {
		calls++
		return nil, errors.New("zone x isn't one this agent reads")
	}
	if _, err := retryDenied(other, time.Second, time.Millisecond)(context.Background(), "x"); err == nil || calls != 1 {
		t.Fatalf("another error retried: %d reads", calls)
	}
	calls = 0
	denied := func(_ context.Context, _ string) (*zonefile.Canonical, error) {
		calls++
		return nil, errors.New("permission denied")
	}
	start := time.Now()
	if _, err := retryDenied(denied, 50*time.Millisecond, 10*time.Millisecond)(context.Background(), "x"); err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("denied for good: %v after %v", err, time.Since(start))
	}
}
