package writeback

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/hostingsimple/paneldns-agent/internal/protocol"
	"github.com/hostingsimple/paneldns-agent/internal/zonefile"
)

// Unsupported refuses every edit: a panel this version can't write to
// (DirectAdmin, ISPConfig, Plesk, Virtualmin, HestiaCP, plain BIND).
type Unsupported struct{ Panel string }

// Apply implements Applier.
func (u Unsupported) Apply(context.Context, protocol.Writeback) (bool, error) {
	return false, fail(CodeUnsupported, "this version can't make portal edits on %s", u.Panel)
}

// Results implements Applier.
func (Unsupported) Results() []protocol.WritebackResult { return nil }

// canonicalRdata is a record's canonical rdata (no owner, TTL, class, type).
func canonicalRdata(owner string, r *protocol.WritebackRecord, zone string) (string, error) {
	line, err := zonefile.CanonicalRecord(owner+" "+strconv.Itoa(r.TTL)+" IN "+strings.ToUpper(r.Type)+" "+Presentation(r), zone)
	if err != nil {
		return "", fmt.Errorf("the record can't be read: %w", err)
	}
	return rdataOf(line), nil
}

// rdataOf returns the rdata of a canonical line ("" when it has none).
func rdataOf(line string) string {
	f := strings.SplitN(line, " ", 5)
	if len(f) < 5 {
		return ""
	}
	return f[4]
}

// NewSet returns the record set after w, from the set as the panel holds
// it now (canonical rdata), and the TTL it gets.
func NewSet(c *zonefile.Canonical, w protocol.Writeback) (rdata []string, ttl int, err error) {
	owner, err := Owner(w.Name, w.Zone)
	if err != nil {
		return nil, 0, fail(CodeInvalid, "%v", err)
	}
	typ := strings.ToUpper(w.Type)
	for _, l := range c.Lines {
		f := strings.SplitN(l, " ", 5)
		if len(f) >= 4 && f[0] == owner && f[3] == typ {
			rdata = append(rdata, rdataOf(l))
			ttl, _ = strconv.Atoi(f[1])
		}
	}
	if w.Old != nil {
		old, err := canonicalRdata(owner, w.Old, w.Zone)
		if err != nil {
			return nil, 0, fail(CodeInvalid, "%v", err)
		}
		i := indexOf(rdata, old)
		if i < 0 {
			return nil, 0, fail(CodeRefusedByPanel, "the record to change isn't on the panel")
		}
		rdata = append(rdata[:i], rdata[i+1:]...)
	}
	if w.New != nil {
		n, err := canonicalRdata(owner, w.New, w.Zone)
		if err != nil {
			return nil, 0, fail(CodeInvalid, "%v", err)
		}
		if indexOf(rdata, n) < 0 {
			rdata = append(rdata, n)
		}
		ttl = w.New.TTL
	}
	return rdata, ttl, nil
}

func indexOf(s []string, v string) int {
	for i, x := range s {
		if x == v {
			return i
		}
	}
	return -1
}

// PowerDNSApplier writes through the local PowerDNS API (plain PowerDNS,
// CyberPanel): one RRset REPLACE with the set after the edit. It runs as
// the agent user, with the API key the agent already reads zones with.
type PowerDNSApplier struct {
	Read    func(ctx context.Context, zone string) (*zonefile.Canonical, error)
	Replace func(ctx context.Context, zone, owner, typ string, ttl int, rdata []string) error
}

// Apply implements Applier.
func (a PowerDNSApplier) Apply(ctx context.Context, w protocol.Writeback) (bool, error) {
	c, err := a.Read(ctx, w.Zone)
	if err != nil {
		return false, err
	}
	set, ttl, err := NewSet(c, w)
	if err != nil {
		return false, err
	}
	owner, _ := Owner(w.Name, w.Zone)
	return false, a.Replace(ctx, w.Zone, owner, strings.ToUpper(w.Type), ttl, set)
}

// Results implements Applier.
func (PowerDNSApplier) Results() []protocol.WritebackResult { return nil }

// Spool directories under the state directory: the agent writes checked
// edits to InboxDir; the root helper (apply-writebacks) makes them and
// writes each result to OutboxDir.
const (
	SpoolDir     = "writeback"
	InboxDir     = SpoolDir + "/inbox"
	OutboxDir    = SpoolDir + "/outbox"
	MaxSpoolFile = 64 << 10
)

// SpoolApplier hands edits to the root helper (cPanel: whmapi1 needs root).
type SpoolApplier struct {
	StateDir string
}

func spoolName(id int64) string { return strconv.FormatInt(id, 10) + ".json" }

// Apply implements Applier: the edit is written to the inbox, where the
// root helper's path unit picks it up.
func (s SpoolApplier) Apply(_ context.Context, w protocol.Writeback) (bool, error) {
	dir := filepath.Join(s.StateDir, InboxDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false, err
	}
	b, err := json.Marshal(w)
	if err != nil {
		return false, err
	}
	p := filepath.Join(dir, spoolName(w.ID))
	if err := os.WriteFile(p+".tmp", b, 0o600); err != nil {
		return false, err
	}
	return true, os.Rename(p+".tmp", p)
}

// Results implements Applier: the root helper's results, removed once read.
func (s SpoolApplier) Results() []protocol.WritebackResult {
	dir := filepath.Join(s.StateDir, OutboxDir)
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []protocol.WritebackResult
	for _, e := range ents {
		if !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		b, err := readSmall(p)
		var r protocol.WritebackResult
		if err == nil && json.Unmarshal(b, &r) == nil && r.ID > 0 {
			out = append(out, r)
		}
		os.Remove(p)
	}
	return out
}

func readSmall(p string) ([]byte, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if fi.Size() > MaxSpoolFile {
		return nil, fmt.Errorf("larger than %d bytes", MaxSpoolFile)
	}
	return os.ReadFile(p)
}

// Inbox lists the spooled edits for the root helper: regular files owned
// by uid (the agent user), no larger than MaxSpoolFile. ownedBy reports a
// file's owner (fileUID on Unix; tests replace it).
func Inbox(stateDir string, uid int, ownedBy func(fs.FileInfo) int) ([]protocol.Writeback, []string, error) {
	dir := filepath.Join(stateDir, InboxDir)
	ents, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var ws []protocol.Writeback
	var paths []string
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		fi, err := os.Lstat(p)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > MaxSpoolFile || ownedBy(fi) != uid {
			os.Remove(p) // never acted on: not the agent's, or not a plain file
			continue
		}
		b, err := os.ReadFile(p)
		var w protocol.Writeback
		if err != nil || json.Unmarshal(b, &w) != nil || spoolName(w.ID) != e.Name() {
			os.Remove(p)
			continue
		}
		ws = append(ws, w)
		paths = append(paths, p)
		if len(ws) >= MaxPerPull {
			break
		}
	}
	return ws, paths, nil
}

// WriteResult stores a result for the agent to acknowledge, owned by
// uid:gid so the agent can read and remove it.
func WriteResult(stateDir string, r protocol.WritebackResult, uid, gid int) error {
	dir := filepath.Join(stateDir, OutboxDir)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	if uid >= 0 {
		if err := os.Lchown(dir, uid, gid); err != nil {
			return err
		}
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	p := filepath.Join(dir, spoolName(r.ID))
	if err := os.WriteFile(p+".tmp", b, 0o640); err != nil {
		return err
	}
	if uid >= 0 {
		if err := os.Lchown(p+".tmp", uid, gid); err != nil {
			os.Remove(p + ".tmp")
			return err
		}
	}
	return os.Rename(p+".tmp", p)
}
