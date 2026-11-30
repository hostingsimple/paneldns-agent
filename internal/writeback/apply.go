package writeback

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/hostingsimple/paneldns-agent/internal/protocol"
	"github.com/hostingsimple/paneldns-agent/internal/safefs"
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

// PowerDNSApplier writes through the local PowerDNS API (CyberPanel, D-36,
// D-47). It runs as the agent user, with the API key the agent already
// reads zones with.
//
// With Change it removes and adds only the edit's own records, so the
// record set's other records stay exactly as the panel stored them
// (CyberPanel stores TXT without quotes; a REPLACE writes every record of
// the set back in PowerDNS's own form, with quotes). PowerDNS answers a
// PRUNE that matched nothing as a success (measured on PowerDNS 5.0.7, for
// a TXT CyberPanel stored without quotes), so the zone is read again after
// the change and anything but the expected set is put right with a REPLACE
// of the whole set. A TTL change of a set that keeps other records is a
// REPLACE too: an RRset has one TTL (RFC 2181 5.2), and EXTEND gives only
// the new record its TTL. Without Change every edit is a REPLACE.
type PowerDNSApplier struct {
	Read    func(ctx context.Context, zone string) (*zonefile.Canonical, error)
	Replace func(ctx context.Context, zone, owner, typ string, ttl int, rdata []string) error
	Change  func(ctx context.Context, zone, owner, typ string, ttl int, remove, add []string) error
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
	typ := strings.ToUpper(w.Type)
	if a.Change != nil {
		cur, curTTL := currentSet(c, owner, typ)
		remove, add := setDiff(cur, set), setDiff(set, cur)
		kept := len(cur) - len(remove)
		chTTL := ttl
		if len(add) == 0 && len(cur) > 0 {
			chTTL = curTTL // a removal leaves the set's TTL as it is
		}
		if (len(remove) > 0 || len(add) > 0) && (kept == 0 || chTTL == curTTL || len(cur) == 0) {
			if a.Change(ctx, w.Zone, owner, typ, chTTL, remove, add) == nil {
				if after, err := a.Read(ctx, w.Zone); err == nil {
					got, gotTTL := currentSet(after, owner, typ)
					if len(setDiff(got, set)) == 0 && len(setDiff(set, got)) == 0 && (len(set) == 0 || gotTTL == ttl) {
						return false, nil
					}
				}
			}
			// The change failed, matched nothing, or the set isn't the
			// expected one: the whole set is written.
		}
	}
	return false, a.Replace(ctx, w.Zone, owner, typ, ttl, set)
}

// currentSet is the canonical rdata of owner's typ records in c, and their TTL.
func currentSet(c *zonefile.Canonical, owner, typ string) (rdata []string, ttl int) {
	for _, l := range c.Lines {
		f := strings.SplitN(l, " ", 5)
		if len(f) >= 4 && f[0] == owner && f[3] == typ {
			rdata = append(rdata, rdataOf(l))
			ttl, _ = strconv.Atoi(f[1])
		}
	}
	return rdata, ttl
}

// setDiff is what of a is not in b.
func setDiff(a, b []string) []string {
	var out []string
	for _, v := range a {
		if indexOf(b, v) < 0 {
			out = append(out, v)
		}
	}
	return out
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

// Spool is the root helper's side of the spool (D-42). The agent user owns
// the state directory and everything the agent writes in it, so the helper
// never uses a path there: the state directory, writeback/ and inbox/ are
// opened once, without following a link, and checked to be directories the
// agent user owns; every file is then read, created, renamed and removed
// relative to those descriptors, never through a link, and checked on its
// own descriptor (regular, the agent's, one link, at most MaxSpoolFile).
type Spool struct {
	state, wb, inbox *safefs.Dir
	uid, gid         int

	// Removed, when set, is told of every inbox entry Edits removes unread:
	// its name (the edit's id) and why, never its content.
	Removed func(name, reason string)
}

// SpooledEdit is one edit read from the inbox.
type SpooledEdit struct {
	Writeback protocol.Writeback
	name      string
}

// OpenSpool opens stateDir's spool for the root helper. uid and gid are the
// agent user's. With no spool directory yet there is nothing to do: the
// result has no inbox.
func OpenSpool(stateDir string, uid, gid int) (*Spool, error) {
	s := &Spool{uid: uid, gid: gid}
	var err error
	if s.state, err = s.agentDir(nil, stateDir); err != nil {
		return nil, err
	}
	if s.wb, err = s.agentDir(s.state, SpoolDir); err != nil {
		s.Close()
		if errors.Is(err, fs.ErrNotExist) {
			return &Spool{uid: uid, gid: gid}, nil
		}
		return nil, err
	}
	if s.inbox, err = s.agentDir(s.wb, "inbox"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		s.Close()
		return nil, err
	}
	return s, nil
}

// agentDir opens a directory the agent user owns (parent nil: path).
func (s *Spool) agentDir(parent *safefs.Dir, name string) (*safefs.Dir, error) {
	var d *safefs.Dir
	var err error
	if parent == nil {
		d, err = safefs.OpenDir(name)
	} else {
		d, err = parent.OpenDir(name)
	}
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		return nil, fmt.Errorf("%w (not a directory, or a symbolic link: never followed)", err)
	}
	fi, err := d.Info()
	if err == nil && (!fi.IsDir() || fi.UID != s.uid) {
		err = fmt.Errorf("%s is not a directory the agent user owns (owner uid %d)", d.Name(), fi.UID)
	}
	if err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

// Close releases the descriptors.
func (s *Spool) Close() {
	for _, d := range []*safefs.Dir{s.inbox, s.wb, s.state} {
		d.Close()
	}
}

func (s *Spool) jsonNames() ([]string, error) {
	if s.inbox == nil {
		return nil, nil
	}
	names, err := s.inbox.Names()
	if err != nil {
		return nil, err
	}
	out := names[:0]
	for _, n := range names {
		if strings.HasSuffix(n, ".json") {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out, nil
}

// Edits returns up to MaxPerPull spooled edits. An entry that is not a
// regular file the agent user owns with one link and at most MaxSpoolFile
// bytes, or doesn't parse, or isn't named after its id, is removed, never
// acted on (the entry itself: a link is removed, not followed).
func (s *Spool) Edits() ([]SpooledEdit, error) {
	names, err := s.jsonNames()
	if err != nil {
		return nil, err
	}
	var out []SpooledEdit
	for _, n := range names {
		w, reason := s.read(n)
		if reason != "" {
			err := s.inbox.Remove(n)
			if err != nil {
				reason += fmt.Sprintf("; not removed: %v", err)
			}
			if s.Removed != nil {
				s.Removed(n, reason)
			}
			continue
		}
		out = append(out, SpooledEdit{Writeback: w, name: n})
		if len(out) >= MaxPerPull {
			break
		}
	}
	return out, nil
}

// read returns the spooled edit, or why it is refused ("" when it isn't).
// The reason never quotes the entry's content.
func (s *Spool) read(name string) (protocol.Writeback, string) {
	var w protocol.Writeback
	f, fi, err := s.inbox.Open(name)
	if err != nil {
		return w, fmt.Sprintf("can't be opened (a link, or not a file): %v", err)
	}
	defer f.Close()
	switch {
	case !fi.IsRegular():
		return w, "not a regular file"
	case fi.UID != s.uid:
		return w, fmt.Sprintf("owned by uid %d, not the agent user", fi.UID)
	case fi.Nlink != 1:
		return w, fmt.Sprintf("has %d links", fi.Nlink)
	case fi.Size > MaxSpoolFile:
		return w, fmt.Sprintf("larger than %d bytes", MaxSpoolFile)
	}
	b, err := safefs.ReadAllLimit(f, MaxSpoolFile, name)
	if err != nil {
		return w, "can't be read"
	}
	if json.Unmarshal(b, &w) != nil {
		return w, "not an edit (doesn't parse)"
	}
	if spoolName(w.ID) != name {
		return w, fmt.Sprintf("holds edit %d, not the one its name says", w.ID)
	}
	return w, ""
}

// Take removes a spooled edit: before it is made, so it is made at most once.
func (s *Spool) Take(e SpooledEdit) error { return s.inbox.Remove(e.name) }

// Discard removes every spooled edit unread (WRITEBACK off: the helper acts
// on nothing the agent wrote) and returns how many there were.
func (s *Spool) Discard() (int, error) {
	names, err := s.jsonNames()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, name := range names {
		if s.inbox.Remove(name) == nil {
			n++
		}
	}
	return n, nil
}

// WriteResult stores a result for the agent to acknowledge in
// writeback/outbox, owned by the agent user so it can read and remove it:
// created new (O_EXCL, never through a link), chowned on its descriptor,
// then renamed into place, all relative to the outbox's descriptor.
func (s *Spool) WriteResult(r protocol.WritebackResult) error {
	if s.wb == nil {
		return errors.New("no spool directory")
	}
	if !ValidNonce(r.Nonce) || r.ID <= 0 {
		return errors.New("the result has no valid id and nonce")
	}
	out, err := s.outbox()
	if err != nil {
		return err
	}
	defer out.Close()
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	name := spoolName(r.ID)
	tmp := name + ".tmp"
	if err := out.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := out.Create(tmp, 0o640)
	if err != nil {
		return err
	}
	// Create gave it exactly 0640 (the unit's UMask=0077 aside, and with no
	// ACL inherited, D-44) while it was still root's, so giving it to the
	// agent user is the last change: the helper needs no CAP_FOWNER.
	_, err = f.Write(b)
	if err == nil {
		err = f.Chown(s.uid, s.gid)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		out.Remove(tmp)
		return err
	}
	return out.Rename(tmp, name)
}

// outbox opens writeback/outbox, making it when missing; it is the agent
// user's (it reads and removes the results), so one root made is given to
// it, on its descriptor.
func (s *Spool) outbox() (*safefs.Dir, error) {
	const name = "outbox"
	d, err := s.wb.OpenDir(name)
	if errors.Is(err, fs.ErrNotExist) {
		if err := s.wb.Mkdir(name, 0o750); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
		d, err = s.wb.OpenDir(name)
	}
	if err != nil {
		return nil, fmt.Errorf("%w (not a directory, or a symbolic link: never followed)", err)
	}
	fi, err := d.Info()
	if err == nil && (!fi.IsDir() || (fi.UID != s.uid && fi.UID != 0)) {
		err = fmt.Errorf("%s is not a directory the agent user owns (owner uid %d)", d.Name(), fi.UID)
	}
	if err == nil && fi.UID != s.uid {
		err = d.Chown(s.uid, s.gid)
	}
	if err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}
