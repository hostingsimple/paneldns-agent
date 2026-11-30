//go:build linux

package writeback

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/protocol"
	"github.com/hostingsimple/paneldns-agent/internal/zonefile"
)

// The tests run as an ordinary user, who stands in for root (rootUID).

func helperStore(t *testing.T, dir string) *HelperStore {
	t.Helper()
	h, err := OpenHelperStore(dir, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func admitted(id int64, zone string, exp time.Time) protocol.Writeback {
	return protocol.Writeback{ID: id, Zone: zone, ExpiresAt: exp.Unix()}
}

func code(err error) string {
	if f, ok := err.(*Failure); ok {
		return f.Code
	}
	if err != nil {
		return err.Error()
	}
	return ""
}

// TestHelperStoreReplay (review L-2): an id the root helper admitted is
// refused again, also by the next run (the record is on disk, root's), until
// its edit expires.
func TestHelperStoreReplay(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "wb")
	now := time.Now()
	h := helperStore(t, dir)
	if err := h.Admit(admitted(41, "mapped.example", now.Add(time.Hour)), now); err != nil {
		t.Fatal(err)
	}
	if c := code(h.Admit(admitted(41, "mapped.example", now.Add(time.Hour)), now)); c != CodeReplayed {
		t.Fatalf("same run: %q, want replayed", c)
	}
	h = helperStore(t, dir)
	if c := code(h.Admit(admitted(41, "other.example", now.Add(time.Hour)), now)); c != CodeReplayed {
		t.Fatalf("next run: %q, want replayed", c)
	}
	if fi, err := os.Stat(filepath.Join(dir, HelperStoreFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("record: %v %v", fi, err)
	}
	// Past its expiry the id is forgotten (Check refuses such an edit).
	later := now.Add(2 * time.Hour)
	if err := helperStore(t, dir).Admit(admitted(41, "mapped.example", later.Add(time.Hour)), later); err != nil {
		t.Fatalf("after expiry: %v", err)
	}
}

// TestHelperStoreCaps: at most MaxPerZoneDay a zone and MaxPerServerDay in
// all, counted by the helper itself; a new UTC day starts again.
func TestHelperStoreCaps(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "wb")
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	exp := now.Add(time.Hour)
	h := helperStore(t, dir)
	for i := 0; i < MaxPerZoneDay; i++ {
		if err := h.Admit(admitted(int64(i+1), "Mapped.Example.", exp), now); err != nil {
			t.Fatalf("edit %d: %v", i+1, err)
		}
	}
	if c := code(h.Admit(admitted(9000, "mapped.example", exp), now)); c != CodeCap {
		t.Fatalf("zone cap: %q", c)
	}
	if err := h.Admit(admitted(9001, "other.example", exp), now); err != nil {
		t.Fatalf("another zone: %v", err)
	}
	h.data.Total = MaxPerServerDay
	if c := code(h.Admit(admitted(9002, "third.example", exp), now)); c != CodeCap {
		t.Fatalf("server cap: %q", c)
	}
	tomorrow := now.Add(24 * time.Hour)
	if err := h.Admit(admitted(9003, "mapped.example", tomorrow.Add(time.Hour)), tomorrow); err != nil {
		t.Fatalf("next day: %v", err)
	}
}

// TestHelperStoreDirectory: only a directory root owns, 0700, never a
// link; a damaged record stops the helper rather than forgetting.
func TestHelperStoreDirectory(t *testing.T) {
	base := t.TempDir()
	if _, err := OpenHelperStore(filepath.Join(base, "made"), os.Getuid()); err != nil {
		t.Fatalf("missing directory not made: %v", err)
	}
	if _, err := OpenHelperStore(filepath.Join(base, "made"), os.Getuid()+1); err == nil {
		t.Error("accepted a directory another user owns")
	}
	open := filepath.Join(base, "open")
	os.Mkdir(open, 0o700)
	os.Chmod(open, 0o750)
	if _, err := OpenHelperStore(open, os.Getuid()); err == nil {
		t.Error("accepted 0750")
	}
	link := filepath.Join(base, "link")
	os.Symlink(filepath.Join(base, "made"), link)
	if _, err := OpenHelperStore(link, os.Getuid()); err == nil {
		t.Error("accepted a link")
	}
	os.WriteFile(filepath.Join(base, "made", HelperStoreFile), []byte("{not json"), 0o600)
	if _, err := OpenHelperStore(filepath.Join(base, "made"), os.Getuid()); err == nil {
		t.Error("accepted a damaged record")
	}
}

type countingApplier struct{ n int }

func (c *countingApplier) Apply(context.Context, protocol.Writeback) (bool, error) {
	c.n++
	return false, nil
}
func (*countingApplier) Results() []protocol.WritebackResult { return nil }

// TestApplyOneAdmit: the helper's record is consulted after Verify and
// before the panel is touched, so a replayed edit is never made twice.
func TestApplyOneAdmit(t *testing.T) {
	c := canon(t, zoneText)
	read := func(context.Context, string) (*zonefile.Canonical, error) { return c, nil }
	w := edit("create", nil, &protocol.WritebackRecord{Name: "shop", Type: "A", Content: "192.0.2.7", TTL: 300})
	w.RRSetHash = RRSetHash(c, "shop.mapped.example.", "A")
	h := helperStore(t, filepath.Join(t.TempDir(), "wb"))
	a := &countingApplier{}
	owners := fakeOwners{"mapped.example": "alice"}
	if res := ApplyOne(context.Background(), w, owners, read, a, time.Now(), h.Admit); res.Status != protocol.WritebackApplied {
		t.Fatalf("first: %+v", res)
	}
	res := ApplyOne(context.Background(), w, owners, read, a, time.Now(), h.Admit)
	if res.Status != protocol.WritebackFailed || res.Code != CodeReplayed || a.n != 1 {
		t.Fatalf("replay: %+v, applied %d times", res, a.n)
	}
}

// Before d92ef45 an edit on a panel this version can't write to went
// through Verify and the helper's record first. Now it answers unsupported
// without touching the record: the id is not in the replay set and nothing
// is counted against the caps, so the same id, and a full day's edits to the
// zone, are still admitted afterwards.
func TestUnsupportedNotCountedByHelperRecord(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "helper")
	h := helperStore(t, dir)
	ctx := context.Background()
	w := createShop(t)
	w.ExpiresAt = time.Now().Add(time.Hour).Unix()
	read := func(context.Context, string) (*zonefile.Canonical, error) { return canon(t, zoneText), nil }
	for i := 0; i < MaxPerZoneDay+5; i++ {
		res := ApplyOne(ctx, w, fakeOwners{"mapped.example": "alice"}, read, Unsupported{Panel: "hestiacp"}, time.Now(), h.Admit)
		if res.Code != CodeUnsupported {
			t.Fatalf("edit %d: %+v", i, res)
		}
	}
	h = helperStore(t, dir) // as saved on disk
	if err := h.Admit(w, time.Now()); err != nil {
		t.Fatalf("the id was recorded or counted for unsupported edits: %v", err)
	}
	for i := 1; i < MaxPerZoneDay; i++ {
		other := w
		other.ID = w.ID + int64(i)
		if err := h.Admit(other, time.Now()); err != nil {
			t.Fatalf("edit %d of the day refused after unsupported edits: %v", i+1, err)
		}
	}
}
