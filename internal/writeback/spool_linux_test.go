//go:build linux

package writeback

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/hostingsimple/paneldns-agent/internal/protocol"
)

// The root helper's spool (D-42). The tests run as one user, which plays
// the agent user: the spool's owner checks use os.Getuid().

func spoolEdit(t *testing.T, dir string, w protocol.Writeback) {
	t.Helper()
	if _, err := (SpoolApplier{StateDir: dir}).Apply(context.Background(), w); err != nil {
		t.Fatal(err)
	}
}

func openSpool(t *testing.T, dir string) *Spool {
	t.Helper()
	s, err := OpenSpool(dir, os.Getuid(), os.Getgid())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func okResult(w protocol.Writeback) protocol.WritebackResult {
	return protocol.WritebackResult{ID: w.ID, Nonce: w.Nonce, Status: protocol.WritebackApplied}
}

func TestSpoolRoundTrip(t *testing.T) {
	dir := t.TempDir()
	w := createShop(t)
	spoolEdit(t, dir, w)
	s := openSpool(t, dir)
	edits, err := s.Edits()
	if err != nil || len(edits) != 1 || edits[0].Writeback.ID != w.ID {
		t.Fatalf("edits %+v %v", edits, err)
	}
	if err := s.Take(edits[0]); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteResult(okResult(w)); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(filepath.Join(dir, OutboxDir, spoolName(w.ID)))
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o640 {
		t.Fatalf("result file %v %v", fi, err)
	}
	res := SpoolApplier{StateDir: dir}.Results()
	if len(res) != 1 || res[0].ID != w.ID {
		t.Fatalf("results %+v", res)
	}
}

// A link the agent user planted at the result's temporary name is never
// written through: the file it points to keeps its content.
func TestSpoolResultNeverThroughLink(t *testing.T) {
	dir := t.TempDir()
	w := createShop(t)
	spoolEdit(t, dir, w)
	victim := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(victim, []byte("root's file\n"), 0o644)
	out := filepath.Join(dir, OutboxDir)
	os.MkdirAll(out, 0o750)
	for _, n := range []string{spoolName(w.ID) + ".tmp", spoolName(w.ID)} {
		os.Remove(filepath.Join(out, n))
		if err := os.Symlink(victim, filepath.Join(out, n)); err != nil {
			t.Fatal(err)
		}
	}
	s := openSpool(t, dir)
	if err := s.WriteResult(okResult(w)); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "root's file\n" {
		t.Fatalf("written through the link: %q", b)
	}
	fi, err := os.Lstat(filepath.Join(out, spoolName(w.ID)))
	if err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("the result replaced the link with %v %v", fi, err)
	}
}

// writeback/ or its outbox replaced by a link to another directory: the
// helper refuses, and nothing is created or changed there.
func TestSpoolDirectoryLinksRefused(t *testing.T) {
	w := createShop(t)
	for _, which := range []string{SpoolDir, OutboxDir} {
		t.Run(which, func(t *testing.T) {
			dir := t.TempDir()
			spoolEdit(t, dir, w)
			elsewhere := t.TempDir()
			p := filepath.Join(dir, which)
			if which == SpoolDir {
				// The whole spool moved, then a link left at its name.
				os.Rename(p, filepath.Join(elsewhere, "moved"))
				os.Symlink(filepath.Join(elsewhere, "moved"), p)
			} else {
				os.RemoveAll(p)
				os.Symlink(elsewhere, p)
			}
			s, err := OpenSpool(dir, os.Getuid(), os.Getgid())
			if err == nil {
				defer s.Close()
				err = s.WriteResult(okResult(w))
			}
			if err == nil {
				t.Fatal("a link to another directory was used")
			}
			ents, _ := os.ReadDir(elsewhere)
			for _, e := range ents {
				if e.Name() != "moved" {
					t.Fatalf("created %s in the link's target", e.Name())
				}
			}
		})
	}
}

// An inbox that is a link to another directory: nothing there is listed,
// read or removed.
func TestSpoolInboxLinkRefused(t *testing.T) {
	dir := t.TempDir()
	w := createShop(t)
	spoolEdit(t, dir, w)
	elsewhere := t.TempDir()
	keep := filepath.Join(elsewhere, "settings.json")
	os.WriteFile(keep, []byte(`{"not":"an edit"}`), 0o600)
	inbox := filepath.Join(dir, InboxDir)
	os.RemoveAll(inbox)
	os.Symlink(elsewhere, inbox)
	s, err := OpenSpool(dir, os.Getuid(), os.Getgid())
	if err == nil {
		defer s.Close()
		edits, _ := s.Edits()
		s.Discard()
		if len(edits) != 0 {
			t.Errorf("edits read through the link: %+v", edits)
		}
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("a file in the link's target was removed: %v", err)
	}
}

// Entries that are not the agent's plain files are removed without being
// read through: a link (to a file elsewhere), a FIFO (which would block a
// plain open), a file with a second hard link, one too large.
func TestSpoolInboxEntriesChecked(t *testing.T) {
	dir := t.TempDir()
	w := createShop(t)
	spoolEdit(t, dir, w)
	inbox := filepath.Join(dir, InboxDir)
	b, _ := json.Marshal(w)

	elsewhere := t.TempDir()
	target := filepath.Join(elsewhere, "1.json")
	w1 := w
	w1.ID = 1
	b1, _ := json.Marshal(w1)
	os.WriteFile(target, b1, 0o600)
	os.Symlink(target, filepath.Join(inbox, "1.json"))

	if err := syscall.Mkfifo(filepath.Join(inbox, "2.json"), 0o600); err != nil {
		t.Fatal(err)
	}
	w3 := w
	w3.ID = 3
	b3, _ := json.Marshal(w3)
	os.WriteFile(filepath.Join(inbox, "3.json"), b3, 0o600)
	os.Link(filepath.Join(inbox, "3.json"), filepath.Join(elsewhere, "3-link"))
	os.WriteFile(filepath.Join(inbox, "4.json"), []byte(strings.Repeat(" ", MaxSpoolFile+1)), 0o600)
	// Not JSON, and an edit under another id's name: removed, and the log
	// says which and why without quoting them.
	os.WriteFile(filepath.Join(inbox, "5.json"), []byte("secret-looking text"), 0o600)
	os.WriteFile(filepath.Join(inbox, "6.json"), b1, 0o600)

	s := openSpool(t, dir)
	removed := map[string]string{}
	s.Removed = func(name, reason string) { removed[name] = reason }
	edits, err := s.Edits()
	if err != nil {
		t.Fatal(err)
	}
	if len(edits) != 1 || edits[0].Writeback.ID != w.ID {
		t.Fatalf("edits %+v", edits)
	}
	for _, n := range []string{"1.json", "2.json", "3.json", "4.json", "5.json", "6.json"} {
		if _, err := os.Lstat(filepath.Join(inbox, n)); err == nil {
			t.Errorf("%s kept", n)
		}
		if removed[n] == "" {
			t.Errorf("%s removed without a log line", n)
		}
		if strings.Contains(removed[n], "secret-looking") {
			t.Errorf("%s: the log quotes the entry: %q", n, removed[n])
		}
	}
	for n, want := range map[string]string{"2.json": "not a regular file", "3.json": "2 links", "4.json": "larger than", "5.json": "doesn't parse", "6.json": "holds edit 1"} {
		if !strings.Contains(removed[n], want) {
			t.Errorf("%s: reason %q, want %q", n, removed[n], want)
		}
	}
	if got, _ := os.ReadFile(target); string(got) != string(b1) {
		t.Error("the link's target changed")
	}
	_ = b
}

// WRITEBACK off: every spooled edit is removed unread, and no result is
// written.
func TestSpoolDiscard(t *testing.T) {
	dir := t.TempDir()
	w := createShop(t)
	spoolEdit(t, dir, w)
	s := openSpool(t, dir)
	if n, err := s.Discard(); err != nil || n != 1 {
		t.Fatalf("discard %d %v", n, err)
	}
	if ents, _ := os.ReadDir(filepath.Join(dir, InboxDir)); len(ents) != 0 {
		t.Fatalf("inbox %v", ents)
	}
	if _, err := os.Stat(filepath.Join(dir, OutboxDir)); err == nil {
		t.Fatal("an outbox was made")
	}
}

// A spool the agent user doesn't own is refused (here: owned by the test
// user, checked against another uid).
func TestSpoolOwnerChecked(t *testing.T) {
	dir := t.TempDir()
	spoolEdit(t, dir, createShop(t))
	if _, err := OpenSpool(dir, os.Getuid()+1, os.Getgid()); err == nil {
		t.Fatal("a state directory of another user was taken")
	}
}

// A result's nonce goes into a file root writes; it must be a plain token.
func TestSpoolResultNonceChecked(t *testing.T) {
	dir := t.TempDir()
	w := createShop(t)
	spoolEdit(t, dir, w)
	s := openSpool(t, dir)
	r := okResult(w)
	r.Nonce = "x /var/lib/paneldns-agent/p.so y"
	if err := s.WriteResult(r); err == nil {
		t.Fatal("a result with a free-text nonce was written")
	}
}
