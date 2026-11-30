//go:build linux

package safefs

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// aclXattr is an ACL in the kernel's xattr format (acl(5), posix_acl_xattr).
func aclXattr(entries ...[3]uint32) []byte {
	b := binary.LittleEndian.AppendUint32(nil, 2)
	for _, e := range entries {
		b = binary.LittleEndian.AppendUint16(b, uint16(e[0]))
		b = binary.LittleEndian.AppendUint16(b, uint16(e[1]))
		b = binary.LittleEndian.AppendUint32(b, e[2])
	}
	return b
}

const (
	aclUserObj  = 0x01
	aclUser     = 0x02
	aclGroupObj = 0x04
	aclMask     = 0x10
	aclOther    = 0x20
	noID        = 0xffffffff
)

// WithDefaultACL makes a directory whose default ACL gives another user
// rwx and everyone read: what an admin's `setfacl -d -m u:bob:rwx,o::r`
// on a parent leaves, and what the kernel then applies instead of the
// umask. It skips when the file system has no ACLs.
func withDefaultACL(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	def := aclXattr([3]uint32{aclUserObj, 7, noID}, [3]uint32{aclUser, 7, 12345}, [3]uint32{aclGroupObj, 7, noID},
		[3]uint32{aclMask, 7, noID}, [3]uint32{aclOther, 4, noID})
	if err := syscall.Setxattr(dir, xattrACLDefault, def, 0); err != nil {
		t.Skipf("no POSIX ACLs here: %v", err)
	}
	return dir
}

func hasXattr(t *testing.T, p, name string) bool {
	t.Helper()
	_, err := syscall.Getxattr(p, name, make([]byte, 256))
	if err == nil {
		return true
	}
	if !errors.Is(err, syscall.ENODATA) {
		t.Fatalf("getxattr %s %s: %v", p, name, err)
	}
	return false
}

// D-44 (review L-6): what root creates by descriptor in a directory with a
// default ACL gets exactly the mode asked for and no inherited ACL: the
// default ACL's user 12345 and its "other" read never reach it.
func TestCreateAndMkdirDropInheritedACLs(t *testing.T) {
	dir := withDefaultACL(t)
	// Without the fix: a plain create there inherits the ACL.
	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	if !hasXattr(t, plain, xattrACLAccess) {
		t.Skip("the file system didn't apply the default ACL")
	}
	d, err := OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	f, err := d.Create("result.json.tmp", 0o640)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := d.Mkdir("outbox", 0o750); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]os.FileMode{"result.json.tmp": 0o640, "outbox": 0o750} {
		full := filepath.Join(dir, p)
		fi, err := os.Stat(full)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s: mode %o, want %o", p, fi.Mode().Perm(), want)
		}
		if hasXattr(t, full, xattrACLAccess) {
			t.Errorf("%s kept an inherited access ACL", p)
		}
		if fi.IsDir() && hasXattr(t, full, xattrACLDefault) {
			t.Errorf("%s kept an inherited default ACL", p)
		}
	}
	// Ensure (prepare-state's accounts/) too.
	if err := Ensure(d, "accounts", 0o750, -1, -1); err != nil {
		t.Fatal(err)
	}
	if hasXattr(t, filepath.Join(dir, "accounts"), xattrACLAccess) || hasXattr(t, filepath.Join(dir, "accounts"), xattrACLDefault) {
		t.Error("accounts/ kept an inherited ACL")
	}
	// ExactMode on an open file (state.WriteAtomic).
	g, err := os.CreateTemp(dir, "x")
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if err := ExactMode(g, 0o600); err != nil {
		t.Fatal(err)
	}
	if hasXattr(t, g.Name(), xattrACLAccess) {
		t.Error("ExactMode kept the inherited ACL")
	}
}

// prepare-state removes a default ACL from the state directory itself.
func TestStripDefaultACL(t *testing.T) {
	dir := withDefaultACL(t)
	d, err := OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := d.StripDefaultACL(); err != nil {
		t.Fatal(err)
	}
	if hasXattr(t, dir, xattrACLDefault) {
		t.Fatal("default ACL kept")
	}
	if err := d.StripDefaultACL(); err != nil {
		t.Fatalf("none there: %v", err)
	}
}
