//go:build linux

package state

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// D-44 (review L-6): a state file written into a directory with a default
// ACL gets exactly its mode, not the default ACL's entries (the kernel
// ignores the umask there): the agent's key stays 0600 with no ACL.
func TestWriteAtomicDropsInheritedACL(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	os.Mkdir(dir, 0o700)
	le := binary.LittleEndian
	def := le.AppendUint32(nil, 2)
	for _, e := range [][3]uint32{{0x01, 7, 0xffffffff}, {0x02, 7, 12345}, {0x04, 7, 0xffffffff}, {0x10, 7, 0xffffffff}, {0x20, 4, 0xffffffff}} {
		def = le.AppendUint32(le.AppendUint16(le.AppendUint16(def, uint16(e[0])), uint16(e[1])), e[2])
	}
	if err := syscall.Setxattr(dir, "system.posix_acl_default", def, 0); err != nil {
		t.Skipf("no POSIX ACLs here: %v", err)
	}
	for _, mode := range []os.FileMode{0o600, 0o640} {
		p := filepath.Join(dir, "f"+mode.String())
		if err := WriteAtomic(p, []byte("x"), mode); err != nil {
			t.Fatal(err)
		}
		fi, _ := os.Stat(p)
		if fi.Mode().Perm() != mode {
			t.Errorf("mode %o, want %o", fi.Mode().Perm(), mode)
		}
		if _, err := syscall.Getxattr(p, "system.posix_acl_access", make([]byte, 256)); !errors.Is(err, syscall.ENODATA) {
			t.Errorf("%o file kept an inherited ACL (%v)", mode, err)
		}
	}
}
