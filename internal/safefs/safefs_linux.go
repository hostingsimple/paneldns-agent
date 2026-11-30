//go:build linux

package safefs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"syscall"
	"unsafe"
)

// oPath is O_PATH (the syscall package defines it on arm64 only).
const oPath = 0x200000

// Dir is a directory opened by descriptor, never through a symbolic link.
type Dir struct {
	fd   int
	name string
}

func pathErr(op, p string, err error) error {
	if err == nil {
		return nil
	}
	return &fs.PathError{Op: op, Path: p, Err: err}
}

// OpenDir opens the directory at p. Its last component must not be a link
// (ELOOP otherwise); the components above it are followed, and must be
// root's to trust (the caller names a root-owned path such as
// /var/lib/paneldns-agent, whose parent the agent user can't change).
func OpenDir(p string) (*Dir, error) {
	fd, err := syscall.Open(p, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, pathErr("open", p, err)
	}
	return &Dir{fd: fd, name: p}, nil
}

// Name is the directory's path as it was opened (for messages).
func (d *Dir) Name() string { return d.name }

func (d *Dir) sub(name string) string { return path.Join(d.name, name) }

// Close releases the descriptor.
func (d *Dir) Close() error {
	if d == nil || d.fd < 0 {
		return nil
	}
	err := syscall.Close(d.fd)
	d.fd = -1
	return err
}

func info(st *syscall.Stat_t) Info {
	m := fs.FileMode(st.Mode & 0o777)
	switch st.Mode & syscall.S_IFMT {
	case syscall.S_IFDIR:
		m |= fs.ModeDir
	case syscall.S_IFREG:
	case syscall.S_IFLNK:
		m |= fs.ModeSymlink
	case syscall.S_IFIFO:
		m |= fs.ModeNamedPipe
	case syscall.S_IFSOCK:
		m |= fs.ModeSocket
	case syscall.S_IFCHR:
		m |= fs.ModeDevice | fs.ModeCharDevice
	case syscall.S_IFBLK:
		m |= fs.ModeDevice
	default:
		m |= fs.ModeIrregular
	}
	return Info{Mode: m, UID: int(st.Uid), GID: int(st.Gid), Nlink: uint64(st.Nlink), Size: st.Size}
}

func fstat(fd int, p string) (Info, error) {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return Info{}, pathErr("fstat", p, err)
	}
	return info(&st), nil
}

// Info is fstat of the directory itself.
func (d *Dir) Info() (Info, error) { return fstat(d.fd, d.name) }

// OpenDir opens the directory name inside d, never through a link.
func (d *Dir) OpenDir(name string) (*Dir, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	fd, err := syscall.Openat(d.fd, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, pathErr("open", d.sub(name), err)
	}
	return &Dir{fd: fd, name: d.sub(name)}, nil
}

// Lstat reports the entry name itself (a link is reported as a link).
func (d *Dir) Lstat(name string) (Info, error) {
	if err := checkName(name); err != nil {
		return Info{}, err
	}
	fd, err := syscall.Openat(d.fd, name, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return Info{}, pathErr("lstat", d.sub(name), err)
	}
	defer syscall.Close(fd)
	return fstat(fd, d.sub(name))
}

// Names lists the directory's entries.
func (d *Dir) Names() ([]string, error) {
	// A new open file description of the same directory, so the listing
	// has its own offset.
	fd, err := syscall.Openat(d.fd, ".", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, pathErr("open", d.name, err)
	}
	f := os.NewFile(uintptr(fd), d.name)
	defer f.Close()
	return f.Readdirnames(-1)
}

// Open opens name for reading: never through a link (ELOOP), never
// blocking (a FIFO), and returns fstat of what it opened, so the caller
// checks the file it reads, not a name that may since have changed.
func (d *Dir) Open(name string) (*os.File, Info, error) {
	if err := checkName(name); err != nil {
		return nil, Info{}, err
	}
	fd, err := syscall.Openat(d.fd, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, Info{}, pathErr("open", d.sub(name), err)
	}
	fi, err := fstat(fd, d.sub(name))
	if err != nil {
		syscall.Close(fd)
		return nil, Info{}, err
	}
	return os.NewFile(uintptr(fd), d.sub(name)), fi, nil
}

// Create makes a new file name (O_EXCL: never an existing file, never
// through a link) with mode perm, for writing.
func (d *Dir) Create(name string, perm fs.FileMode) (*os.File, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	fd, err := syscall.Openat(d.fd, name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_NOCTTY|syscall.O_CLOEXEC, uint32(perm.Perm()))
	if err != nil {
		return nil, pathErr("create", d.sub(name), err)
	}
	// D-44 (review L-6): an ACL the file inherited from a default ACL on d
	// is removed, and the mode set exactly: with a default ACL the kernel
	// ignores the umask, and its named entries would read the file up to
	// perm's group bits.
	if err := exactMode(fd, perm); err != nil {
		syscall.Close(fd)
		syscall.Unlinkat(d.fd, name)
		return nil, pathErr("create", d.sub(name), err)
	}
	return os.NewFile(uintptr(fd), d.sub(name)), nil
}

// ACL extended attributes (acl(5)).
const (
	xattrACLAccess  = "system.posix_acl_access"
	xattrACLDefault = "system.posix_acl_default"
)

// stripACLs removes fd's access ACL and, for a directory, its default ACL.
// None there, or a file system without ACLs, is not an error.
func stripACLs(fd int) error {
	for _, name := range []string{xattrACLAccess, xattrACLDefault} {
		p, err := syscall.BytePtrFromString(name)
		if err != nil {
			return err
		}
		_, _, e := syscall.Syscall(syscall.SYS_FREMOVEXATTR, uintptr(fd), uintptr(unsafe.Pointer(p)), 0)
		switch e {
		case 0, syscall.ENODATA, syscall.ENOTSUP, syscall.EINVAL:
			// EINVAL: a default ACL on a file that isn't a directory.
		default:
			return e
		}
	}
	return nil
}

// exactMode gives fd exactly perm: no ACL, no default ACL.
func exactMode(fd int, perm fs.FileMode) error {
	if err := stripACLs(fd); err != nil {
		return err
	}
	return syscall.Fchmod(fd, uint32(perm.Perm()))
}

// ExactMode gives an open file exactly mode perm, with any ACL it
// inherited (and a directory's default ACL) removed (D-44).
func ExactMode(f *os.File, perm fs.FileMode) error {
	rc, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var e error
	if err := rc.Control(func(fd uintptr) { e = exactMode(int(fd), perm) }); err != nil {
		return err
	}
	return pathErr("chmod", f.Name(), e)
}

// StripDefaultACL removes the directory's default ACL (its access ACL and
// mode stay as they are). None there is not an error.
func (d *Dir) StripDefaultACL() error {
	p, err := syscall.BytePtrFromString(xattrACLDefault)
	if err != nil {
		return err
	}
	_, _, e := syscall.Syscall(syscall.SYS_FREMOVEXATTR, uintptr(d.fd), uintptr(unsafe.Pointer(p)), 0)
	switch e {
	case 0, syscall.ENODATA, syscall.ENOTSUP:
		return nil
	}
	return pathErr("removexattr", d.name, e)
}

// ExactMode gives the directory exactly mode perm on its descriptor, with
// its access and default ACLs removed (D-44).
func (d *Dir) ExactMode(perm fs.FileMode) error {
	return pathErr("chmod", d.name, exactMode(d.fd, perm))
}

// Remove unlinks the entry name (a link is removed, not its target). A
// directory is not removed.
func (d *Dir) Remove(name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	return pathErr("remove", d.sub(name), syscall.Unlinkat(d.fd, name))
}

// Rename renames old to new inside d (new is replaced, as rename(2) does;
// a link at new is replaced itself, never followed).
func (d *Dir) Rename(old, new string) error {
	if err := checkName(old); err != nil {
		return err
	}
	if err := checkName(new); err != nil {
		return err
	}
	return pathErr("rename", d.sub(old), syscall.Renameat(d.fd, old, d.fd, new))
}

// Mkdir makes the directory name inside d.
func (d *Dir) Mkdir(name string, perm fs.FileMode) error {
	if err := checkName(name); err != nil {
		return err
	}
	if err := syscall.Mkdirat(d.fd, name, uint32(perm.Perm())); err != nil {
		return pathErr("mkdir", d.sub(name), err)
	}
	// D-44 (review L-6): no ACL inherited from a default ACL on d, so the
	// new directory has exactly perm and passes nothing on.
	fd, err := syscall.Openat(d.fd, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return pathErr("mkdir", d.sub(name), err)
	}
	defer syscall.Close(fd)
	return pathErr("mkdir", d.sub(name), exactMode(fd, perm))
}

// Chown sets the directory's owner on its descriptor.
func (d *Dir) Chown(uid, gid int) error {
	return pathErr("chown", d.name, syscall.Fchown(d.fd, uid, gid))
}

// Chmod sets the directory's mode on its descriptor.
func (d *Dir) Chmod(mode fs.FileMode) error {
	return pathErr("chmod", d.name, syscall.Fchmod(d.fd, uint32(mode.Perm())))
}

func openNonblock(p string) (*os.File, error) {
	fd, err := syscall.Open(p, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, pathErr("open", p, err)
	}
	return os.NewFile(uintptr(fd), p), nil
}

func readBeneath(root string, parts []string, max int64) ([]byte, error) {
	fd, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, pathErr("open", root, err)
	}
	d := &Dir{fd: fd, name: root}
	defer func() { d.Close() }()
	for _, p := range parts[:len(parts)-1] {
		sub, err := d.OpenDir(p)
		if err != nil {
			return nil, linkErr(err, d.sub(p))
		}
		d.Close()
		d = sub
	}
	last := parts[len(parts)-1]
	f, fi, err := d.Open(last)
	if err != nil {
		return nil, linkErr(err, d.sub(last))
	}
	defer f.Close()
	if !fi.IsRegular() {
		return nil, &fs.PathError{Op: "read", Path: d.sub(last), Err: ErrNotRegular}
	}
	if fi.Size > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", d.sub(last), max)
	}
	return ReadAllLimit(f, max, d.sub(last))
}

// linkErr reports ELOOP from an O_NOFOLLOW open (a link at the name), or
// ENOTDIR from an O_DIRECTORY|O_NOFOLLOW one (a link to a directory, or a
// file), as ErrLink when the name is a link.
func linkErr(err error, p string) error {
	if errors.Is(err, syscall.ELOOP) {
		return &fs.PathError{Op: "open", Path: p, Err: ErrLink}
	}
	if errors.Is(err, syscall.ENOTDIR) {
		if fi, lerr := os.Lstat(p); lerr == nil && fi.Mode()&fs.ModeSymlink != 0 {
			return &fs.PathError{Op: "open", Path: p, Err: ErrLink}
		}
	}
	return err
}
