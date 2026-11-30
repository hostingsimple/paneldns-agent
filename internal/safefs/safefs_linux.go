//go:build linux

package safefs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"syscall"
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
	return os.NewFile(uintptr(fd), d.sub(name)), nil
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
	return pathErr("mkdir", d.sub(name), syscall.Mkdirat(d.fd, name, uint32(perm.Perm())))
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
