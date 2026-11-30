//go:build !linux

package safefs

import (
	"io/fs"
	"os"
)

// Dir is unsupported off Linux.
type Dir struct{ name string }

// OpenDir fails off Linux.
func OpenDir(p string) (*Dir, error) {
	return nil, &fs.PathError{Op: "open", Path: p, Err: ErrUnsupported}
}

// Name is the directory's path.
func (d *Dir) Name() string { return d.name }

// Close does nothing.
func (d *Dir) Close() error { return nil }

// Info fails off Linux.
func (d *Dir) Info() (Info, error) { return Info{}, ErrUnsupported }

// OpenDir fails off Linux.
func (d *Dir) OpenDir(string) (*Dir, error) { return nil, ErrUnsupported }

// Lstat fails off Linux.
func (d *Dir) Lstat(string) (Info, error) { return Info{}, ErrUnsupported }

// Names fails off Linux.
func (d *Dir) Names() ([]string, error) { return nil, ErrUnsupported }

// Open fails off Linux.
func (d *Dir) Open(string) (*os.File, Info, error) { return nil, Info{}, ErrUnsupported }

// Create fails off Linux.
func (d *Dir) Create(string, fs.FileMode) (*os.File, error) { return nil, ErrUnsupported }

// Remove fails off Linux.
func (d *Dir) Remove(string) error { return ErrUnsupported }

// Rename fails off Linux.
func (d *Dir) Rename(string, string) error { return ErrUnsupported }

// Mkdir fails off Linux.
func (d *Dir) Mkdir(string, fs.FileMode) error { return ErrUnsupported }

// Chown fails off Linux.
func (d *Dir) Chown(int, int) error { return ErrUnsupported }

// Chmod fails off Linux.
func (d *Dir) Chmod(fs.FileMode) error { return ErrUnsupported }

// openNonblock is a plain open off Linux (development builds; the
// file-type check in ReadRegular still applies).
func openNonblock(p string) (*os.File, error) { return os.Open(p) }

// readBeneath off Linux (development builds): each component is checked
// with Lstat, then the file read by name.
func readBeneath(root string, parts []string, max int64) ([]byte, error) {
	p := root
	for _, c := range parts {
		p = p + "/" + c
		fi, err := os.Lstat(p)
		if err != nil {
			return nil, err
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return nil, &fs.PathError{Op: "open", Path: p, Err: ErrLink}
		}
	}
	return ReadRegular(p, max)
}

// ExactMode off Linux: the mode only (no ACLs to remove).
func ExactMode(f *os.File, perm fs.FileMode) error { return f.Chmod(perm) }

// ExactMode fails off Linux.
func (d *Dir) ExactMode(fs.FileMode) error { return ErrUnsupported }

// StripDefaultACL fails off Linux.
func (d *Dir) StripDefaultACL() error { return ErrUnsupported }
