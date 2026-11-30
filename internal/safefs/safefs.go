// Package safefs is how root touches files in a tree another user controls
// (docs/DECISIONS.md D-42). The agent user owns /var/lib/paneldns-agent, so
// a root process that opens, creates, removes or chowns a path in it by name
// can be sent anywhere by a symbolic link the agent planted, or raced by a
// rename. Here every directory is opened once, without following a link,
// its owner and type are checked on the descriptor, and every later
// operation is relative to that descriptor: a name never resolves through a
// link, and what was checked is what is used.
//
// Only Linux has the implementation; elsewhere every call fails, as the root
// helpers run only on Linux.
package safefs

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"time"
)

// ErrUnsupported is returned off Linux.
var ErrUnsupported = errors.New("safefs: only supported on Linux")

// ErrNotRegular is ReadRegular's refusal of anything but a regular file.
var ErrNotRegular = errors.New("not a regular file")

// Info is what fstat reports about a descriptor.
type Info struct {
	Mode  fs.FileMode // type bits and permissions, as os.FileMode
	UID   int
	GID   int
	Nlink uint64
	Size  int64
}

// IsDir reports a directory.
func (i Info) IsDir() bool { return i.Mode.IsDir() }

// IsRegular reports a regular file.
func (i Info) IsRegular() bool { return i.Mode.IsRegular() }

// checkName refuses anything but one plain directory entry name.
func checkName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, '/') || strings.ContainsRune(name, 0) {
		return fmt.Errorf("safefs: %q is not a file name", name)
	}
	return nil
}

// ReadAllLimit reads at most max bytes from r, failing when there is more.
func ReadAllLimit(r io.Reader, max int64, what string) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", what, max)
	}
	return b, nil
}

// ReadRegular reads a file of at most max bytes that root reads on another
// user's behalf (zone and named.conf files at enrolment, fix-acls). Links
// are followed, as named follows them, but the open never blocks (a FIFO
// planted at the name) and anything but a regular file is refused (a FIFO,
// a device such as /dev/zero), before a byte is read.
func ReadRegular(path string, max int64) ([]byte, error) {
	f, err := openNonblock(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, &fs.PathError{Op: "read", Path: path, Err: ErrNotRegular}
	}
	if fi.Size() > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, max)
	}
	return ReadAllLimit(f, max, path)
}

// afterCheck runs between checking a file and changing it (tests: a rename
// in between must not change which file is changed).
var afterCheck = func(string) {}

// ChownFiles gives the named files in dir to uid:gid, each checked and
// changed on its own descriptor: opened without following a link and
// without blocking, then only a regular file with one link that accept
// takes (nil: any) is chowned. A hard link renamed into place after the
// check can't redirect the change, since the check and the change are on
// the same open file. It returns the names it changed; a name that is
// missing or refused is skipped.
func ChownFiles(dir *Dir, names []string, uid, gid int, accept func(Info) bool) ([]string, error) {
	var changed []string
	for _, n := range names {
		f, fi, err := dir.Open(n)
		if err != nil {
			continue
		}
		ok := fi.IsRegular() && fi.Nlink == 1 && (accept == nil || accept(fi))
		if ok {
			afterCheck(n)
			err = f.Chown(uid, gid)
		}
		f.Close()
		if err != nil {
			return changed, fmt.Errorf("%s/%s: %w", dir.Name(), n, err)
		}
		if ok {
			changed = append(changed, n)
		}
	}
	return changed, nil
}

// Ensure makes sure parent/name is a real directory (never a link) with
// the given owner and mode, creating it when missing. A link, or anything
// else that is not a directory, at the name is removed first: parent is a
// directory another user controls, so whatever is there is theirs. So is a
// directory there that uid doesn't own (uid -1: any owner is kept): it is
// moved aside, with whatever its maker put in it, and a new one made, so
// nothing planted inside it ends up in a directory that becomes uid's (a
// directory as a temporary name that blocks a helper, a link). A directory
// made here must still be one uid or this process owns when it is opened.
// The owner and mode are set on the opened directory's descriptor.
func Ensure(parent *Dir, name string, mode fs.FileMode, uid, gid int) error {
	d, err := parent.OpenDir(name)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		if rerr := parent.Remove(name); rerr != nil {
			return fmt.Errorf("%s/%s: %v, and it can't be removed: %w", parent.Name(), name, err, rerr)
		}
		err = fs.ErrNotExist
	}
	if err == nil && uid >= 0 {
		fi, ierr := d.Info()
		if ierr != nil {
			d.Close()
			return ierr
		}
		if fi.UID != uid {
			d.Close()
			aside := name + ".replaced-" + strconv.FormatInt(time.Now().UnixNano(), 36)
			if rerr := parent.Rename(name, aside); rerr != nil {
				return fmt.Errorf("%s/%s is owned by uid %d and can't be moved aside: %w", parent.Name(), name, fi.UID, rerr)
			}
			err = fs.ErrNotExist
		}
	}
	if errors.Is(err, fs.ErrNotExist) {
		if err := parent.Mkdir(name, mode); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		if d, err = parent.OpenDir(name); err != nil {
			return err
		}
		if fi, ierr := d.Info(); ierr != nil || (uid >= 0 && fi.UID != uid && fi.UID != os.Geteuid()) {
			d.Close()
			if ierr != nil {
				return ierr
			}
			return fmt.Errorf("%s/%s was replaced while it was being made", parent.Name(), name)
		}
	}
	defer d.Close()
	if err := d.Chown(uid, gid); err != nil {
		return err
	}
	return d.ExactMode(mode)
}

// ErrLink is ReadBeneath's refusal of a symbolic link below its root.
var ErrLink = errors.New("a symbolic link; not followed")

// beneathParts splits rel, a path relative to a root, into its names.
func beneathParts(rel string) ([]string, error) {
	parts := strings.Split(rel, "/")
	for _, p := range parts {
		if err := checkName(p); err != nil {
			return nil, err
		}
	}
	return parts, nil
}

// ReadBeneath reads root/rel, a regular file of at most max bytes, without
// following a symbolic link at any component below root (root itself, the
// panel's or named's directory, is followed). It never blocks on a FIFO.
// So a link put inside a directory the zone files live in can't make the
// reader open a file elsewhere (D-44).
func ReadBeneath(root, rel string, max int64) ([]byte, error) {
	parts, err := beneathParts(rel)
	if err != nil {
		return nil, err
	}
	return readBeneath(root, parts, max)
}
