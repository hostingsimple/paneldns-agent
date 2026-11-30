package owners

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"github.com/hostingsimple/paneldns-agent/internal/config"
	"github.com/hostingsimple/paneldns-agent/internal/safefs"
)

// Where the CyberPanel export lives (D-47), as the zone list (D-45) and the
// account email export (D-41): a directory of its own in the agent's state
// directory, root:paneldns-agent 0750, made by the package (prepare-state);
// the file root:paneldns-agent 0640. Root writes it, the agent user reads it
// and can't change it.
const (
	ExportDir      = "owners"
	ExportFile     = "domainowners"
	ExportDirMode  = 0o750
	ExportFileMode = 0o640
)

// CyberPanelExport is the owner file the agent reads on CyberPanel
// (OWNERS_FILE, written by enrol).
var CyberPanelExport = ExportPath(config.StateDir)

// ExportDirPath is the export's directory in stateDir.
func ExportDirPath(stateDir string) string { return filepath.Join(stateDir, ExportDir) }

// ExportPath is the export in stateDir.
func ExportPath(stateDir string) string {
	return filepath.ToSlash(filepath.Join(stateDir, ExportDir, ExportFile))
}

// exportHook runs at the named points of Export and RemoveExport (tests
// change the state directory there, as the agent user could at any moment).
var exportHook = func(string) {}

// openExportDir opens ExportDir in stateDir for the root helper (D-42): the
// agent user owns the state directory and can rename, replace and link
// entries in it at any time, so the state directory is opened without
// following a link, ExportDir relative to it without following one either,
// and its type, owner and mode are checked on the descriptor; every later
// operation is relative to that descriptor. With create, a missing
// ExportDir is made and given gid and ExportDirMode on its own descriptor,
// only while it is still the directory root just made. rootUID is root's
// uid (a seam for tests).
func openExportDir(stateDir string, gid, rootUID int, create bool) (*safefs.Dir, error) {
	st, err := safefs.OpenDir(stateDir)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	d, err := st.OpenDir(ExportDir)
	if errors.Is(err, fs.ErrNotExist) && create {
		if err := st.Mkdir(ExportDir, ExportDirMode); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
		exportHook("made")
		if d, err = st.OpenDir(ExportDir); err == nil {
			if fi, ierr := d.Info(); ierr == nil && fi.IsDir() && fi.UID == rootUID {
				if gid >= 0 {
					err = d.Chown(-1, gid)
				}
				if err == nil {
					err = d.Chmod(ExportDirMode) // the unit's UMask=0077
				}
				if err != nil {
					d.Close()
					return nil, err
				}
			}
		}
	}
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		return nil, fmt.Errorf("%w (not a directory, or a symbolic link: never followed)", err)
	}
	fi, err := d.Info()
	switch {
	case err != nil:
	case !fi.IsDir():
		err = fmt.Errorf("%s is not a directory", d.Name())
	case fi.UID != rootUID:
		err = fmt.Errorf("%s is not owned by root (the package makes it root:paneldns-agent %#o; as root run: paneldns-agent prepare-state)", d.Name(), ExportDirMode)
	case fi.Mode.Perm()&0o022 != 0:
		err = fmt.Errorf("%s is writable by its group or others (the package makes it %#o)", d.Name(), ExportDirMode)
	}
	if err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

// Export stores data as ExportFile in stateDir's ExportDir by descriptor
// (D-42), as zonelist.Export does: nothing is written when the file there
// already holds exactly data (a regular file root owns, one link, the
// expected mode and group); otherwise a new file (O_EXCL, never through a
// link, no inherited ACL) gets data, its mode and group on its own
// descriptor, and is renamed into place. It reports whether it wrote.
func Export(stateDir string, data []byte, gid, rootUID int) (bool, error) {
	if len(data) > MaxSize {
		return false, fmt.Errorf("the owner export is larger than %d bytes", MaxSize)
	}
	d, err := openExportDir(stateDir, gid, rootUID, true)
	if err != nil {
		return false, err
	}
	defer d.Close()
	exportHook("checked")
	if f, fi, err := d.Open(ExportFile); err == nil {
		same := false
		if fi.IsRegular() && fi.UID == rootUID && fi.Nlink == 1 && fi.Size == int64(len(data)) &&
			fi.Mode.Perm() == ExportFileMode && (gid < 0 || fi.GID == gid) {
			cur, rerr := safefs.ReadAllLimit(f, MaxSize, d.Name()+"/"+ExportFile)
			same = rerr == nil && bytes.Equal(cur, data)
		}
		f.Close()
		if same {
			return false, nil
		}
	}
	tmp := ExportFile + ".tmp"
	if err := d.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	f, err := d.Create(tmp, ExportFileMode)
	if err != nil {
		return false, err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(ExportFileMode)
	}
	if err == nil && gid >= 0 {
		err = f.Chown(-1, gid)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		d.Remove(tmp)
		return false, err
	}
	return true, d.Rename(tmp, ExportFile)
}

// RemoveExport removes the export (not a CyberPanel server), by descriptor
// as Export writes it. A missing ExportDir is nothing to remove; one that is
// not root's directory is refused and nothing in it, or behind it, is
// touched.
func RemoveExport(stateDir string, rootUID int) error {
	d, err := openExportDir(stateDir, -1, rootUID, false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer d.Close()
	exportHook("checked")
	for _, n := range []string{ExportFile + ".tmp", ExportFile} {
		if err := d.Remove(n); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}
