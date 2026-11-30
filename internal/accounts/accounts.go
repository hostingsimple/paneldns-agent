// Package accounts reads the hosting panel accounts' contact emails
// (DECISIONS D-37) so PanelDNS can prefill a new client for each mapped
// account.
//
// Only the root helper (paneldns-agent export-accounts) reads the panel's
// files: they hold far more than the address (plan, IPs, limits), so the
// agent user is never given access to them. The helper writes only
// username -> email to File in Dir, a directory of its own in the state
// directory (D-41): root's, group paneldns-agent, so the agent user reads
// the export but can't change it, and the helper needs no CAP_DAC_OVERRIDE.
package accounts

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/hostingsimple/paneldns-agent/internal/safefs"
)

// Where the export lives (D-41). Dir is in the state directory, root:paneldns-agent
// 0750, made by the package (paneldns-agent prepare-state, D-42); File in it
// is root:paneldns-agent 0640. The state directory itself is the agent user's 0700,
// which the root helper, without CAP_DAC_OVERRIDE, can search but not write.
const (
	Dir      = "accounts"
	File     = "account-emails.json"
	DirMode  = 0o750
	FileMode = 0o640
	// LegacyFile is where 0.1.9 meant the export to go, in the state directory
	// itself. The helper never could write it there; the agent no longer reads
	// it, and the package's postinstall removes it.
	LegacyFile = File
)

// DirPath is the export's directory in stateDir.
func DirPath(stateDir string) string { return filepath.Join(stateDir, Dir) }

// Path is the export in stateDir.
func Path(stateDir string) string { return filepath.Join(stateDir, Dir, File) }

// Panel account files.
var (
	// CPanelUsersDir holds one key=value file per account (cPanel's
	// "cpanel users file", root 0600); CONTACTEMAIL is the account's contact
	// address. Not yet read on the lab box: unconfirmed until it is.
	CPanelUsersDir = "/var/cpanel/users"
	// DirectAdminUsersDir holds <user>/user.conf (key=value); email= is the
	// account's address. Unconfirmed until read on a DirectAdmin box.
	DirectAdminUsersDir = "/usr/local/directadmin/data/users"
)

// Limits on what is read.
const (
	MaxAccounts = 100000
	MaxFileSize = 1 << 20
)

var (
	userRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	// The local part: RFC 5322 atext and dots, printable ASCII only. A
	// negated class let through control characters (ESC, NUL, DEL) and
	// non-ASCII, which would reach PanelDNS's pages and logs (review L-12).
	emailRe = regexp.MustCompile(`^[A-Za-z0-9.!#$%&'*+/=?^_\x60{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$`)
)

// ValidUser reports whether name is a panel username the agent sends
// (the same rule as owner files, D-20).
func ValidUser(name string) bool { return userRe.MatchString(name) }

// CleanEmail returns the first address of a panel's value (panels allow a
// comma-separated list), lower-cased, or "" when it isn't a plain address.
func CleanEmail(v string) string {
	v = strings.TrimSpace(v)
	if i := strings.IndexAny(v, ",; "); i >= 0 {
		v = v[:i]
	}
	v = strings.ToLower(strings.TrimSpace(v))
	if len(v) > 254 || !emailRe.MatchString(v) {
		return ""
	}
	return v
}

// keyValue returns the value of key in a key=value file.
func keyValue(path, key string) (string, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	if fi.Size() > MaxFileSize {
		return "", fmt.Errorf("%s is larger than %d bytes", path, MaxFileSize)
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), MaxFileSize)
	val := ""
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		k, v, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(k) == key {
			val = strings.TrimSpace(v) // a later line wins
		}
	}
	return val, sc.Err()
}

// ReadCPanel reads CONTACTEMAIL of every account in dir.
func ReadCPanel(dir string) (map[string]string, error) {
	return readEach(dir, func(name string) string { return filepath.Join(dir, name) }, "CONTACTEMAIL", false)
}

// ReadDirectAdmin reads email= of every account's user.conf in dir.
func ReadDirectAdmin(dir string) (map[string]string, error) {
	return readEach(dir, func(name string) string { return filepath.Join(dir, name, "user.conf") }, "email", true)
}

func readEach(dir string, file func(string) string, key string, wantDir bool) (map[string]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, e := range ents {
		if len(out) >= MaxAccounts {
			break
		}
		name := e.Name()
		// A symbolic link is never followed: the files are root's, and a link
		// could point anywhere.
		if !ValidUser(name) || e.Type()&fs.ModeSymlink != 0 || e.IsDir() != wantDir {
			continue
		}
		v, err := keyValue(file(name), key)
		if err != nil {
			continue
		}
		if email := CleanEmail(v); email != "" {
			out[name] = email
		}
	}
	return out, nil
}

// Hash identifies a list: SHA-256 of "user\temail\n" lines, sorted.
func Hash(m map[string]string) string {
	users := make([]string, 0, len(m))
	for u := range m {
		users = append(users, u)
	}
	sort.Strings(users)
	h := sha256.New()
	for _, u := range users {
		fmt.Fprintf(h, "%s\t%s\n", u, m[u])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Load reads the export. A missing file is an empty list.
func Load(path string) (map[string]string, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for u, e := range m {
		if !ValidUser(u) || CleanEmail(e) != e {
			delete(m, u)
		}
	}
	return m, nil
}

// testHook runs at the named points of Export and RemoveExport (tests change
// the state directory there, as the agent user could at any moment).
var testHook = func(string) {}

// openDir opens the export's directory in stateDir for the root helper
// (D-42). The agent user owns the state directory and can rename, replace
// and link entries in it at any time, so nothing is used by path there: the
// state directory is opened without following a link, accounts/ is opened
// relative to it without following one either, and its type, owner and mode
// are checked on the descriptor. Every later operation is relative to that
// descriptor, so what was checked is what is written. With create, a
// missing accounts/ is made (a run by hand on a tarball install), and given
// gid (when not -1) and DirMode on its own descriptor, only while it is
// still the directory root just made. rootUID is root's uid (a seam for
// tests, which can't own files as root).
func openDir(stateDir string, gid, rootUID int, create bool) (*safefs.Dir, error) {
	st, err := safefs.OpenDir(stateDir)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	d, err := st.OpenDir(Dir)
	if errors.Is(err, fs.ErrNotExist) && create {
		if err := st.Mkdir(Dir, DirMode); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
		testHook("made")
		if d, err = st.OpenDir(Dir); err == nil {
			if fi, ierr := d.Info(); ierr == nil && fi.IsDir() && fi.UID == rootUID {
				if gid >= 0 {
					err = d.Chown(-1, gid)
				}
				if err == nil {
					err = d.Chmod(DirMode) // the unit's UMask=0077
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
		err = fmt.Errorf("%s is not owned by root (the package makes it root:paneldns-agent %#o; reinstall the package)", d.Name(), DirMode)
	case fi.Mode.Perm()&0o022 != 0:
		err = fmt.Errorf("%s is writable by its group or others (the package makes it %#o)", d.Name(), DirMode)
	}
	if err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

// Export stores m as File in stateDir's accounts/ directory (D-41), which
// must be a real directory owned by root and writable by nobody else,
// atomically and by descriptor (D-42): a new file (O_EXCL, never through a
// link), its mode and group set on its own descriptor, then renamed into
// place, all relative to the checked directory. gid, when not -1, is the
// file's group: the helper's unit runs with Group=paneldns-agent, so the
// file already has it and the change needs no CAP_CHOWN (an owner may give
// its file to a group it is in); run by hand as root, it sets the group.
func Export(stateDir string, m map[string]string, gid, rootUID int) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	d, err := openDir(stateDir, gid, rootUID, true)
	if err != nil {
		return err
	}
	defer d.Close()
	testHook("checked")
	tmp := File + ".tmp"
	if err := d.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := d.Create(tmp, FileMode)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		// The unit's UMask=0077 would leave 0600, and the agent user reads
		// the file through its group.
		err = f.Chmod(FileMode)
	}
	if err == nil && gid >= 0 {
		err = f.Chown(-1, gid)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		d.Remove(tmp)
		return err
	}
	return d.Rename(tmp, File)
}

// RemoveExport removes the export (ACCOUNT_EMAILS off), by descriptor as
// Export writes it. A missing accounts/ is nothing to remove; one that is
// not root's directory is refused and nothing in it, or behind it, is
// touched.
func RemoveExport(stateDir string, rootUID int) error {
	d, err := openDir(stateDir, -1, rootUID, false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer d.Close()
	testHook("checked")
	if err := d.Remove(File + ".tmp"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := d.Remove(File); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
