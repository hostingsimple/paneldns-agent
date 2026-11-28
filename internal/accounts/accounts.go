// Package accounts reads the hosting panel accounts' contact emails
// (DECISIONS D-37) so PanelDNS can prefill a new client for each mapped
// account.
//
// Only the root helper (paneldns-agent export-accounts) reads the panel's
// files: they hold far more than the address (plan, IPs, limits), so the
// agent user is never given access to them. The helper writes only
// username -> email to File in the state directory, owned by the agent user.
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
)

// File is the export in the state directory.
const File = "account-emails.json"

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
	userRe  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	emailRe = regexp.MustCompile(`^[^@\s"<>(),;:\\[\]]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$`)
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

// Write stores m at path atomically, mode 0640, owned by uid:gid.
func Write(path string, m map[string]string, uid, gid int) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	if uid >= 0 {
		if err := os.Lchown(tmp, uid, gid); err != nil {
			os.Remove(tmp)
			return err
		}
	}
	return os.Rename(tmp, path)
}
