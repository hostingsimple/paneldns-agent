// Package zonelist is the zone list a root helper makes from named.conf for
// the agent (docs/DECISIONS.md D-45).
//
// The agent used to read named.conf and its includes itself, through read
// ACLs enrol granted (D-22), so a key secret written in named.conf (stock
// Plesk writes its rndc key there) was readable by the agent user, and enrol
// refused such a server. Now only root reads named.conf: `paneldns-agent
// export-zones` (paneldns-agent-zones.service, started by its path unit when
// named.conf or an include changes, by a timer, and by enrol) parses it and
// writes this list, and the agent reads the list instead. The list holds
// what the agent used from named.conf and nothing else: per primary zone of
// the view read its name, zone file, journal and the options that change
// named-compilezone's output, plus named's directory, pid file, the views,
// and which config files were read. Never a key, a secret, controls or any
// other statement: the type has no field that could hold one.
//
// Where it lives: File in Dir, a directory of its own in the agent's state
// directory, root:paneldns-agent 0750 (the file 0640), made by the package
// like the accounts export's (D-41, D-42): root writes it, the agent user
// reads it and can't change it.
package zonelist

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hostingsimple/paneldns-agent/internal/namedconf"
	"github.com/hostingsimple/paneldns-agent/internal/safefs"
)

// Where the list lives, and its modes.
const (
	Dir      = "zonelist"
	File     = "zones.json"
	DirMode  = 0o750
	FileMode = 0o640
)

// Format is the list's format version; the agent refuses any other.
const Format = 1

// Limits. MaxSize matches what one named.conf load may read through
// includes (namedconf.MaxTotalBytes); MaxZones bounds what the agent holds.
const (
	MaxSize  = 64 << 20
	MaxZones = 1_000_000
)

// The limits in use (tests lower them).
var (
	maxSize  = MaxSize
	maxZones = MaxZones
)

// DirPath is the list's directory in stateDir.
func DirPath(stateDir string) string { return filepath.Join(stateDir, Dir) }

// Path is the list in stateDir.
func Path(stateDir string) string { return filepath.Join(stateDir, Dir, File) }

// Zone is one primary zone of the view read (namedconf.Zone).
type Zone struct {
	Name       string `json:"name"`
	File       string `json:"file"`
	Journal    string `json:"journal"`
	CheckNames string `json:"check_names"`
	Integrity  string `json:"integrity"`
	Format     string `json:"format"`
	DeclaredIn string `json:"declared_in"`
}

// Unreadable is an include root could not read.
type Unreadable struct {
	Path   string `json:"path"`
	Error  string `json:"error"`
	Denied bool   `json:"denied"`
	From   string `json:"from"`
	Line   int    `json:"line"`
}

// List is what the agent gets from named.conf.
type List struct {
	Format int `json:"format"`
	// ZonesFile, Chroot and View are the config values the list was made
	// for (ZONES_FILE, CHROOT, VIEW): the agent refuses a list made for
	// other values, until the helper has run again.
	ZonesFile string `json:"zones_file"`
	Chroot    string `json:"chroot"`
	View      string `json:"view"`
	// Error is set when named.conf could not be read or parsed; the list
	// then has no zones and the agent refuses the listing (D-14).
	Error string `json:"error,omitempty"`

	ViewUsed  string   `json:"view_used"`
	Views     []string `json:"views"`
	Directory string   `json:"directory"`
	PidFile   string   `json:"pid_file"`
	// PowerDNSBind: pdns.conf's bind backend reads ZonesFile (D-49). Only
	// root can read pdns.conf, so the helper records it for the agent.
	PowerDNSBind bool                `json:"powerdns_bind,omitempty"`
	Zones        []Zone              `json:"zones"`
	Skipped      int                 `json:"skipped"`
	OtherViews   map[string][]string `json:"other_views"`
	// ConfigFiles are named.conf and every include read (host paths);
	// Patterns the include patterns with wildcards (host paths).
	ConfigFiles []string     `json:"config_files"`
	Patterns    []string     `json:"patterns"`
	Unreadable  []Unreadable `json:"unreadable"`
}

// Build reads named.conf at zonesFile (a host path) with l and makes the
// list. A read or parse error gives a list with Error set and no zones.
func Build(l *namedconf.Loader, zonesFile, chroot, view string) *List {
	out := &List{Format: Format, ZonesFile: zonesFile, Chroot: chroot, View: view}
	conf, err := namedconf.Read(l, zonesFile, view)
	if err != nil {
		out.Error = fmt.Sprintf("reading %s: %v", zonesFile, err)
		return out
	}
	out.ViewUsed, out.Views = conf.View, conf.Views
	out.Directory, out.PidFile, out.Skipped = conf.Directory, conf.PidFile, conf.Skipped
	out.OtherViews = conf.OtherViews
	for _, z := range conf.Zones {
		out.Zones = append(out.Zones, Zone{
			Name: z.Name, File: z.File, Journal: z.Journal, CheckNames: z.CheckNames,
			Integrity: z.Integrity, Format: z.Format, DeclaredIn: z.DeclaredIn,
		})
	}
	files := map[string]bool{zonesFile: true}
	for _, inc := range conf.Includes {
		if inc.Readable {
			files[inc.Path] = true
			continue
		}
		out.Unreadable = append(out.Unreadable, Unreadable{Path: inc.Path, Error: inc.Err, Denied: inc.Denied, From: inc.From, Line: inc.Line})
	}
	for f := range files {
		out.ConfigFiles = append(out.ConfigFiles, f)
	}
	sort.Strings(out.ConfigFiles)
	out.Patterns = append(out.Patterns, l.Patterns...)
	sort.Strings(out.Patterns)
	if len(out.Zones) > maxZones {
		return &List{Format: Format, ZonesFile: zonesFile, Chroot: chroot, View: view,
			Error: fmt.Sprintf("%s declares more than %d zones", zonesFile, maxZones)}
	}
	return out
}

// Marshal encodes the list, at most MaxSize bytes. The output is the same
// for the same list, so an unchanged list is never rewritten.
func Marshal(l *List) ([]byte, error) {
	b, err := json.Marshal(l)
	if err != nil {
		return nil, err
	}
	if len(b) > maxSize {
		return nil, fmt.Errorf("the zone list is larger than %d bytes", maxSize)
	}
	return append(b, '\n'), nil
}

var (
	validCheckNames = map[string]bool{"fail": true, "warn": true, "ignore": true}
	validIntegrity  = map[string]bool{"none": true, "local": true, "local-sibling": true}
	validFormat     = map[string]bool{"text": true, "raw": true, "map": true}
)

// Parse decodes and checks a list. Unknown fields, another format version,
// relative paths and option values named-compilezone doesn't take are
// refused: the values become its arguments.
func Parse(b []byte) (*List, error) {
	if len(b) > maxSize {
		return nil, fmt.Errorf("the zone list is larger than %d bytes", maxSize)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var l List
	if err := dec.Decode(&l); err != nil {
		return nil, fmt.Errorf("the zone list is not valid: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("the zone list is not valid: data after the list")
	}
	if l.Format != Format {
		return nil, fmt.Errorf("the zone list has format %d; this agent reads format %d (run paneldns-agent export-zones as root)", l.Format, Format)
	}
	if l.Error != "" {
		return &l, nil
	}
	if len(l.Zones) > maxZones {
		return nil, fmt.Errorf("the zone list has more than %d zones", maxZones)
	}
	abs := func(p string) bool { return path.IsAbs(p) && !strings.ContainsRune(p, 0) }
	if !abs(l.Directory) {
		return nil, fmt.Errorf("the zone list's directory %q is not an absolute path", l.Directory)
	}
	if l.PidFile != "" && !abs(l.PidFile) {
		return nil, fmt.Errorf("the zone list's pid file %q is not an absolute path", l.PidFile)
	}
	for _, z := range l.Zones {
		switch {
		case z.Name == "" || strings.ContainsAny(z.Name, " \t\r\n\x00/"):
			return nil, fmt.Errorf("the zone list has a bad zone name %q", z.Name)
		case !abs(z.File) || !abs(z.Journal):
			return nil, fmt.Errorf("zone %s: the zone list's file or journal is not an absolute path", z.Name)
		case !validCheckNames[z.CheckNames] || !validIntegrity[z.Integrity] || !validFormat[z.Format]:
			return nil, fmt.Errorf("zone %s: the zone list's options are not valid", z.Name)
		}
	}
	return &l, nil
}

// Conf is the list as the part of namedconf.Conf the BIND source uses.
// Includes lists only the unreadable ones (the readable ones are in
// ConfigFiles).
func (l *List) Conf() *namedconf.Conf {
	c := &namedconf.Conf{
		Directory: l.Directory, View: l.ViewUsed, Views: l.Views, Skipped: l.Skipped,
		OtherViews: l.OtherViews, PidFile: l.PidFile, PowerDNSBind: l.PowerDNSBind,
	}
	if c.OtherViews == nil {
		c.OtherViews = map[string][]string{}
	}
	for _, z := range l.Zones {
		c.Zones = append(c.Zones, namedconf.Zone{
			Name: z.Name, File: z.File, Journal: z.Journal, CheckNames: z.CheckNames,
			Integrity: z.Integrity, Format: z.Format, DeclaredIn: z.DeclaredIn,
		})
	}
	for _, u := range l.Unreadable {
		c.Includes = append(c.Includes, namedconf.Include{Path: u.Path, Err: u.Error, Denied: u.Denied, From: u.From, Line: u.Line})
	}
	return c
}

// ErrMissing means there is no zone list yet.
var ErrMissing = errors.New("no zone list")

// Load reads the list the agent uses: a regular file of at most MaxSize
// bytes, opened without blocking.
func Load(p string) (*List, error) {
	b, err := safefs.ReadRegular(p, int64(maxSize))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w at %s: the root helper writes it (as root: paneldns-agent export-zones; and systemctl enable --now paneldns-agent-zones.path paneldns-agent-zones.timer)", ErrMissing, p)
	}
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// testHook runs at the named points of Export and Remove (tests change the
// state directory there, as the agent user could at any moment).
var testHook = func(string) {}

// openDir opens the list's directory in stateDir for the root helper, as
// the accounts export's directory is opened (D-42): the agent user owns the
// state directory and can rename, replace and link entries in it at any
// time, so the state directory is opened without following a link, Dir is
// opened relative to it without following one either, and its type, owner
// and mode are checked on the descriptor. Every later operation is relative
// to that descriptor. With create, a missing Dir is made (a run by hand on a
// tarball install) and given gid (when not -1) and DirMode on its own
// descriptor, only while it is still the directory root just made. rootUID
// is root's uid (a seam for tests, which can't own files as root).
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

// Export stores data as File in stateDir's Dir, which must be a real
// directory owned by root and writable by nobody else, by descriptor
// (D-42): when the file there already holds exactly data (a regular file
// root owns, with one link) nothing is written; otherwise a new file
// (O_EXCL, never through a link) gets data, its mode and group on its own
// descriptor, and is renamed into place. gid, when not -1, is the file's
// group (the helper's unit runs with Group=paneldns-agent, so it has it
// already). It reports whether it wrote.
func Export(stateDir string, data []byte, gid, rootUID int) (bool, error) {
	if len(data) > maxSize {
		return false, fmt.Errorf("the zone list is larger than %d bytes", maxSize)
	}
	d, err := openDir(stateDir, gid, rootUID, true)
	if err != nil {
		return false, err
	}
	defer d.Close()
	testHook("checked")
	if f, fi, err := d.Open(File); err == nil {
		same := false
		if fi.IsRegular() && fi.UID == rootUID && fi.Nlink == 1 && fi.Size == int64(len(data)) &&
			fi.Mode.Perm() == FileMode && (gid < 0 || fi.GID == gid) {
			cur, rerr := safefs.ReadAllLimit(f, int64(maxSize), d.Name()+"/"+File)
			same = rerr == nil && bytes.Equal(cur, data)
		}
		f.Close()
		if same {
			return false, nil
		}
	}
	tmp := File + ".tmp"
	if err := d.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	f, err := d.Create(tmp, FileMode)
	if err != nil {
		return false, err
	}
	_, err = f.Write(data)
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
		return false, err
	}
	return true, d.Rename(tmp, File)
}

// Remove removes the list (a source other than BIND), by descriptor as
// Export writes it. A missing Dir is nothing to remove; one that is not
// root's directory is refused and nothing in it, or behind it, is touched.
func Remove(stateDir string, rootUID int) error {
	d, err := openDir(stateDir, -1, rootUID, false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer d.Close()
	testHook("checked")
	for _, n := range []string{File + ".tmp", File} {
		if err := d.Remove(n); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}
