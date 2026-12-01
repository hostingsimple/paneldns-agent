package zonelist

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/filestamp"
	"github.com/hostingsimple/paneldns-agent/internal/namedconf"
)

// ErrUnsettled means named.conf or an include was written within the
// settle window, or changed while it was read (docs/DECISIONS.md D-48). The
// list made from that read is not used: the helper reads again a little
// later and, if the files never hold still, keeps the list it wrote last.
//
// ISPConfig rewrites /etc/bind/named.conf.local in place (truncate, then
// write) on every DNS change; a list made from the truncated file would
// have none of ISPConfig's zones in it, and the agent would report them all
// deleted.
var ErrUnsettled = errors.New("named's configuration is being written")

// Unsettled is an ErrUnsettled with the file and when to look again.
type Unsettled struct {
	Path string
	// Wait is how long until the file has been still for the window (the
	// window itself after a change during the read).
	Wait   time.Duration
	During bool // it changed while it was read
}

func (u *Unsettled) Error() string {
	if u.During {
		return fmt.Sprintf("%v: %s changed while it was read", ErrUnsettled, u.Path)
	}
	return fmt.Sprintf("%v: %s was changed less than a settle window ago", ErrUnsettled, u.Path)
}

func (u *Unsettled) Unwrap() error { return ErrUnsettled }

// Settle is how BuildSettled looks at named's config files.
type Settle struct {
	// Window: a config file changed less than this long ago (its mtime or
	// ctime, whichever is later) is not trusted yet.
	Window time.Duration
	// Stat looks at a file named as the Loader names it (a host path).
	Stat func(p string) (fs.FileInfo, error)
	// Now is the clock (tests set it).
	Now func() time.Time
}

// MinRetry is the wait after a change during the read with no window.
const MinRetry = 200 * time.Millisecond

// BuildSettled is Build with D-46's settle checks applied to named.conf and
// every include: each file is stamped (size, mtime, ctime, device, inode)
// just before it is first read, every include pattern's matches are noted,
// and after the parse every file is stamped again and every pattern
// matched again. Any difference, a file that appeared or went away
// included, answers an *Unsettled, as does a file changed less than
// s.Window ago. The list is returned either way, for the caller to log;
// only a nil error makes it fit to write.
func BuildSettled(l *namedconf.Loader, s Settle, zonesFile, chroot, view string) (*List, error) {
	if s.Now == nil {
		s.Now = time.Now
	}
	stampOf := func(p string) filestamp.Stamp { return filestamp.Of(s.Stat(p)) }
	var order []string
	before := map[string]filestamp.Stamp{}
	read, glob := l.ReadFile, l.Glob
	l.ReadFile = func(p string) ([]byte, error) {
		if _, ok := before[p]; !ok {
			before[p] = stampOf(p)
			order = append(order, p)
		}
		return read(p)
	}
	var patterns []string
	matched := map[string][]string{}
	if glob != nil {
		l.Glob = func(p string) ([]string, error) {
			m, err := glob(p)
			if _, ok := matched[p]; !ok {
				patterns = append(patterns, p)
				matched[p] = slices.Clone(m)
				if err != nil {
					matched[p] = append(matched[p], "error: "+err.Error())
				}
			}
			return m, err
		}
	}
	lst := Build(l, zonesFile, chroot, view)
	l.ReadFile, l.Glob = read, glob

	for _, p := range order {
		if stampOf(p) != before[p] {
			return lst, &Unsettled{Path: p, Wait: max(s.Window, MinRetry), During: true}
		}
	}
	for _, p := range patterns {
		m, err := glob(p)
		if err != nil {
			m = append(m, "error: "+err.Error())
		}
		if !slices.Equal(m, matched[p]) {
			return lst, &Unsettled{Path: p, Wait: max(s.Window, MinRetry), During: true}
		}
	}
	now := s.Now()
	var worst *Unsettled
	for _, p := range order {
		if recent, wait := before[p].Recent(now, s.Window); recent && (worst == nil || wait > worst.Wait) {
			worst = &Unsettled{Path: p, Wait: wait}
		}
	}
	if worst != nil {
		return lst, worst
	}
	return lst, nil
}
