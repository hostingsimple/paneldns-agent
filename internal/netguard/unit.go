package netguard

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// UnitName is the agent's systemd unit.
const UnitName = "paneldns-agent.service"

// UnitDirs is systemd's unit load path in system mode, highest priority
// first (systemd.unit(5), "Unit File Load Path"), plus /lib/systemd/system,
// which systemd also searches on a Debian without a merged /usr. The unit's
// drop-ins live in <dir>/paneldns-agent.service.d/.
var UnitDirs = []string{
	"/etc/systemd/system.control",
	"/run/systemd/system.control",
	"/run/systemd/transient",
	"/run/systemd/generator.early",
	"/etc/systemd/system",
	"/etc/systemd/system.attached",
	"/run/systemd/system",
	"/run/systemd/system.attached",
	"/run/systemd/generator",
	"/usr/local/lib/systemd/system",
	"/usr/lib/systemd/system",
	"/lib/systemd/system",
	"/run/systemd/generator.late",
}

// keywords are systemd's symbolic names for IPAddressAllow= and
// IPAddressDeny= (systemd.resource-control(5)).
var keywords = map[string][]string{
	"any":        {"0.0.0.0/0", "::/0"},
	"localhost":  {"127.0.0.0/8", "::1/128"},
	"link-local": {"169.254.0.0/16", "fe80::/64"},
	"multicast":  {"224.0.0.0/4", "ff00::/8"},
}

// FromUnit builds the guard from the agent unit's IPAddressAllow= as systemd
// reads it: the unit file and its drop-ins (10-paneldns-network.conf, which
// enrol and update-units write, and any an administrator adds), so the
// guard allows what systemd allows where its firewall applies. root
// prefixes every path (tests); "" is the real file system.
//
// Drop-ins are applied in file-name order, whichever directory they are in;
// a file in a higher-priority directory hides one of the same name lower
// down; an empty IPAddressAllow= resets the list (systemd.unit(5),
// systemd.resource-control(5)).
func FromUnit(root string) *Guard {
	g := &Guard{}
	var files []string
	// The unit file: the first one found on the load path.
	for _, d := range UnitDirs {
		p := filepath.Join(root, d, UnitName)
		if _, err := os.Stat(p); err == nil {
			files = append(files, p)
			break
		}
	}
	seen := map[string]bool{}
	var dropins []string
	for _, d := range UnitDirs {
		dir := filepath.Join(root, d, UnitName+".d")
		ents, err := os.ReadDir(dir)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				g.Warnings = append(g.Warnings, fmt.Sprintf("%s: %v", dir, err))
			}
			continue
		}
		for _, e := range ents {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") || seen[e.Name()] {
				continue
			}
			seen[e.Name()] = true
			dropins = append(dropins, filepath.Join(dir, e.Name()))
		}
	}
	sort.SliceStable(dropins, func(i, j int) bool { return filepath.Base(dropins[i]) < filepath.Base(dropins[j]) })
	files = append(files, dropins...)

	var allow []netip.Prefix
	for _, p := range files {
		vals, err := serviceValues(p, "IPAddressAllow")
		if err != nil {
			g.Warnings = append(g.Warnings, fmt.Sprintf("%s: %v", p, err))
			continue
		}
		used := false
		for _, v := range vals {
			if strings.TrimSpace(v) == "" {
				allow, used = nil, true
				continue
			}
			for _, f := range strings.Fields(v) {
				ps, err := parseAllow(f)
				if err != nil {
					g.Warnings = append(g.Warnings, fmt.Sprintf("%s: IPAddressAllow=%s ignored: %v", p, f, err))
					continue
				}
				allow, used = append(allow, ps...), true
			}
		}
		if used {
			g.From = append(g.From, filepath.ToSlash(p))
		}
	}
	n := g.With(allow...)
	return n
}

func parseAllow(s string) ([]netip.Prefix, error) {
	if k, ok := keywords[s]; ok {
		var out []netip.Prefix
		for _, p := range k {
			out = append(out, mp(p))
		}
		return out, nil
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, err
		}
		return []netip.Prefix{p}, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return nil, err
	}
	a = a.WithZone("")
	return []netip.Prefix{netip.PrefixFrom(a, a.BitLen())}, nil
}

// serviceValues returns every value assigned to key in the [Service]
// section of a unit file, in order (systemd.syntax(7): "#" and ";" start
// comment lines, a trailing backslash continues a line).
func serviceValues(path, key string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	section := ""
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	line := ""
	for sc.Scan() {
		t := sc.Text()
		if strings.HasSuffix(t, "\\") {
			line += strings.TrimSuffix(t, "\\") + " "
			continue
		}
		line += t
		l := strings.TrimSpace(line)
		line = ""
		switch {
		case l == "" || l[0] == '#' || l[0] == ';':
		case strings.HasPrefix(l, "[") && strings.HasSuffix(l, "]"):
			section = l[1 : len(l)-1]
		case section == "Service":
			k, v, ok := strings.Cut(l, "=")
			if ok && strings.TrimSpace(k) == key {
				out = append(out, strings.TrimSpace(v))
			}
		}
	}
	return out, sc.Err()
}
