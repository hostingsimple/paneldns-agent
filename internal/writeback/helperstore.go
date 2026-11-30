package writeback

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/protocol"
	"github.com/hostingsimple/paneldns-agent/internal/safefs"
	"github.com/hostingsimple/paneldns-agent/internal/state"
)

// The root helper's own record of what it applied (D-42). The agent's
// Store (the daily caps, the ids already handled) lives in the agent's
// state directory, which a compromised agent can rewrite, and the agent
// chooses what it spools; so the helper keeps its own, in a directory only
// root can write, and enforces it whatever the agent sent.
const (
	// HelperStateDir is the helper unit's StateDirectory=, root 0700.
	HelperStateDir  = "/var/lib/paneldns-agent-writeback"
	HelperStoreFile = "applied.json"
	// maxHelperStore bounds the file read back: ids are kept until their
	// edit expires (at most MaxLifetime) and at most MaxPerServerDay are
	// admitted a day, so about 16,000 ids; well under this.
	maxHelperStore = 4 << 20
)

// HelperStore is the root helper's replay set and caps.
type HelperStore struct {
	path string
	data helperData
}

type helperData struct {
	// Applied are the ids admitted (and so possibly made), each with the
	// expiry of its edit: kept until then, after which Check refuses the
	// edit anyway.
	Applied map[string]int64 `json:"applied"`
	Day     string           `json:"day"` // YYYY-MM-DD (UTC) the counts are for
	PerZone map[string]int   `json:"per_zone"`
	Total   int              `json:"total"`
}

// OpenHelperStore reads the store in dir, making dir (0700) when missing:
// the unit's StateDirectory= makes it; a run by hand may not have it. dir
// must be a directory (not a link) that rootUID owns and nobody else can
// change, under root's own /var/lib. An unreadable or damaged store is an
// error: the helper then makes no edit rather than forget what it made.
func OpenHelperStore(dir string, rootUID int) (*HelperStore, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// The directory itself, never through a link (OpenDir: O_NOFOLLOW),
	// checked on its descriptor.
	d, err := safefs.OpenDir(dir)
	if err != nil {
		return nil, err
	}
	fi, err := d.Info()
	d.Close()
	switch {
	case err != nil:
		return nil, err
	case !fi.IsDir():
		return nil, fmt.Errorf("%s is not a directory", dir)
	case fi.UID != rootUID:
		return nil, fmt.Errorf("%s is not owned by root (owner uid %d)", dir, fi.UID)
	case fi.Mode.Perm()&0o077 != 0:
		return nil, fmt.Errorf("%s has mode %#o; it must be 0700", dir, fi.Mode.Perm())
	}
	h := &HelperStore{path: filepath.Join(dir, HelperStoreFile)}
	b, err := safefs.ReadRegular(h.path, maxHelperStore)
	if errors.Is(err, fs.ErrNotExist) {
		return h, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &h.data)
	}
	if err != nil {
		return nil, fmt.Errorf("the write-back helper's record %s: %w", h.path, err)
	}
	return h, nil
}

// Admit takes an edit that passed every other check: refused when its id
// was admitted before (a replay, whatever the agent's own record says) or
// when today's caps for its zone or this server are used up; otherwise
// recorded, counted and saved before it is made, so a crash part-way never
// lets it be made again. A save that fails refuses the edit.
func (h *HelperStore) Admit(w protocol.Writeback, now time.Time) error {
	if h.data.Applied == nil {
		h.data.Applied = map[string]int64{}
	}
	for id, exp := range h.data.Applied {
		if exp < now.Unix() {
			delete(h.data.Applied, id)
		}
	}
	id := strconv.FormatInt(w.ID, 10)
	if _, ok := h.data.Applied[id]; ok {
		return fail(CodeReplayed, "this edit was already handled")
	}
	day := now.UTC().Format("2006-01-02")
	if h.data.Day != day || h.data.PerZone == nil {
		h.data.Day, h.data.PerZone, h.data.Total = day, map[string]int{}, 0
	}
	zone := Zone(w.Zone)
	if h.data.Total >= MaxPerServerDay || h.data.PerZone[zone] >= MaxPerZoneDay {
		return fail(CodeCap, "today's limit of edits for this zone or server is reached")
	}
	h.data.Applied[id] = w.ExpiresAt
	h.data.PerZone[zone]++
	h.data.Total++
	b, err := json.Marshal(h.data)
	if err == nil {
		err = state.WriteAtomic(h.path, b, 0o600)
	}
	if err != nil {
		return fail(CodeRefusedByPanel, "the write-back helper can't save its record: %v", err)
	}
	return nil
}

// Zone is a zone name as the caps count it: lower case, no trailing dot.
func Zone(z string) string {
	return strings.TrimSuffix(strings.ToLower(z), ".")
}
