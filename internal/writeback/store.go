package writeback

import (
	"encoding/json"
	"os"
	"sync"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/protocol"
)

// StoreFile is the write-back state in the state directory: edit ids
// already applied or refused (so a replayed or re-sent edit is never made
// twice) and today's counts for the caps.
const StoreFile = "writeback-applied.json"

// MaxRemembered bounds the remembered ids.
const MaxRemembered = 5000

// Store remembers finished edits and counts edits per day. Safe for
// concurrent use.
type Store struct {
	Path string // "" keeps it in memory (tests)

	mu   sync.Mutex
	data storeData
	read bool
}

type storeData struct {
	Done     []int64                    `json:"done"`     // oldest first
	Unacked  []protocol.WritebackResult `json:"unacked"`  // finished, PanelDNS not told yet
	Spooled  []int64                    `json:"spooled"`  // handed to the root helper, no result yet
	Day      string                     `json:"day"`      // YYYY-MM-DD (UTC) the counts are for
	PerZone  map[string]int             `json:"per_zone"` // today's edits per zone
	PerTotal int                        `json:"total"`    // today's edits on this server
}

func (s *Store) load() {
	if s.read {
		return
	}
	s.read = true
	if s.Path == "" {
		return
	}
	b, err := os.ReadFile(s.Path)
	if err != nil {
		return
	}
	_ = json.Unmarshal(b, &s.data)
}

func (s *Store) save() error {
	if s.Path == "" {
		return nil
	}
	b, err := json.Marshal(s.data)
	if err != nil {
		return err
	}
	tmp := s.Path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.Path)
}

func contains(ids []int64, id int64) bool {
	for _, v := range ids {
		if v == id {
			return true
		}
	}
	return false
}

// Seen reports whether id was already applied or refused.
func (s *Store) Seen(id int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	return contains(s.data.Done, id)
}

// IsSpooled reports whether id is with the root helper.
func (s *Store) IsSpooled(id int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	return contains(s.data.Spooled, id)
}

// Take counts one edit of zone against today's caps, or refuses it.
func (s *Store) Take(zone string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	day := now.UTC().Format("2006-01-02")
	if s.data.Day != day || s.data.PerZone == nil {
		s.data.Day, s.data.PerZone, s.data.PerTotal = day, map[string]int{}, 0
	}
	if s.data.PerTotal >= MaxPerServerDay || s.data.PerZone[zone] >= MaxPerZoneDay {
		return false
	}
	s.data.PerZone[zone]++
	s.data.PerTotal++
	_ = s.save()
	return true
}

// Spool records that id went to the root helper.
func (s *Store) Spool(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	if !contains(s.data.Spooled, id) {
		s.data.Spooled = append(s.data.Spooled, id)
	}
	return s.save()
}

// Finish records an edit's result: remembered, and kept until PanelDNS
// has taken it (Acked), so a lost answer is sent again rather than redone.
func (s *Store) Finish(res protocol.WritebackResult) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	id := res.ID
	replaced := false
	for i := range s.data.Unacked {
		if s.data.Unacked[i].ID == id {
			s.data.Unacked[i], replaced = res, true
		}
	}
	if !replaced {
		s.data.Unacked = append(s.data.Unacked, res)
	}
	out := s.data.Spooled[:0]
	for _, v := range s.data.Spooled {
		if v != id {
			out = append(out, v)
		}
	}
	s.data.Spooled = out
	if !contains(s.data.Done, id) {
		s.data.Done = append(s.data.Done, id)
		if n := len(s.data.Done) - MaxRemembered; n > 0 {
			s.data.Done = append([]int64(nil), s.data.Done[n:]...)
		}
	}
	return s.save()
}

// Unacked returns the results PanelDNS hasn't taken yet.
func (s *Store) Unacked() []protocol.WritebackResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	return append([]protocol.WritebackResult(nil), s.data.Unacked...)
}

// Result returns the kept result of id, if PanelDNS hasn't taken it yet.
func (s *Store) Result(id int64) (protocol.WritebackResult, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	for _, r := range s.data.Unacked {
		if r.ID == id {
			return r, true
		}
	}
	return protocol.WritebackResult{}, false
}

// Acked drops results PanelDNS answered for.
func (s *Store) Acked(ids []int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	out := s.data.Unacked[:0]
	for _, r := range s.data.Unacked {
		if !contains(ids, r.ID) {
			out = append(out, r)
		}
	}
	s.data.Unacked = out
	return s.save()
}
