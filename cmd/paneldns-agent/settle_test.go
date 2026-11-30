package main

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/protocol"
	"github.com/hostingsimple/paneldns-agent/internal/source"
	"github.com/hostingsimple/paneldns-agent/internal/writeback"
	"github.com/hostingsimple/paneldns-agent/internal/zonefile"
)

// unsettledSource lists one zone and answers ErrUnsettled for the first
// `busy` reads (D-46: the panel is writing its files).
type unsettledSource struct {
	busy, reads int
}

func (s *unsettledSource) Kind() string { return "bind" }
func (s *unsettledSource) List(context.Context) (*source.Listing, error) {
	return &source.Listing{Zones: []source.ZoneRef{{Name: "example.com", Fingerprint: "x"}}}, nil
}
func (s *unsettledSource) Read(context.Context, source.ZoneRef) ([]zonefile.RR, error) {
	s.reads++
	if s.reads <= s.busy {
		return nil, fmt.Errorf("%w: example.com.db was changed less than 3s ago", source.ErrUnsettled)
	}
	return zonefile.Parse([]byte("$TTL 300\n@ IN SOA ns1.example.com. h.example.com. 1 1 1 1 1\n@ IN NS ns1.example.com.\n"), zonefile.Options{Origin: "example.com"})
}
func (s *unsettledSource) Running(context.Context) (source.Running, string) {
	return source.RunningYes, ""
}

// D-46: the write-back's conflict check waits for a zone whose files are
// being written, and past the wait answers conflict, never checking an edit
// against a half-written zone.
func TestZoneReaderWaitsForUnsettledZone(t *testing.T) {
	defer func(w, s time.Duration) { settleWait, settleStep = w, s }(settleWait, settleStep)
	settleWait, settleStep = time.Second, time.Millisecond
	src := &unsettledSource{busy: 3}
	c, err := zoneReader(src)(context.Background(), "example.com")
	if err != nil || len(c.Lines) == 0 || src.reads != 4 {
		t.Fatalf("after %d reads: %v", src.reads, err)
	}

	settleWait, settleStep = 30*time.Millisecond, 10*time.Millisecond
	src = &unsettledSource{busy: 1 << 30}
	_, err = zoneReader(src)(context.Background(), "example.com")
	if !errors.Is(err, writeback.ErrZoneChanging) {
		t.Fatalf("never settles: %v, want ErrZoneChanging", err)
	}

	// The helper's side: read-zone's marker becomes ErrZoneChanging again,
	// and Verify answers conflict.
	_, err = parseReadZone(nil, []byte("read-zone: "+changingMarker+" "+err.Error()+"\n"), errors.New("exit status 1"))
	if !errors.Is(err, writeback.ErrZoneChanging) {
		t.Fatalf("marker not recognised: %v", err)
	}
	w := protocol.Writeback{ID: 7, Nonce: "0123456789abcdef0123456789abcdef", Zone: "example.com", Owner: "alice",
		Name: "shop", Type: "A", Action: "create", ExpiresAt: time.Now().Add(time.Hour).Unix(),
		New: &protocol.WritebackRecord{Name: "shop", Type: "A", Content: "192.0.2.7", TTL: 300}}
	res := writeback.Verify(context.Background(), w, ownersMap{"example.com": "alice"},
		func(context.Context, string) (*zonefile.Canonical, error) { return nil, err }, time.Now())
	if res == nil || res.Status != protocol.WritebackConflict {
		t.Fatalf("result %+v, want conflict", res)
	}
}

type ownersMap map[string]string

func (ownersMap) Reload() error                   { return nil }
func (o ownersMap) Owner(z string) (string, bool) { u, ok := o[z]; return u, ok }
