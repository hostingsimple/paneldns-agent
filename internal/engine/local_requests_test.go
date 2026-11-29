package engine

import (
	"context"
	"testing"

	"github.com/hostingsimple/paneldns-agent/internal/protocol"
)

// TestLocalRequests: the heartbeat reports the admin's own switches, and a
// heartbeat answer runs portal edits or account emails only while the
// matching switch is on (D-36, D-37).
func TestLocalRequests(t *testing.T) {
	e, _, api, _ := newFixture(t)
	ctx := context.Background()
	var pending []int
	var hashes []string
	e.Writebacks = func(_ context.Context, n int) { pending = append(pending, n) }
	e.Accounts = func(_ context.Context, h string) { hashes = append(hashes, h) }

	if r := e.HeartbeatRequest(false); r.Local == nil || r.Local.Writeback || r.Local.AccountEmails {
		t.Fatalf("local = %+v, want both off", r.Local)
	}
	api.hbResp = &protocol.HeartbeatResponse{WritebacksPending: 3, CollectAccountEmails: true, AccountsHash: "abc"}
	if err := e.heartbeat(ctx, false); err != nil {
		t.Fatal(err)
	}
	e.RunLocalRequests(ctx)
	if len(pending) != 0 || len(hashes) != 0 {
		t.Fatalf("ran with the local switches off: %v %v", pending, hashes)
	}

	e.cfg.Writeback, e.cfg.AccountEmails = true, true
	if r := e.HeartbeatRequest(false); !r.Local.Writeback || !r.Local.AccountEmails {
		t.Fatalf("local = %+v, want both on", r.Local)
	}
	e.RunLocalRequests(ctx)
	if len(pending) != 1 || pending[0] != 3 || len(hashes) != 1 || hashes[0] != "abc" {
		t.Fatalf("pending %v hashes %v", pending, hashes)
	}

	// A --check heartbeat changes nothing.
	api.hbResp = &protocol.HeartbeatResponse{}
	if err := e.heartbeat(ctx, true); err != nil {
		t.Fatal(err)
	}
	e.RunLocalRequests(ctx)
	if pending[len(pending)-1] != 3 {
		t.Fatalf("a --check heartbeat reset the pending count: %v", pending)
	}

	// PanelDNS stops collecting: no more account sends.
	api.hbResp = &protocol.HeartbeatResponse{}
	if err := e.heartbeat(ctx, false); err != nil {
		t.Fatal(err)
	}
	e.RunLocalRequests(ctx)
	if len(hashes) != 2 || pending[len(pending)-1] != 0 {
		t.Fatalf("pending %v hashes %v", pending, hashes)
	}
}
