package writeback

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/hostingsimple/paneldns-agent/internal/protocol"
	"github.com/hostingsimple/paneldns-agent/internal/zonefile"
)

// API is the part of the ingest client the runner uses.
type API interface {
	WritebacksPull(ctx context.Context) (*protocol.WritebacksPullResponse, error)
	WritebacksAck(ctx context.Context, r *protocol.WritebacksAckRequest) (*protocol.WritebacksAckResponse, error)
}

// Owners maps zones to panel accounts (the engine's owner file, D-20).
type Owners interface {
	Reload() error
	Owner(zone string) (string, bool)
}

// Applier makes edits in the panel.
type Applier interface {
	// Apply makes w. A *Failure is a refusal with its code; any other error
	// is the panel refusing it (refused_by_panel). pending means the edit
	// went to the root helper, whose result Results returns later.
	Apply(ctx context.Context, w protocol.Writeback) (pending bool, err error)
	// Results returns finished results of pending edits (and forgets them).
	Results() []protocol.WritebackResult
}

// Runner pulls, checks, applies and acknowledges edits.
type Runner struct {
	API    API
	Owners Owners // nil: no owner file, so every edit is refused
	// Read returns the zone as the panel holds it now (the same reading and
	// canonical form as a push).
	Read  func(ctx context.Context, zone string) (*zonefile.Canonical, error)
	Apply Applier
	Store *Store
	Now   func() time.Time
	Log   *slog.Logger
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runner) log() *slog.Logger {
	if r.Log != nil {
		return r.Log
	}
	return slog.New(slog.DiscardHandler)
}

// Run pulls the waiting edits, makes them, and reports every result
// PanelDNS hasn't taken yet. It returns how many results were sent.
func (r *Runner) Run(ctx context.Context) (int, error) {
	if r.Apply != nil {
		for _, res := range r.Apply.Results() {
			if err := r.Store.Finish(res); err != nil {
				return 0, err
			}
			r.audit(res, nil)
		}
	}
	resp, err := r.API.WritebacksPull(ctx)
	if err != nil {
		return r.ack(ctx, err)
	}
	for i, w := range resp.Writebacks {
		if i >= MaxPerPull {
			break
		}
		if r.Store.IsSpooled(w.ID) {
			continue // still with the root helper
		}
		if res, ok := r.Store.Result(w.ID); ok && res.Nonce == w.Nonce {
			continue // finished; its result goes out below
		}
		res := r.one(ctx, w)
		if res == nil {
			continue
		}
		if err := r.Store.Finish(*res); err != nil {
			return 0, err
		}
		r.audit(*res, &w)
	}
	return r.ack(ctx, nil)
}

// ack sends every unacknowledged result; pullErr is returned after it.
func (r *Runner) ack(ctx context.Context, pullErr error) (int, error) {
	results := r.Store.Unacked()
	if len(results) == 0 {
		return 0, pullErr
	}
	if len(results) > MaxPerPull*2 {
		results = results[:MaxPerPull*2]
	}
	if _, err := r.API.WritebacksAck(ctx, &protocol.WritebacksAckRequest{Results: results}); err != nil {
		return 0, errors.Join(pullErr, err)
	}
	ids := make([]int64, len(results))
	for i, res := range results {
		ids[i] = res.ID
	}
	return len(results), errors.Join(pullErr, r.Store.Acked(ids))
}

func result(w protocol.Writeback, status, code, msg string) *protocol.WritebackResult {
	return &protocol.WritebackResult{ID: w.ID, Nonce: w.Nonce, Status: status, Code: code, Message: resultMessage(msg)}
}

// MaxMessage caps a result's message, in bytes.
const MaxMessage = 255

// resultMessage is msg as a result carries it to PanelDNS (D-44): control
// characters and bytes that aren't UTF-8 shown as "?", at most MaxMessage
// bytes, cut at a character boundary. A message may quote a panel's or a
// zone file's text (a parse error, cPanel's reason).
func resultMessage(msg string) string {
	var b strings.Builder
	for _, r := range msg {
		if r == utf8.RuneError || r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			r = '?'
		}
		if b.Len()+utf8.RuneLen(r) > MaxMessage {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

func failed(w protocol.Writeback, f *Failure) *protocol.WritebackResult {
	return result(w, protocol.WritebackFailed, f.Code, f.Message)
}

// one checks and makes one edit; nil means it went to the root helper.
func (r *Runner) one(ctx context.Context, w protocol.Writeback) *protocol.WritebackResult {
	if r.Store.Seen(w.ID) {
		return failed(w, fail(CodeReplayed, "this edit was already handled"))
	}
	if res := unsupported(ctx, r.Apply, w); res != nil {
		return res
	}
	if res := Verify(ctx, w, r.Owners, r.Read, r.now()); res != nil {
		return res
	}
	if !r.Store.Take(w.Zone, r.now()) {
		return failed(w, fail(CodeCap, "today's limit of edits for this zone or server is reached"))
	}
	pending, err := r.Apply.Apply(ctx, w)
	if err != nil {
		return applyFailed(w, err)
	}
	if pending {
		if err := r.Store.Spool(w.ID); err != nil {
			return failed(w, fail(CodeRefusedByPanel, "the edit can't be handed to the root helper: %v", err))
		}
		return nil
	}
	return result(w, protocol.WritebackApplied, "", "")
}

// unsupported answers an edit on a panel this version can't write to
// (D-36: they answer unsupported) before anything else is looked at. Those
// panels have no owner file (Plesk, measured on Plesk Obsidian 18.0.82), so
// the owner check would otherwise answer not_owner and the edit would never
// reach the Unsupported applier; nor is the zone read or a cap counted for it.
func unsupported(ctx context.Context, a Applier, w protocol.Writeback) *protocol.WritebackResult {
	u, ok := a.(Unsupported)
	if !ok {
		return nil
	}
	_, err := u.Apply(ctx, w)
	return applyFailed(w, err)
}

func applyFailed(w protocol.Writeback, err error) *protocol.WritebackResult {
	var f *Failure
	if errors.As(err, &f) {
		return failed(w, f)
	}
	return failed(w, fail(CodeRefusedByPanel, "%v", err))
}

// Verify checks an edit against the panel just before it is made: the edit
// itself (Check), the zone's owner in the panel's owner file (re-read), and
// that the record set is still the one PanelDNS last received (else a
// conflict). nil means it may be made. The agent runs it, and the root
// helper runs it again.
func Verify(ctx context.Context, w protocol.Writeback, owners Owners, read func(context.Context, string) (*zonefile.Canonical, error), now time.Time) *protocol.WritebackResult {
	if f := Check(w, now); f != nil {
		return failed(w, f)
	}
	if owners == nil {
		return failed(w, fail(CodeNotOwner, "this server reports no panel owners, so no edit can be checked"))
	}
	if err := owners.Reload(); err != nil {
		return failed(w, fail(CodeNotOwner, "the owner file can't be read: %v", err))
	}
	if o, ok := owners.Owner(w.Zone); !ok || o != w.Owner {
		return failed(w, fail(CodeNotOwner, "the panel doesn't list %s as the zone's owner", w.Owner))
	}
	c, err := read(ctx, w.Zone)
	if errors.Is(err, ErrZoneChanging) {
		return result(w, protocol.WritebackConflict, "", "the zone is being changed on the panel right now; try the edit again")
	}
	if err != nil {
		return failed(w, fail(CodeRefusedByPanel, "the zone can't be read: %v", err))
	}
	owner, _ := Owner(w.Name, w.Zone)
	if RRSetHash(c, owner, w.Type) != w.RRSetHash {
		return result(w, protocol.WritebackConflict, "", "the record set was changed on the panel since PanelDNS last received it")
	}
	return nil
}

// ApplyOne verifies and makes one edit synchronously (the root helper).
// admit, when not nil, runs once the edit passed Verify and before it is
// made: the root helper's own replay set and caps (HelperStore.Admit), so a
// refusal there means the panel is never touched.
func ApplyOne(ctx context.Context, w protocol.Writeback, owners Owners, read func(context.Context, string) (*zonefile.Canonical, error), a Applier, now time.Time, admit func(protocol.Writeback, time.Time) error) protocol.WritebackResult {
	if res := unsupported(ctx, a, w); res != nil {
		return *res
	}
	if res := Verify(ctx, w, owners, read, now); res != nil {
		return *res
	}
	if admit != nil {
		if err := admit(w, now); err != nil {
			return *applyFailed(w, err)
		}
	}
	if _, err := a.Apply(ctx, w); err != nil {
		return *applyFailed(w, err)
	}
	return *result(w, protocol.WritebackApplied, "", "")
}

// Audit logs one finished edit (D-36: both sides keep an audit trail).
func Audit(log *slog.Logger, res protocol.WritebackResult, w *protocol.Writeback) {
	args := []any{"id", res.ID, "status", res.Status}
	if w != nil {
		args = append(args, "zone", w.Zone, "name", w.Name, "type", w.Type, "action", w.Action, "owner", w.Owner)
	}
	if res.Code != "" {
		args = append(args, "code", res.Code, "message", res.Message)
	}
	log.Info("portal edit", args...)
}

func (r *Runner) audit(res protocol.WritebackResult, w *protocol.Writeback) { Audit(r.log(), res, w) }
