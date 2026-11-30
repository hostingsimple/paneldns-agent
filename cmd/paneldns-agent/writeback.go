package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/accounts"
	"github.com/hostingsimple/paneldns-agent/internal/config"
	"github.com/hostingsimple/paneldns-agent/internal/engine"
	"github.com/hostingsimple/paneldns-agent/internal/enrol"
	"github.com/hostingsimple/paneldns-agent/internal/host"
	"github.com/hostingsimple/paneldns-agent/internal/protocol"
	"github.com/hostingsimple/paneldns-agent/internal/source"
	"github.com/hostingsimple/paneldns-agent/internal/syspath"
	"github.com/hostingsimple/paneldns-agent/internal/writeback"
	"github.com/hostingsimple/paneldns-agent/internal/zonefile"
)

// Seams for tests.
var (
	panelName = host.Panel
	// runWHMAPI1 runs whmapi1 by its checked absolute path, with a fixed
	// PATH and no inherited environment, and no shell (D-31, D-36).
	runWHMAPI1 = func(ctx context.Context, argv []string) ([]byte, error) {
		p, err := syspath.Exact(argv[0])
		if err != nil {
			return nil, err
		}
		cmd := exec.CommandContext(ctx, p, argv[1:]...)
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
		return cmd.Output()
	}
)

// runCyberPanel runs CyberPanel's CLI by its checked absolute path, with an
// argument vector, a fixed environment and no shell (D-31, D-47), its
// output capped. A UTF-8 locale, so its Python reads non-ASCII arguments
// as UTF-8 (they are canonical escapes already; this is belt and braces).
var runCyberPanel = func(ctx context.Context, argv []string) ([]byte, error) {
	p, err := syspath.Exact(argv[0])
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, p, argv[1:]...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8", "LC_ALL=C.UTF-8", "HOME=/root"}
	cmd.Dir = "/"
	out := &cappedBuffer{limit: 16 << 20}
	cmd.Stdout = out
	err = cmd.Run()
	if out.over {
		return nil, errors.New("CyberPanel's CLI answered more than 16 MB")
	}
	return out.Bytes(), err
}

// helperZoneReader is how apply-writebacks reads a zone for its conflict
// check: as the agent user in the agent's sandbox (agentZoneReader; a seam
// for tests, which read in process).
var helperZoneReader = func(_ config.Config, configPath string) func(ctx context.Context, zone string) (*zonefile.Canonical, error) {
	return retryDenied(agentZoneReader(configPath), aclWait, 500*time.Millisecond)
}

// aclWait is how long the helper waits for the ACL watcher (D-30) when the
// agent user can't read a zone file. cPanel writes a zone file anew, without
// the agent's ACL, on every edit (measured on WHM 11.138: mode 0600, ACL
// mask ---), so the next edit to the same zone in one run can find it
// unreadable until paneldns-agent-acl.path has put the ACL back.
const aclWait = 15 * time.Second

// retryDenied retries read while it fails with "permission denied", every
// step until wait has passed, then gives the last error.
func retryDenied(read func(context.Context, string) (*zonefile.Canonical, error), wait, step time.Duration) func(context.Context, string) (*zonefile.Canonical, error) {
	return func(ctx context.Context, zone string) (*zonefile.Canonical, error) {
		deadline := time.Now().Add(wait)
		for {
			c, err := read(ctx, zone)
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), "permission denied") || time.Now().Add(step).After(deadline) {
				return c, err
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(step):
			}
		}
	}
}

// How long the write-back's zone read waits for a zone whose files are
// being written (source.ErrUnsettled, D-46), and how often it looks again.
// Past settleWait the edit is answered conflict (writeback.ErrZoneChanging),
// never checked against a half-written zone.
var settleWait, settleStep = 20 * time.Second, time.Second

// zoneReader reads a zone as a push would (listing, then the source's read
// and the canonical form), for the write-back's conflict check (D-36).
func zoneReader(src source.Source) func(ctx context.Context, zone string) (*zonefile.Canonical, error) {
	return func(ctx context.Context, zone string) (*zonefile.Canonical, error) {
		deadline := time.Now().Add(settleWait)
		for {
			ref, err := findZone(ctx, src, zone)
			if err != nil {
				return nil, err
			}
			c, _, err := engine.Prepare(ctx, src, ref)
			if !errors.Is(err, source.ErrUnsettled) {
				return c, err
			}
			if time.Now().Add(settleStep).After(deadline) {
				return nil, fmt.Errorf("%w: %v", writeback.ErrZoneChanging, err)
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(settleStep):
			}
		}
	}
}

func findZone(ctx context.Context, src source.Source, zone string) (source.ZoneRef, error) {
	l, err := src.List(ctx)
	if err != nil {
		return source.ZoneRef{}, err
	}
	for _, r := range l.Zones {
		if r.Name == zone {
			return r, nil
		}
	}
	return source.ZoneRef{}, fmt.Errorf("zone %s isn't one this agent reads", zone)
}

// writebackApplier picks how edits are made here: cPanel and CyberPanel
// through the root helper (whmapi1, CyberPanel's CLI: both need root, D-36,
// D-47), anything else refused as unsupported, a PowerDNS server without a
// panel included (no owners to check an edit against).
func (a *agent) writebackApplier() writeback.Applier {
	switch panel := panelName(); panel {
	case host.PanelCPanel, host.PanelCyberPanel:
		return writeback.SpoolApplier{StateDir: a.stateDir}
	default:
		return writeback.Unsupported{Panel: panel}
	}
}

// writebackOwners is the owner file as writeback.Owners, nil when there is
// none (a nil engine.Owners must not become a non-nil interface).
func writebackOwners(o engine.Owners) writeback.Owners {
	if o == nil {
		return nil
	}
	return o
}

// writebacksHook is the engine's Writebacks callback (D-36): pull and make
// edits when PanelDNS says some wait, and report results still unsent.
func (a *agent) writebacksHook() func(ctx context.Context, pending int) {
	r := &writeback.Runner{
		API: a.client, Owners: writebackOwners(a.owners), Read: zoneReader(a.src), Apply: a.writebackApplier(),
		Store: &writeback.Store{Path: filepath.Join(a.stateDir, writeback.StoreFile)}, Log: a.log,
	}
	outbox := filepath.Join(a.stateDir, writeback.OutboxDir)
	return func(ctx context.Context, pending int) {
		if pending == 0 && len(r.Store.Unacked()) == 0 && !dirHasFiles(outbox) {
			return
		}
		if n, err := r.Run(ctx); err != nil {
			a.log.Warn("portal edits", "err", err)
		} else if n > 0 {
			a.log.Info("portal edits reported", "results", n)
		}
	}
}

func dirHasFiles(dir string) bool {
	ents, err := os.ReadDir(dir)
	return err == nil && len(ents) > 0
}

// accountsHook is the engine's Accounts callback (D-37): send the export
// the root helper wrote (in accounts/, D-41) when it differs from what
// PanelDNS stored, at most once an hour for the same list. A file 0.1.9
// left in the state directory itself is not read.
func (a *agent) accountsHook() func(ctx context.Context, stored string) {
	var lastHash string
	var lastSent time.Time
	path := accounts.Path(a.stateDir)
	return func(ctx context.Context, stored string) {
		m, err := accounts.Load(path)
		if err != nil {
			a.log.Warn("account emails", "err", err)
			return
		}
		h := accounts.Hash(m)
		if len(m) == 0 || h == stored || (h == lastHash && time.Since(lastSent) < time.Hour) {
			return
		}
		users := make([]string, 0, len(m))
		for u := range m {
			users = append(users, u)
		}
		sort.Strings(users)
		if len(users) > protocol.MaxAccountsPerRequest {
			a.log.Warn("account emails: more accounts than one request takes; the first are sent", "accounts", len(users), "sent", protocol.MaxAccountsPerRequest)
			users = users[:protocol.MaxAccountsPerRequest]
		}
		req := &protocol.AccountsRequest{Hash: h}
		for _, u := range users {
			req.Accounts = append(req.Accounts, protocol.Account{Username: u, Email: m[u]})
		}
		lastHash, lastSent = h, time.Now()
		resp, err := a.client.Accounts(ctx, req)
		if err != nil {
			a.log.Warn("account emails", "err", err)
			return
		}
		a.log.Info("account emails sent", "accounts", len(req.Accounts), "stored", resp.Stored)
	}
}

// lookupAgentIDs returns the agent user's uid and gid.
var lookupAgentIDs = func() (int, int, error) {
	u, err := user.Lookup(enrol.User)
	if err != nil {
		return 0, 0, fmt.Errorf("user %s not found (the package creates it): %w", enrol.User, err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, err
	}
	gid, err := strconv.Atoi(u.Gid)
	return uid, gid, err
}

// cmdExportAccounts is `paneldns-agent export-accounts` (root, the
// accounts timer; D-37): username -> contact email, nothing else, to
// accounts/account-emails.json in the state directory, root's and readable
// by the agent's group (D-41). Off: the export is removed.
func cmdExportAccounts(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("export-accounts", stderr)
	configPath := fs.String("config", config.DefaultPath, "config file")
	stateDir := fs.String("state-dir", config.StateDir, "state directory")
	if fs.Parse(args) != nil {
		return 2
	}
	if geteuid() != 0 {
		fmt.Fprintln(stderr, "paneldns-agent export-accounts must run as root (the panel's account files are root's)")
		return 1
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintln(stderr, "paneldns-agent export-accounts:", err)
		return 1
	}
	// D-42: the agent user owns the state directory, so the export's
	// directory is opened and checked by descriptor and nothing in it is
	// used by path (accounts.Export, accounts.RemoveExport).
	if !cfg.AccountEmails {
		if err := accounts.RemoveExport(*stateDir, rootUID); err != nil {
			fmt.Fprintln(stderr, "paneldns-agent export-accounts:", err)
			return 1
		}
		fmt.Fprintln(stdout, "export-accounts: ACCOUNT_EMAILS is off; nothing exported")
		return 0
	}
	var m map[string]string
	switch p := panelName(); p {
	case host.PanelCPanel:
		m, err = accounts.ReadCPanel(accounts.CPanelUsersDir)
	case host.PanelDirectAdmin:
		m, err = accounts.ReadDirectAdmin(accounts.DirectAdminUsersDir)
	default:
		fmt.Fprintf(stdout, "export-accounts: account emails aren't read on %s in this version\n", p)
		m = map[string]string{}
	}
	if err != nil {
		fmt.Fprintln(stderr, "paneldns-agent export-accounts:", err)
		return 1
	}
	_, gid, err := lookupAgentIDs()
	if err != nil {
		fmt.Fprintln(stderr, "paneldns-agent export-accounts:", err)
		return 1
	}
	if err := accounts.Export(*stateDir, m, gid, rootUID); err != nil {
		fmt.Fprintln(stderr, "paneldns-agent export-accounts:", err)
		return 1
	}
	fmt.Fprintf(stdout, "export-accounts: %d accounts\n", len(m))
	return 0
}

// cmdApplyWritebacks is `paneldns-agent apply-writebacks` (root, the
// write-back path unit; D-36): the edits the agent spooled, checked again
// and made with whmapi1 on cPanel.
func cmdApplyWritebacks(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("apply-writebacks", stderr)
	configPath := fs.String("config", config.DefaultPath, "config file")
	stateDir := fs.String("state-dir", config.StateDir, "state directory")
	helperDir := fs.String("helper-state-dir", writeback.HelperStateDir, "the helper's own record (root 0700): ids it made and today's counts")
	if fs.Parse(args) != nil {
		return 2
	}
	if geteuid() != 0 {
		fmt.Fprintln(stderr, "paneldns-agent apply-writebacks must run as root (whmapi1 runs as root)")
		return 1
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintln(stderr, "paneldns-agent apply-writebacks:", err)
		return 1
	}
	uid, gid, err := lookupAgentIDs()
	if err != nil {
		fmt.Fprintln(stderr, "paneldns-agent apply-writebacks:", err)
		return 1
	}
	// D-42: the spool is the agent user's; it is opened by descriptor and
	// nothing in it is followed or trusted by name.
	spool, err := writeback.OpenSpool(*stateDir, uid, gid)
	if err != nil {
		fmt.Fprintln(stderr, "paneldns-agent apply-writebacks:", err)
		return 1
	}
	defer spool.Close()
	if !cfg.Writeback {
		// Off: nothing the agent wrote is read or answered, only removed
		// (so the path unit doesn't fire again). The agent spools only with
		// WRITEBACK=yes; PanelDNS lets such an edit expire.
		d, err := spool.Discard()
		if err != nil {
			fmt.Fprintln(stderr, "paneldns-agent apply-writebacks:", err)
			return 1
		}
		fmt.Fprintf(stdout, "apply-writebacks: WRITEBACK is off in %s; %d spooled edits removed unread\n", *configPath, d)
		return 0
	}
	// The helper's own replay set and caps, in a directory only root can
	// write: the agent's record of them is the agent's to rewrite (review
	// L-2). Unreadable: no edit is made, and the spool is left as it is.
	record, err := writeback.OpenHelperStore(*helperDir, rootUID)
	if err != nil {
		fmt.Fprintln(stderr, "paneldns-agent apply-writebacks:", err)
		return 1
	}
	log := newLogger(cfg.LogLevel, stderr)
	spool.Removed = func(name, reason string) {
		log.Warn("spooled edit removed unread", "entry", name, "reason", reason)
	}
	edits, err := spool.Edits()
	if err != nil {
		fmt.Fprintln(stderr, "paneldns-agent apply-writebacks:", err)
		return 1
	}
	// D-44: the zone is read by the agent user in the agent's sandbox,
	// never by root (read-zone, started through systemd-run).
	readZone := helperZoneReader(cfg, *configPath)
	var applier writeback.Applier
	switch p := panelName(); p {
	case host.PanelCPanel:
		applier = writeback.CPanel{Run: runWHMAPI1}
	case host.PanelCyberPanel:
		applier = writeback.CyberPanel{Run: runCyberPanel}
	default:
		applier = writeback.Unsupported{Panel: p}
	}
	ctx := context.Background()
	owners := writebackOwners(newOwners(cfg))
	n := 0
	for _, e := range edits {
		w := e.Writeback
		// At most once: the spooled edit is removed before it is made, so a
		// crash part-way can never make it twice.
		if err := spool.Take(e); err != nil {
			fmt.Fprintln(stderr, "paneldns-agent apply-writebacks: edit", w.ID, ":", err)
			continue
		}
		if !writeback.ValidNonce(w.Nonce) {
			// Nothing to answer with: the agent checks the nonce before it
			// spools, so this file was not the agent's checked edit.
			fmt.Fprintln(stderr, "paneldns-agent apply-writebacks: edit", w.ID, ": no valid nonce; removed")
			continue
		}
		res := writeback.ApplyOne(ctx, w, owners, readZone, applier, time.Now(), record.Admit)
		writeback.Audit(log, res, &w)
		if err := spool.WriteResult(res); err != nil {
			fmt.Fprintln(stderr, "paneldns-agent apply-writebacks: result of edit", w.ID, ":", err)
		}
		n++
	}
	fmt.Fprintf(stdout, "apply-writebacks: %d edits handled\n", n)
	return 0
}
