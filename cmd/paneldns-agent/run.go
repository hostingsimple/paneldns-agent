package main

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/config"
	"github.com/hostingsimple/paneldns-agent/internal/engine"
	"github.com/hostingsimple/paneldns-agent/internal/host"
	"github.com/hostingsimple/paneldns-agent/internal/netguard"
	"github.com/hostingsimple/paneldns-agent/internal/protocol"
	"github.com/hostingsimple/paneldns-agent/internal/source"
	"github.com/hostingsimple/paneldns-agent/internal/state"
	"github.com/hostingsimple/paneldns-agent/internal/version"
	"github.com/hostingsimple/paneldns-agent/internal/zonelist"
)

// agent is everything a running agent needs, shared by run and --check.
type agent struct {
	cfg        config.Config
	configPath string
	stateDir   string
	id         *state.Identity
	key        ed25519.PrivateKey
	pqKey      *mldsa.PrivateKey // nil until the first start that can create it (D-50)
	seq        *state.Sequence
	st         *state.State
	stExists   bool
	src        source.Source
	client     *protocol.Client
	owners     engine.Owners
	log        *slog.Logger
}

func newLogger(level string, w io.Writer) *slog.Logger {
	var l slog.Level
	switch level {
	case "error":
		l = slog.LevelError
	case "warn":
		l = slog.LevelWarn
	case "debug":
		l = slog.LevelDebug
	default:
		l = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: l}))
}

// newSource builds the zone source the config names. A BIND source takes
// its zones from the zone list in stateDir, which root makes from
// named.conf: the agent never reads named.conf (D-45).
func newSource(cfg config.Config, stateDir string) (source.Source, error) {
	switch cfg.ZoneSource {
	case config.SourceBIND:
		return &source.BIND{ConfFile: cfg.ZonesFile, Chroot: cfg.Chroot, View: cfg.View, ZoneList: zonelist.Path(stateDir),
			Settle: time.Duration(cfg.ZoneSettle) * time.Second}, nil
	case config.SourcePowerDNSAPI:
		return &source.PowerDNS{BaseURL: cfg.PDNSAPIURL, KeyFile: cfg.PDNSAPIKeyFile,
			Reread: time.Duration(cfg.PDNSReread) * time.Second}, nil
	}
	return nil, fmt.Errorf("ZONE_SOURCE %q is not supported", cfg.ZoneSource)
}

// loadAgent reads config, identity, key and state. needKey=false lets
// --check report a missing enrolment instead of failing.
func loadAgent(configPath, stateDir string, log *slog.Logger) (*agent, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, err
	}
	if log == nil {
		log = newLogger(cfg.LogLevel, os.Stderr)
	}
	for _, w := range cfg.Warnings {
		log.Warn("config", "file", configPath, "warning", w)
	}
	a := &agent{cfg: cfg, configPath: configPath, stateDir: stateDir, log: log}
	p := func(n string) string { return filepath.Join(stateDir, n) }
	a.id, err = state.LoadIdentity(p(state.IdentityFile))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return a, errNotEnrolled
		}
		return a, err
	}
	a.key, err = state.LoadKey(p(state.KeyFile))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return a, fmt.Errorf("%s is missing; the key can't be recovered: re-enrol with a new code from the dashboard", p(state.KeyFile))
		}
		return a, err
	}
	// D-50: the ML-DSA-65 key. An agent updated from before 1.1.0 has none
	// yet; the service creates it at start (ensureMLDSAKey). Once PanelDNS
	// holds it, a missing file can't be replaced: PanelDNS needs its
	// signature on every request.
	a.pqKey, err = state.LoadMLDSAKey(p(state.MLDSAKeyFile))
	switch {
	case err == nil:
	case errors.Is(err, fs.ErrNotExist):
		a.pqKey = nil
		if a.id.MLDSA {
			return a, fmt.Errorf("%s is missing; PanelDNS needs its signature and the key can't be recovered: re-enrol with a new code from the dashboard", p(state.MLDSAKeyFile))
		}
	default:
		return a, err
	}
	a.seq = &state.Sequence{Path: p(state.SequenceFile)}
	a.st, a.stExists, err = state.Load(p(state.StateFile))
	if err != nil {
		return a, err
	}
	if a.id.URL != "" && a.id.URL != cfg.URL {
		log.Warn("PANELDNS_URL differs from the URL used at enrolment; using PANELDNS_URL", "config", cfg.URL, "enrolled", a.id.URL)
	}
	a.src, err = newSource(cfg, stateDir)
	if err != nil {
		return a, err
	}
	a.client = &protocol.Client{BaseURL: cfg.URL, HTTP: protocol.NewHTTPClient(), Seq: a.seq}
	a.client.SetKey(a.key, a.id.SourceID, a.id.KeyID)
	if a.pqKey != nil {
		a.client.SetMLDSAKey(a.pqKey)
	}
	a.owners = newOwners(cfg)
	return a, nil
}

var errNotEnrolled = errors.New("this server is not enrolled: run paneldns-agent enrol --url URL --code CODE as root")

func (a *agent) engine(keyPending bool) *engine.Engine {
	e := engine.New(engine.Config{
		Interval:  time.Duration(a.cfg.Interval) * time.Second,
		Resync:    time.Duration(a.cfg.Resync) * time.Second,
		Exclude:   a.cfg.Exclude,
		StatePath: filepath.Join(a.stateDir, state.StateFile),
		Host:      engine.Host{Hostname: host.Hostname(), OS: host.OS(), Panel: host.Panel(), PublicIPs: host.PublicIPs},
		// Spec 8.2: a missing state file means the server must issue a
		// new epoch and get a full inventory.
		NeedEpoch:  !a.seq.Exists() || !a.stExists,
		KeyPending: keyPending,
		// D-36 / D-37: the server admin's switches, reported in every heartbeat.
		Writeback:     a.cfg.Writeback,
		AccountEmails: a.cfg.AccountEmails,
	}, a.src, a.client, a.owners, a.st, a.log)
	e.Rotate = a.rotate
	e.MLDSA = a.mldsaHeld
	e.CheckRequested = requestedCheck(a.log, a.configPath, a.stateDir)
	if a.cfg.Writeback {
		e.Writebacks = a.writebacksHook()
	}
	if a.cfg.AccountEmails {
		e.Accounts = a.accountsHook()
	}
	return e
}

func cmdRun(args []string, stderr io.Writer) int {
	fs := newFlagSet("run", stderr)
	configPath := fs.String("config", config.DefaultPath, "config file")
	stateDir := fs.String("state-dir", config.StateDir, "state directory")
	if fs.Parse(args) != nil {
		return 2
	}
	a, err := loadAgent(*configPath, *stateDir, nil)
	if err != nil {
		fmt.Fprintln(stderr, "paneldns-agent:", err)
		return 1
	}
	// An interrupted rotation: finish its commit, or keep both keys until
	// PanelDNS shows which one it holds (review A-15).
	keyPending, err := a.recoverRotation()
	if err != nil {
		fmt.Fprintln(stderr, "paneldns-agent: key rotation:", err)
		return 1
	}
	a.ensureMLDSAKey()
	a.log.Info("starting", "version", version.Version, "source", a.src.Kind(), "url", a.cfg.URL,
		"source_id", a.id.SourceID, "interval", a.cfg.Interval, "resync", a.cfg.Resync)
	logGuard(a.log)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := a.engine(keyPending).Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		a.log.Error("stopped", "err", err)
		return 1
	}
	a.log.Info("stopped")
	return 0
}

// logGuard logs the address guard's allow list (D-39).
func logGuard(log *slog.Logger) {
	g := netguard.Current()
	allowed := []string{}
	for _, p := range g.Allowed() {
		allowed = append(allowed, p.String())
	}
	log.Info("address guard active: loopback, link-local, multicast, private and shared addresses refused unless allowed",
		"allowed", strings.Join(allowed, " "), "from", strings.Join(g.From, " "))
	for _, w := range g.Warnings {
		log.Warn("address guard", "warning", w)
	}
}
