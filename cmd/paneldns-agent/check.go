package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/check"
	"github.com/hostingsimple/paneldns-agent/internal/config"
	"github.com/hostingsimple/paneldns-agent/internal/enrol"
	"github.com/hostingsimple/paneldns-agent/internal/host"
	"github.com/hostingsimple/paneldns-agent/internal/netguard"
	"github.com/hostingsimple/paneldns-agent/internal/owners"
	"github.com/hostingsimple/paneldns-agent/internal/protocol"
	"github.com/hostingsimple/paneldns-agent/internal/state"
)

// checkAsAgent re-runs this binary's --check as the agent user (a seam
// for tests).
var checkAsAgent = func(stdout, stderr io.Writer, args []string) (int, error) {
	self, err := os.Executable()
	if err != nil {
		return 0, err
	}
	fmt.Fprintf(stderr, "running --check as %s, the service's user, in the service's sandbox\n", enrol.User)
	return execAsAgent(stdout, stderr, self, append([]string{"--check"}, args...)...)
}

// repairState is repairCheckState (a seam for tests).
var repairState = repairCheckState

func cmdCheck(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("--check", stderr)
	configPath := fs.String("config", config.DefaultPath, "config file")
	stateDir := fs.String("state-dir", config.StateDir, "state directory")
	zone := fs.String("zone", "", "print the canonical text and hash of one zone")
	asJSON := fs.Bool("json", false, "write the report as JSON")
	upload := fs.Bool("upload", false, "also send the report to PanelDNS (shown on the server's page)")
	preEnrolArg := fs.String("pre-enrol", "", "(set by --check run as root before enrolment) what enrol would detect")
	if fs.Parse(args) != nil {
		return 2
	}
	var pre *check.PreEnrol
	if *preEnrolArg != "" {
		var err error
		if pre, err = decodePreEnrol(*preEnrolArg); err != nil {
			fmt.Fprintln(stderr, "--pre-enrol:", err)
			return 2
		}
	}
	if *upload && *zone != "" {
		fmt.Fprintln(stderr, "--upload can't be used with --zone: a zone's text is never uploaded")
		return 2
	}
	// AGENT-CHECK-ROOT-01 (D-34): as root, --check re-runs itself as the
	// agent user. A root run would leave sequence.json (and its lock)
	// owned by root, and the service could then no longer sign a request;
	// it would also read files the service can't.
	if geteuid() == 0 {
		if err := repairState(*stateDir, stderr); err != nil {
			fmt.Fprintln(stderr, "warning:", err)
		}
		// Before enrolment, root runs enrol's detection (it reads what the
		// agent user can't) and the check run as the agent user reports and
		// checks what enrol would write, not the shipped template.
		childArgs := args
		if pre == nil && *zone == "" && !enrolled(*stateDir) {
			pre = preEnrolReport(*configPath, *stateDir)
			childArgs = append(slices.Clone(args), "--pre-enrol", encodePreEnrol(pre))
		}
		code, err := checkAsAgent(stdout, stderr, childArgs)
		if err == nil {
			return code
		}
		if !errors.Is(err, errNoAgentUser) {
			fmt.Fprintf(stderr, "error: running --check as %s: %v\n", enrol.User, err)
			return 1
		}
		fmt.Fprintf(stderr, "warning: user %s not found, so --check runs as root and can't show the service's access\n", enrol.User)
	}
	env := buildCheckEnv(*configPath, *stateDir, pre)
	env.Zone = *zone
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	res := check.Run(ctx, env)
	if *asJSON {
		res.WriteJSON(stdout)
	} else {
		res.WriteText(stdout)
	}
	code := 0
	if res.Failed() {
		code = 1
	}
	if *upload {
		if err := uploadCheck(ctx, env, res, protocol.CheckTriggerManual); err != nil {
			fmt.Fprintln(stderr, "upload:", err)
			return 1
		}
		fmt.Fprintln(stderr, "The report was sent to PanelDNS: it shows on this server's page under Self-check.")
	}
	return code
}

// uploadCheck sends a --check report to PanelDNS (D-35). A --zone dump is
// never part of it.
func uploadCheck(ctx context.Context, env check.Env, res *check.Result, trigger string) error {
	if env.Upload == nil {
		return errors.New("this server is not enrolled (or its key can't be read), so there is nowhere to send the report")
	}
	sent := *res
	sent.Zone = nil
	raw, err := json.Marshal(&sent)
	if err != nil {
		return err
	}
	if len(raw) > protocol.MaxCheckReportBytes {
		return fmt.Errorf("the report is %d bytes, over the %d-byte limit", len(raw), protocol.MaxCheckReportBytes)
	}
	_, err = env.Upload(ctx, &protocol.CheckReportRequest{Trigger: trigger, Report: raw})
	return err
}

// requestedCheck is the service's answer to check_requested (D-35): the
// same checks as --check, run by the service itself, and uploaded.
func requestedCheck(log *slog.Logger, configPath, stateDir string) func(ctx context.Context) {
	return func(ctx context.Context) {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		env := buildCheckEnv(configPath, stateDir, nil)
		env.Requested = true
		res := check.Run(ctx, env)
		if err := uploadCheck(ctx, env, res, protocol.CheckTriggerRequested); err != nil {
			log.Warn("requested self-check: upload failed", "err", err)
			return
		}
		log.Info("requested self-check sent to PanelDNS", "failed", res.Failed())
	}
}

// buildCheckEnv loads each piece on its own, so one missing piece is a
// reported failure rather than an early exit. Before enrolment (pre set),
// the config's detected values are the ones enrol would write.
func buildCheckEnv(configPath, stateDir string, pre *check.PreEnrol) check.Env {
	env := check.Env{
		ConfigPath: configPath, StateDir: stateDir,
		Stat: statFile, OpenCheck: check.DefaultOpenCheck, Lookup: check.DefaultLookup,
		Hostname: host.Hostname(), Guard: netguard.Current(), PreEnrol: pre,
	}
	if unitsSupported {
		env.Systemctl = func(args ...string) (string, error) {
			b, err := runSystemctl(args...)
			return strings.TrimSpace(string(b)), err
		}
		env.WatchDropIn, env.ReadFile = aclPathDropIn, os.ReadFile
		env.SystemdVersion = func() (string, error) {
			b, err := runSystemctl("--version")
			return strings.TrimSpace(string(b)), err
		}
		env.CgroupUnified = cgroupUnified
	}
	cfg, err := loadCheckConfig(configPath, pre)
	if err != nil {
		env.ConfigErr = err
		return env
	}
	env.Config = &cfg
	if unitsSupported {
		env.UnitDropIns = func(zonePaths []string) []string {
			home := enrol.UnderHome(zonePaths)
			want := agentDropIns(networkAllow(cfg), home, nil)
			if !home {
				// Only the zones are known here, not every planned path
				// ($INCLUDE files): a home drop-in may still be needed.
				delete(want, agentHomeDropIn)
			}
			// Which of named's config files hold a key only root can tell
			// (the agent never reads them, D-45).
			delete(want, agentKeyConfDropIn)
			return staleDropIns(want)
		}
	}
	if src, err := newSource(cfg, stateDir); err == nil {
		env.Source = src
	}
	if cfg.OwnersFile != "" {
		env.Owners = &owners.File{Path: cfg.OwnersFile}
	}
	p := func(n string) string { return filepath.Join(stateDir, n) }
	env.Identity, env.IdentErr = state.LoadIdentity(p(state.IdentityFile))
	if errors.Is(env.IdentErr, fs.ErrNotExist) {
		env.IdentErr = errNotEnrolled
	}
	if st, _, err := state.Load(p(state.StateFile)); err == nil {
		env.State = st
	}
	env.Sequence = &state.Sequence{Path: p(state.SequenceFile)}
	if env.IdentErr != nil {
		return env
	}
	key, err := state.LoadKey(p(state.KeyFile))
	if err != nil {
		env.KeyErr = err
		return env
	}
	client := &protocol.Client{BaseURL: cfg.URL, HTTP: protocol.NewHTTPClient(), Seq: env.Sequence}
	client.SetKey(key, env.Identity.SourceID, env.Identity.KeyID)
	// D-50: a hybrid server's check heartbeat carries both signatures.
	if pq, err := state.LoadMLDSAKey(p(state.MLDSAKeyFile)); err == nil {
		client.SetMLDSAKey(pq)
	} else if !errors.Is(err, fs.ErrNotExist) || env.Identity.MLDSA {
		env.KeyErr = err
		return env
	}
	env.Heartbeat = client.Heartbeat
	env.ServerDate = client.ServerDate
	env.Upload = client.CheckReport
	return env
}

// enrolled reports whether stateDir holds an identity (enrol wrote it).
func enrolled(stateDir string) bool {
	_, err := os.Stat(filepath.Join(stateDir, state.IdentityFile))
	return err == nil
}

// loadCheckConfig loads the config, with the values enrol would write in
// place of the file's before enrolment.
func loadCheckConfig(configPath string, pre *check.PreEnrol) (config.Config, error) {
	if pre == nil || len(pre.Values) == 0 {
		return config.Load(configPath)
	}
	b, err := os.ReadFile(configPath)
	if err != nil {
		return config.Config{}, err
	}
	cfg, err := config.Parse(config.SetValues(string(b), pre.Values))
	if err != nil {
		return config.Config{}, fmt.Errorf("%s with the values enrol would write: %w", configPath, err)
	}
	return cfg, nil
}

// detectForCheck is enrol's detection (a seam for tests).
var detectForCheck = func() (enrol.Detected, error) { return enrol.DetectAll() }

// preEnrolReport runs, as root, the detection enrol runs, and reads the
// detected named.conf as the zone list helper does, for --check before
// enrolment. It never holds the PowerDNS API key.
func preEnrolReport(configPath, stateDir string) *check.PreEnrol {
	p := &check.PreEnrol{Panel: panelName()}
	d, err := detectForCheck()
	if err != nil {
		p.DetectErr = err.Error()
		return p
	}
	p.Notes = d.Notes
	p.Values = enrol.PlannedValues(d, stateDir)
	if d.ZoneSource != config.SourceBIND {
		return p
	}
	cfg, err := loadCheckConfig(configPath, p)
	if err != nil {
		p.ZonesErr = err.Error()
		return p
	}
	lst, err := buildZoneList(cfg)
	switch {
	case err != nil:
		p.ZonesErr = err.Error()
	case lst.Error != "":
		p.ZonesErr = lst.Error
	default:
		p.Zones, p.View = len(lst.Zones), lst.ViewUsed
	}
	return p
}

// encodePreEnrol is the --pre-enrol argument: JSON in base64, so nothing in
// it (a path with "$" or "%" in a note) is expanded by systemd-run on the
// way to the check run as the agent user.
func encodePreEnrol(p *check.PreEnrol) string {
	b, _ := json.Marshal(p)
	return base64.StdEncoding.EncodeToString(b)
}

func decodePreEnrol(arg string) (*check.PreEnrol, error) {
	b, err := base64.StdEncoding.DecodeString(arg)
	if err != nil {
		return nil, err
	}
	p := &check.PreEnrol{}
	if err := json.Unmarshal(b, p); err != nil {
		return nil, err
	}
	return p, nil
}
