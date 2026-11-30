package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/hostingsimple/paneldns-agent/internal/config"
	"github.com/hostingsimple/paneldns-agent/internal/host"
	"github.com/hostingsimple/paneldns-agent/internal/owners"
	"github.com/hostingsimple/paneldns-agent/internal/state"
	"github.com/hostingsimple/paneldns-agent/internal/syspath"
)

// ownersTimerUnit runs export-owners every five minutes (D-47).
const ownersTimerUnit = "paneldns-agent-owners.timer"

// ownersTimeout bounds one database query of export-owners.
const ownersTimeout = time.Minute

// queryCyberPanel runs owners.CyberPanelQuery with the server's own MySQL
// client (a seam for tests). It runs as root with root's option file, as
// CyberPanel's installer leaves it (/root/.my.cnf): the helper never reads,
// passes or stores a password. The client is found in the system
// directories only (D-31), started with an argument vector, a fixed PATH and
// HOME and nothing else from the environment, and its output is capped.
var queryCyberPanel = func(ctx context.Context) ([]byte, error) {
	var bin string
	var err error
	for _, name := range []string{"mariadb", "mysql"} {
		if bin, err = syspath.Find(name); err == nil {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("no mysql or mariadb client in the system directories: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, ownersTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "--batch", "--skip-column-names", "--database="+owners.CyberPanelDatabase, "--execute="+owners.CyberPanelQuery)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "LANG=C", "LC_ALL=C"}
	cmd.Dir = "/"
	out := &cappedBuffer{limit: owners.MaxSize}
	errb := &cappedBuffer{limit: 4 << 10}
	cmd.Stdout, cmd.Stderr = out, errb
	err = cmd.Run()
	if out.over {
		return nil, fmt.Errorf("CyberPanel's database answered more than %d bytes", owners.MaxSize)
	}
	if err != nil {
		msg := childMessage(errb.Bytes())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("reading CyberPanel's database: %s (root's MySQL access: /root/.my.cnf, which CyberPanel's installer writes)", msg)
	}
	return out.Bytes(), nil
}

// cmdExportOwners is `paneldns-agent export-owners` (root; the owners timer
// and enrol, D-47): on CyberPanel, which keeps no owner file, the domain ->
// account map from its database, written as an owner file to owners/ in
// the state directory (root:paneldns-agent, by descriptor, D-42). On any
// other panel the export is removed.
func cmdExportOwners(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("export-owners", stderr)
	configPath := fs.String("config", config.DefaultPath, "config file")
	stateDir := fs.String("state-dir", config.StateDir, "state directory")
	ifEnrolled := fs.Bool("if-enrolled", false, "do nothing, successfully, on a server that is not enrolled (the package's upgrade step)")
	if fs.Parse(args) != nil {
		return 2
	}
	if geteuid() != 0 {
		fmt.Fprintln(stderr, "paneldns-agent export-owners must run as root (it reads the panel's database with root's MySQL access)")
		return 1
	}
	if _, err := os.Stat(filepath.Join(*stateDir, state.IdentityFile)); err != nil && *ifEnrolled {
		return 0
	}
	if _, err := config.Load(*configPath); err != nil {
		fmt.Fprintln(stderr, "paneldns-agent export-owners:", err)
		return 1
	}
	return runExportOwners(*stateDir, stdout, stderr)
}

// runExportOwners writes (CyberPanel) or removes (any other panel) the owner
// export in stateDir; export-owners and enrol run it.
func runExportOwners(stateDir string, stdout, stderr io.Writer) int {
	if p := panelName(); p != host.PanelCyberPanel {
		if err := owners.RemoveExport(stateDir, rootUID); err != nil {
			fmt.Fprintln(stderr, "paneldns-agent export-owners:", err)
			return 1
		}
		fmt.Fprintf(stdout, "export-owners: nothing to export on %s (its owner file is the panel's own)\n", p)
		return 0
	}
	out, err := queryCyberPanel(context.Background())
	if err != nil {
		fmt.Fprintln(stderr, "paneldns-agent export-owners:", err)
		return 1
	}
	m, st, err := owners.ParseCyberPanel(out)
	if err != nil {
		fmt.Fprintln(stderr, "paneldns-agent export-owners:", err)
		return 1
	}
	_, gid, err := lookupAgentIDs()
	if err != nil {
		fmt.Fprintln(stderr, "paneldns-agent export-owners:", err)
		return 1
	}
	wrote, err := owners.Export(stateDir, owners.Format(m), gid, rootUID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			err = fmt.Errorf("%w (as root run: paneldns-agent prepare-state)", err)
		}
		fmt.Fprintln(stderr, "paneldns-agent export-owners:", err)
		return 1
	}
	what := "unchanged"
	if wrote {
		what = "written"
	}
	skipped := ""
	if st.Skipped > 0 {
		skipped = fmt.Sprintf(" (%d rows skipped: a name or user the agent can't pass on)", st.Skipped)
	}
	fmt.Fprintf(stdout, "export-owners: %d domains with an owner%s; %s %s\n", len(m), skipped, owners.ExportPath(stateDir), what)
	return 0
}
