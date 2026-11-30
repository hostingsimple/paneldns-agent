package main

import (
	"fmt"
	"io"

	"github.com/hostingsimple/paneldns-agent/internal/accounts"
	"github.com/hostingsimple/paneldns-agent/internal/config"
	"github.com/hostingsimple/paneldns-agent/internal/owners"
	"github.com/hostingsimple/paneldns-agent/internal/safefs"
	"github.com/hostingsimple/paneldns-agent/internal/zonelist"
)

// cmdPrepareState is `paneldns-agent prepare-state` (root; the package's
// postinstall): the accounts helper's and the zone list helper's
// directories in the agent's state directory, root:paneldns-agent 0750
// (D-41, D-45). The agent user owns the state
// directory, so whatever is at accounts/ may be the agent's: a link, or a
// file, there is removed, never followed, and the owner and mode are set on
// the directory's own descriptor (D-42). `install -d` would follow a link
// and give its target to root:paneldns-agent 0750.
func cmdPrepareState(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("prepare-state", stderr)
	stateDir := fs.String("state-dir", config.StateDir, "state directory")
	if fs.Parse(args) != nil {
		return 2
	}
	if geteuid() != 0 {
		fmt.Fprintln(stderr, "paneldns-agent prepare-state must run as root")
		return 1
	}
	uid, gid, err := lookupAgentIDs()
	if err != nil {
		fmt.Fprintln(stderr, "paneldns-agent prepare-state:", err)
		return 1
	}
	d, err := safefs.OpenDir(*stateDir)
	if err != nil {
		fmt.Fprintln(stderr, "paneldns-agent prepare-state:", err)
		return 1
	}
	defer d.Close()
	if fi, err := d.Info(); err != nil || !fi.IsDir() || fi.UID != uid {
		fmt.Fprintf(stderr, "paneldns-agent prepare-state: %s is not the agent user's directory\n", *stateDir)
		return 1
	}
	// D-44 (review L-6): no default ACL on the state directory. With one,
	// the kernel ignores the umask for what is created there and gives its
	// named entries access up to each file's group bits.
	if err := d.StripDefaultACL(); err != nil {
		fmt.Fprintln(stderr, "paneldns-agent prepare-state:", err)
		return 1
	}
	// The accounts helper's directory (D-41), the zone list helper's (D-45)
	// and the owner export's (D-47): all root:paneldns-agent 0750, written
	// by root, read by the agent user.
	for _, sub := range []string{accounts.Dir, zonelist.Dir, owners.ExportDir} {
		if err := safefs.Ensure(d, sub, accounts.DirMode, rootUID, gid); err != nil {
			fmt.Fprintln(stderr, "paneldns-agent prepare-state:", err)
			return 1
		}
		fmt.Fprintf(stdout, "prepare-state: %s/%s ready\n", *stateDir, sub)
	}
	return 0
}

// rootUID owns the accounts directory (a seam for tests, which can't chown
// to root).
var rootUID = 0
