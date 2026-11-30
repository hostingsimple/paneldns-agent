// Command paneldns-agent reads the zones of a hosting server's own DNS
// (BIND or PowerDNS) and pushes them, signed, to the PanelDNS ingest API.
// It only ever connects out; nothing connects to it.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/hostingsimple/paneldns-agent/internal/netguard"
	"github.com/hostingsimple/paneldns-agent/internal/version"
)

const usage = `paneldns-agent: Panel Sync agent for PanelDNS

Usage:
  paneldns-agent run       [--config FILE]   run the sync loop (systemd ExecStart)
  paneldns-agent --check   [--config FILE] [--zone NAME] [--json]
  paneldns-agent enrol     --url URL --code - [--config FILE] [--no-acl] [--no-start]
  paneldns-agent fix-acls  [--config FILE] [--strip-only] (root) restore the agent's read ACLs
  paneldns-agent export-zones [--config FILE] (root) write the zone list the agent reads from named.conf
  paneldns-agent update-units [--config FILE] (root) rewrite this server's unit drop-ins
  paneldns-agent apply-writebacks [--config FILE] (root) make spooled portal edits (cPanel; WRITEBACK=yes)
  paneldns-agent export-accounts  [--config FILE] (root) read panel accounts' emails (ACCOUNT_EMAILS=yes)
  paneldns-agent export-owners    [--config FILE] (root) write CyberPanel's domain owners for the agent
  paneldns-agent prepare-state    (root; the package runs it) make the root helpers' directories
  paneldns-agent read-zone [--config FILE] [--state-dir DIR] ZONE (agent user; apply-writebacks starts it) a zone's canonical lines
  paneldns-agent version

--code - reads the enrolment code from standard input
(paneldns-agent enrol --url URL --code - <<< 'CODE'); it can also be given
in PANELDNS_ENROL_CODE. A code written on the command line is visible to
every user of the server while enrol runs.
`

func main() {
	// D-39: every connection this process makes is checked against the
	// unit's denied ranges and its drop-ins' IPAddressAllow=, whether or not
	// systemd's own IP firewall applies on this host (cgroup v1, D-38).
	netguard.Install(netguard.FromUnit(""))
	os.Exit(realMain(os.Args[1:], os.Stdout, os.Stderr))
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func realMain(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "run":
		return cmdRun(args[1:], stderr)
	case "--check", "check":
		return cmdCheck(args[1:], stdout, stderr)
	case "enrol", "enroll":
		return cmdEnrol(args[1:], stdout, stderr)
	case "fix-acls":
		return cmdFixACLs(args[1:], stdout, stderr)
	case "update-units":
		return cmdUpdateUnits(args[1:], stdout, stderr)
	case "apply-writebacks":
		return cmdApplyWritebacks(args[1:], stdout, stderr)
	case "export-zones":
		return cmdExportZones(args[1:], stdout, stderr)
	case "export-accounts":
		return cmdExportAccounts(args[1:], stdout, stderr)
	case "export-owners":
		return cmdExportOwners(args[1:], stdout, stderr)
	case "prepare-state":
		return cmdPrepareState(args[1:], stdout, stderr)
	case "read-zone":
		return cmdReadZone(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, version.Version)
		return 0
	case "help", "--help", "-h":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}
