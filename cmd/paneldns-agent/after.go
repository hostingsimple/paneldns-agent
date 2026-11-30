package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/hostingsimple/paneldns-agent/internal/config"
	"github.com/hostingsimple/paneldns-agent/internal/enrol"
	"github.com/hostingsimple/paneldns-agent/internal/host"
)

// DropInPath is the unit drop-in enrol writes when the agent needs an
// address in a range the unit denies (spec 7.9: IPAddressAllow= for the
// PowerDNS API, plus resolvers; docs/DECISIONS.md D-21).
const DropInPath = "/etc/systemd/system/paneldns-agent.service.d/10-paneldns-network.conf"

type afterOptions struct {
	configPath string
	stateDir   string
	noACL      bool
	noStart    bool
	out        io.Writer
}

// afterEnrol runs spec 7.1 steps 3 and 4 after a successful enrolment:
// read ACLs for the agent user, the network drop-in, --check as the agent
// user, and enabling the unit.
func afterEnrol(o afterOptions) func(context.Context, config.Config, enrol.Detected) error {
	return func(ctx context.Context, cfg config.Config, d enrol.Detected) error {
		plan, err := enrol.PlanACLs(cfg)
		if err != nil {
			return fmt.Errorf("working out read access: %w", err)
		}
		for _, w := range plan.Warnings {
			fmt.Fprintln(o.out, "warning:", w)
		}
		for _, s := range plan.Skipped {
			fmt.Fprintf(o.out, "Not readable by the agent (named's configuration; root gives it the zone list): %s\n", s)
		}
		if o.noACL {
			fmt.Fprintln(o.out, "--no-acl: run these yourself:")
			for _, c := range plan.Commands() {
				fmt.Fprintln(o.out, "  "+shellJoin(c))
			}
		} else if err := enrol.ApplyACLs(plan, nil); err != nil {
			return err
		} else {
			fmt.Fprintf(o.out, "Read ACLs set for %s: %d files, %d zone directories, %d parent directories\n",
				enrol.User, len(plan.Read), len(plan.Dirs), len(plan.Traverse))
			// The pass the watcher runs: masks that hide the agent's entry
			// (a 0600 file with an inherited ACL) are raised now too.
			if runtime.GOOS == "linux" {
				if uid, err := lookupAgentUID(); err != nil {
					fmt.Fprintln(o.out, "warning:", err)
				} else if code := runFixACLs(cfg, uid, fixOptions{noWatch: true, out: o.out,
					plan: func(config.Config) (*enrol.ACLPlan, error) { return plan, nil }}); code != 0 {
					return errors.New("fix-acls failed; see the errors above")
				}
			}
		}

		// The agent unit's drop-ins: the addresses in denied ranges it needs,
		// and home directories readable when zone data lives there.
		if _, err := syncAgentUnits(agentDropIns(networkAllow(cfg), planHome(plan), plan.Inaccessible), o.out); err != nil {
			return err
		}
		// The zone list (D-45): the agent never reads named.conf, so root
		// writes the list now, before the self-check reads it, and the
		// helper's path unit watches named.conf's directories from here on.
		bind := cfg.ZoneSource == config.SourceBIND
		if bind {
			_, gid, err := lookupAgentIDs()
			if err != nil {
				return err
			}
			if code := runExportZones(cfg, o.stateDir, gid, exportOptions{noReload: true, out: o.out}); code != 0 {
				return errors.New("writing the zone list failed; see the error above")
			}
		}
		// CyberPanel keeps no owner file: root writes one from its database
		// (D-47) before the self-check reads it. Not fatal: zones are synced
		// without owners until the timer's next run succeeds.
		cyberPanel := panelName() == host.PanelCyberPanel
		if cyberPanel && runExportOwners(o.stateDir, o.out, o.out) != 0 {
			fmt.Fprintln(o.out, "warning: CyberPanel's domain owners could not be read; zones are sent without an owner until paneldns-agent-owners.timer succeeds")
		}
		// The root ACL watcher's drop-ins: written even with --no-acl or
		// --no-start, so enabling it later needs only systemctl.
		watch := enrol.PlanWatch(plan)
		for _, r := range watch.Rejected {
			fmt.Fprintf(o.out, "warning: %s is not watched for ACL resets (characters a unit file can't hold)\n", r)
		}
		if _, err := syncWatchUnits(watch, o.out, false); err != nil {
			return err
		}
		if runtime.GOOS != "linux" {
			return nil
		}
		systemctl(o.out, "daemon-reload")
		// A PowerDNS API source has no zone files: nothing to watch, and no
		// advice to enable the watcher.
		if len(watch.Watch) > 0 {
			if o.noACL || o.noStart {
				fmt.Fprintf(o.out, "--no-acl/--no-start: the ACL watcher is not enabled; enable it with: systemctl enable --now %s\n", enrol.ACLPathUnit)
			} else if err := systemctl(o.out, "enable", enrol.ACLPathUnit); err != nil {
				fmt.Fprintln(o.out, "warning:", err)
			} else if err := systemctl(o.out, "restart", enrol.ACLPathUnit); err != nil {
				fmt.Fprintln(o.out, "warning:", err)
			} else {
				fmt.Fprintf(o.out, "ACL watcher %s enabled: it restores the agent's read access when the panel writes zone files\n", enrol.ACLPathUnit)
			}
		}
		if cyberPanel && o.noStart {
			fmt.Fprintf(o.out, "--no-start: the owner helper is not enabled; enable it with: systemctl enable --now %s\n", ownersTimerUnit)
		} else if cyberPanel {
			if err := systemctl(o.out, "enable", "--now", ownersTimerUnit); err != nil {
				fmt.Fprintln(o.out, "warning:", err)
			} else {
				fmt.Fprintf(o.out, "Owner helper %s enabled: root re-reads CyberPanel's domain owners every five minutes\n", ownersTimerUnit)
			}
		}
		if bind && o.noStart {
			fmt.Fprintf(o.out, "--no-start: the zone list helper is not enabled; enable it with: systemctl enable --now %s %s\n", enrol.ZonesPathUnit, enrol.ZonesTimerUnit)
		} else if bind {
			if err := systemctl(o.out, "enable", enrol.ZonesPathUnit, enrol.ZonesTimerUnit); err != nil {
				return err
			}
			if err := systemctl(o.out, "restart", enrol.ZonesPathUnit, enrol.ZonesTimerUnit); err != nil {
				return err
			}
			fmt.Fprintf(o.out, "Zone list helper %s and %s enabled: root re-reads named.conf when it changes, and the agent reads only the list\n", enrol.ZonesPathUnit, enrol.ZonesTimerUnit)
		}

		fmt.Fprintln(o.out, "\nRunning paneldns-agent --check as", enrol.User, "in the service's sandbox ...")
		self, err := os.Executable()
		if err != nil {
			return err
		}
		out, err := runAsAgent(self, "--check", "--config", o.configPath, "--state-dir", o.stateDir)
		newTermSafe(o.out).Write(out) // a child of the agent's uid: termSafe
		if err != nil {
			return errors.New("the self-check failed; fix the problems above, then run: systemctl enable --now paneldns-agent")
		}
		if o.noStart {
			fmt.Fprintln(o.out, "--no-start: start the agent with: systemctl enable --now paneldns-agent")
			return nil
		}
		if err := systemctl(o.out, "enable", "paneldns-agent"); err != nil {
			return err
		}
		if err := systemctl(o.out, "restart", "paneldns-agent"); err != nil {
			return err
		}
		fmt.Fprintln(o.out, "paneldns-agent is enabled and running. Follow it with: journalctl -u paneldns-agent -f")
		return nil
	}
}

func systemctl(out io.Writer, args ...string) error {
	b, err := runSystemctl(args...)
	if err != nil {
		out.Write(b)
		return fmt.Errorf("systemctl %s: %w", strings.Join(args, " "), err)
	}
	return nil
}
