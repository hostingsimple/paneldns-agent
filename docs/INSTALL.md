# Installing paneldns-agent

The agent is published as signed `.deb` and `.rpm` packages at `https://packages.paneldns.com`
(spec 7.1, 7.12). `apt` and `dnf` check every package and the repository metadata against the
signing keys, and refuse anything unsigned, tampered with or stale.

Two signing keys (docs/DECISIONS.md D-40, D-49):

| Key | Signs | Fingerprint |
|---|---|---|
| `gpg.key` (Ed25519) | `.deb` packages, the APT metadata and `SHA256SUMS` | `AAE3 B3B1 258C AAB0 ED1A  E1C3 697D 46A6 32CB 9283` |
| `gpg-rsa.key` (RSA 4096) | `.rpm` packages (from 0.1.9) and the YUM metadata (alone since D-49) | `727B 68E4 EF86 2694 0BD8  FEE1 802A 6630 0367 7AAB` |

The `.rpm` packages are signed with an RSA key because RHEL 8's rpm can't read Ed25519 keys or
signatures. Check a key before trusting it:

```sh
curl -fsSL https://packages.paneldns.com/gpg.key | gpg --show-keys
curl -fsSL https://packages.paneldns.com/gpg-rsa.key | gpg --show-keys
```

## Debian, Ubuntu

```sh
curl -fsSL https://packages.paneldns.com/gpg.key | sudo gpg --dearmor -o /usr/share/keyrings/paneldns.gpg
echo "deb [signed-by=/usr/share/keyrings/paneldns.gpg] https://packages.paneldns.com/apt stable main" | sudo tee /etc/apt/sources.list.d/paneldns.list
sudo apt update && sudo apt install -y paneldns-agent
```

`unattended-upgrades` installs only from the distribution's own origins by default. To update the
agent automatically, add to `/etc/apt/apt.conf.d/51paneldns`:

```
Unattended-Upgrade::Origins-Pattern { "origin=PanelDNS,label=PanelDNS"; };
```

## RHEL, Rocky Linux, AlmaLinux 8, 9 and 10 (dnf)

From 0.1.9 (the first release whose `.rpm` packages are signed with the RSA key, D-40), the
same commands work on EL8 and EL9, and on EL10 once the YUM metadata carries the RSA signature
alone (D-49: EL10 refuses metadata signed by two keys, as it was before). The key is kept in a
local file, checked, and the `.repo`
names that file (D-42):

```sh
sudo curl -fsSLo /etc/pki/rpm-gpg/RPM-GPG-KEY-paneldns https://packages.paneldns.com/gpg-rsa.key
gpg --show-keys /etc/pki/rpm-gpg/RPM-GPG-KEY-paneldns   # one key, 727B 68E4 EF86 2694 0BD8  FEE1 802A 6630 0367 7AAB
sudo rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-paneldns
sudo tee /etc/yum.repos.d/paneldns.repo >/dev/null <<'REPO'
[paneldns]
name=PanelDNS agent
baseurl=https://packages.paneldns.com/rpm/$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-paneldns
metadata_expire=1d
REPO
sudo dnf install -y paneldns-agent
```

`packaging/install.sh` does the same, and refuses a key file that holds anything but the one key
with that fingerprint. The `.repo` is the same as `https://packages.paneldns.com/rpm/paneldns.repo`
(which adds only comments); writing it yourself means its `gpgcheck`, `baseurl` and `gpgkey` are
yours, not whatever the server sends. It sets `gpgcheck=1`, `repo_gpgcheck=1` and
`metadata_expire=1d`, and its `gpgkey=` names the RSA key only, by path: EL8's rpm can't import the
Ed25519 key, and dnf stops the whole install when any key it imports from `gpgkey=` fails. A key
URL in `gpgkey=` would let whoever serves it add a key later (dnf imports `gpgkey=` keys by itself
with `-y` and `dnf-automatic`). Import `gpg-rsa.key`, not `gpg.key`: on EL8
`rpm --import .../gpg.key` fails ("key 1 import failed"), so a command chained after it with
`&&` never runs. With `dnf-automatic` (`upgrade_type = default`) updates arrive automatically.

**A server that added the repository before 0.1.11** has `gpgkey=https://packages.paneldns.com/...`
in `/etc/yum.repos.d/paneldns.repo`. It keeps working; to have the key pinned locally, run the
first four commands above once (the `tee` replaces the file).

Versions before 0.1.9 are signed with the Ed25519 key only: EL9 installs one with
`sudo rpm --import https://packages.paneldns.com/gpg.key` in place of the `rpm --import` line, and
EL8 can't install them from the repository. Don't work around this with `gpgcheck=0`.

**A server that added the repository before D-40** (EL9; its `/etc/yum.repos.d/paneldns.repo`
names `gpg.key`) can no longer verify the metadata: since D-49 it carries only the RSA signature,
and dnf stops with a signature error on the next refresh. Run the first four commands above once
on each such server: they put the RSA key in place and replace the `.repo`.

Versions published before D-40 stay signed with the Ed25519 key, so `dnf downgrade` to one of
them needs `gpg.key` imported as well on EL9, and isn't possible on EL8.

### RHEL, Rocky Linux, AlmaLinux 8

The package installs and runs on EL8 (systemd 239, D-38), and installs from the repository from
0.1.9 (above). One thing to change on the server:

- **The network deny list needs cgroup v2.** RHEL 8 boots with cgroup v1, where systemd silently
  skips the unit's `IPAddressDeny=`. The agent refuses those addresses itself (loopback and rndc,
  link-local and cloud metadata, private ranges; D-39), so its own connections stay within the
  unit's rules, but nothing in the kernel enforces them. `paneldns-agent --check` warns about
  this. To have the kernel enforce the list too, switch to cgroup v2 and reboot:

  ```sh
  sudo grubby --update-kernel=ALL --args=systemd.unified_cgroup_hierarchy=1
  ```

systemd 239 also ignores `ProtectHostname=`, `ProtectKernelLogs=`, `ProtectClock=`,
`ProtectProc=` and `ProcSubset=`, which have no EL8 equivalent; the empty capability set and the
system call filter still apply.

### RHEL and CentOS 7: not supported

The rpm requires systemd 239 or later and refuses to install on EL7 (systemd 219): that systemd
ignores most of the unit's sandbox, including `ProtectSystem=strict` and the network deny list,
which has no equivalent there, and the agent can't start under its system call filter. EL7's rpm
and GnuPG can't read the Ed25519 key either.

## Enrol

```sh
sudo paneldns-agent enrol --url https://app.paneldns.example --code - <<< '<code from the dashboard>'
```

`--code -` reads the code from standard input. A code written as `--code <code>` also works, but
while enrol runs every user of the server can read it in the process list (`ps`), and someone
who sends it to PanelDNS first enrols a key of their own; enrol warns when it gets the code that
way. `PANELDNS_ENROL_CODE` works too, but not through `sudo VAR=value`, which puts it back on a
command line.

Before enrolling, `sudo paneldns-agent --check` shows what enrol would do on this server: the
panel it detects and the values it would write to `/etc/paneldns-agent.conf` (`ZONE_SOURCE`,
`ZONES_FILE`, `CHROOT`, `OWNERS_FILE`, the PowerDNS API address), and it checks those rather than
the shipped template's: named.conf read as root (the number of zones in the view the agent would
sync), the owner file, the agent's sandbox and address guard. The read ACLs, the zone list helper
and the unit drop-ins are set up by enrol and checked by `--check` after it.

[`packaging/install.sh`](../packaging/install.sh) runs the same commands, refuses a key with a
different fingerprint, and can enrol in one go. Download it, read it, then run it as root; never
pipe it into a shell.

## PowerDNS servers (CyberPanel)

On a server whose DNS is PowerDNS without a BIND backend (CyberPanel, or PowerDNS with a database
backend), the agent lists and reads zones through PowerDNS's HTTP API on the loopback address.
PowerDNS ships with the API off, and so does CyberPanel. Before enrol, add these lines to
`pdns.conf` (`/etc/pdns/pdns.conf` on CyberPanel) and restart PowerDNS:

```
api=yes
api-key=<a long random key>
webserver-address=127.0.0.1
webserver-port=8081
webserver-allow-from=127.0.0.1,::1
```

Enrol copies the key into the agent's state directory (readable only by the agent). If the API
refuses a zone (CyberPanel stores TXT records without quotes, which PowerDNS 5's API rejects with
HTTP 500), the agent reads that zone by AXFR from `127.0.0.1` instead. PowerDNS allows AXFR from
loopback by default; keep `allow-axfr-ips` including `127.0.0.1` if you change it, and keep `dig`
installed (`bind-utils` or `dnsutils`).

CyberPanel changes records without changing the zone's serial, so the agent reads every zone
again every `PDNS_REREAD` seconds (default 180) as well as on a serial change (docs/DECISIONS.md
D-46); nothing is sent when nothing changed.

**Owners on CyberPanel** (D-47). CyberPanel keeps no owner file. Enrol sets
`OWNERS_FILE=/var/lib/paneldns-agent/owners/domainowners`, runs the root helper
`paneldns-agent export-owners` once and enables `paneldns-agent-owners.timer`, which runs it every
five minutes. The helper asks CyberPanel's database, read-only, which account owns each zone,
website and child domain, with the `mysql` client and root's own option file `/root/.my.cnf`
(CyberPanel's installer writes it; the helper never sees a password), and writes only
"domain: user" lines, which the agent reads. Check it with
`sudo systemctl start paneldns-agent-owners.service` and
`sudo cat /var/lib/paneldns-agent/owners/domainowners`. A server enrolled with an earlier version:

```sh
sudo paneldns-agent export-owners
sudo sed -i 's#^OWNERS_FILE=.*#OWNERS_FILE=/var/lib/paneldns-agent/owners/domainowners#' /etc/paneldns-agent.conf
sudo systemctl enable --now paneldns-agent-owners.timer
sudo systemctl restart paneldns-agent
```

## Plesk servers

Plesk runs named chrooted in `/var/named/run-root` (`/etc/named.conf` is a link into it) and
writes its rndc key into named.conf itself. That needs nothing from you: the agent never reads
named.conf (docs/DECISIONS.md D-45, below), so enrol takes Plesk's stock named.conf as it is and
only notes the key. Plesk's named.conf is mode 0644, so every local user of the server can read
that key anyway; the agent's unit makes the file inaccessible to the agent all the same, and enrol
warns about the mode. Up to 0.1.13 enrol refused such a named.conf until the key was moved into a
file of its own; a server set up that way keeps working, and the move can stay or be undone.

Plesk has no owner file, so zones are sent without an owner; portal edits are answered
`unsupported`, and `export-accounts` reads no account emails there.

## ISPConfig servers

Measured on ISPConfig 3.3 (Debian 12, BIND 9.18). Nothing to configure: enrol detects
`/etc/bind/named.conf`.

- ISPConfig declares its zones in `/etc/bind/named.conf.local` and writes each zone to
  `/etc/bind/pri.<zone>` (mode `0640 root:bind`; the agent reads it through its ACL).
- A change made in the panel reaches the zone file only when ISPConfig's server cron runs, once a
  minute, so it reaches PanelDNS up to a minute plus `INTERVAL` after it was made.
- ISPConfig rewrites `named.conf.local` in place (it truncates the file and writes it again) on
  every DNS change. The zone list helper reads named.conf and its includes only when they have
  held still for the settle window (`ZONE_SETTLE`, at least 1 s) and didn't change while they were
  read, and keeps the list it wrote last if they never do; the agent reports a zone deleted only
  when two listings at least 10 s apart both lack it (docs/DECISIONS.md D-48).
- ISPConfig refuses a `"` in a TXT record, and writes a `\` into the zone file as it was typed,
  without escaping it. BIND then reads it as an escape (`\` and three digits is a character code,
  `\` and any other character is that character), and the agent sends what BIND reads, which can
  differ from what was typed in the panel.
- No owner file, so zones are sent without an owner; portal edits are answered `unsupported`.

## Virtualmin servers

Measured on Virtualmin (Debian 12, BIND 9.18). Nothing to configure: enrol detects
`/etc/bind/named.conf`.

- Virtualmin declares its zones in `/etc/bind/named.conf.local` and writes each zone to
  `/var/lib/bind/<zone>.hosts`.
- Each edit writes the zone file to a temporary file and renames it into place, twice, about
  20 ms apart. The agent reads a zone only once its files have held still for `ZONE_SETTLE`
  seconds (default 3) and didn't change while it read them (D-46), so it never takes the first of
  the two.
- Virtualmin doesn't escape a `"` inside a TXT value: the value is split there, and BIND serves it
  as several strings. The agent sends the record as BIND reads it, so PanelDNS shows the several
  strings.
- No owner file, so zones are sent without an owner; portal edits are answered `unsupported`.

## The zone list helper

The agent runs as the unprivileged `paneldns-agent` user and never reads named.conf or its
includes, which may hold keys (an rndc key, TSIG keys). Root does: `paneldns-agent-zones.service`
runs `paneldns-agent export-zones`, which parses named.conf (and its includes, inside named's
chroot, in the view the agent syncs) and writes the zone list the agent reads to
`/var/lib/paneldns-agent/zonelist/zones.json`: per primary zone its name, zone file, journal and
the options that change how `named-compilezone` reads it, plus named's directory and pid file.
Never a key, a secret, the `controls` block or any other statement. The directory is
`root:paneldns-agent` 0750 and the file 0640: root writes it, the agent user reads it and can't
change it. The agent still reads the zone files themselves, through the ACLs below.

`paneldns-agent-zones.path` starts the helper when a file in the directory of named.conf or of
one of its includes changes (as named names it and, for a link such as Plesk's
`/etc/named.conf`, where it leads), or when `/etc/paneldns-agent.conf` does;
`paneldns-agent-zones.timer` runs it every ten minutes as well. Enrol writes the list, writes the
watched directories to `/etc/systemd/system/paneldns-agent-zones.path.d/watch.conf` and enables
both units. Check it:

```sh
systemctl status paneldns-agent-zones.path paneldns-agent-zones.timer
journalctl -u paneldns-agent-zones.service -n 20
sudo paneldns-agent export-zones   # by hand: writes the list and the watch list now
```

The helper uses a read of named.conf and its includes only when every file held still for the
settle window (`ZONE_SETTLE`, at least 1 s) and none changed while it was read (size, times,
inode; an include that appears or goes away counts). Otherwise it reads again a moment later, and
after 30 s of a named.conf that keeps changing it keeps the zone list it wrote last and logs a
warning: a panel that rewrites named.conf in place (ISPConfig) could otherwise be read in the
moment the file is empty. The agent, for its part, reports a zone deleted only when two listings
at least 10 s apart both lack it (docs/DECISIONS.md D-48).

A named.conf root can't parse stops the agent's scans with that error, as before, until it is
fixed. When an include moves to a new directory, the service's log says its watch list is out of
date; `sudo paneldns-agent export-zones` rewrites it (the timer keeps the list current meanwhile).
With `--no-start`, enrol writes the list but doesn't enable the units; enable them with
`systemctl enable --now paneldns-agent-zones.path paneldns-agent-zones.timer`.

**Upgrading from 0.1.13 or earlier.** The package does it on an enrolled server: it writes the
zone list before restarting the agent, takes away the read ACL entries older versions gave the
agent on named.conf and its includes (it adds nothing, also on a server enrolled with `--no-acl`),
rewrites the drop-ins, and enables the zone list helper where the agent reads one (a BIND server
whose agent is enabled). No re-enrolment.

## The ACL watcher

The agent runs as the unprivileged `paneldns-agent` user and reads zone files through the POSIX
ACLs enrol grants. Panels don't always keep them: cPanel creates every new zone file with mode
0600, which sets the file's ACL mask to `---` and so cancels the read entry the file inherits
from its directory (`getfacl` shows `user:paneldns-agent:r--  #effective:---`), and a file the
panel replaces with a new one loses its ACL altogether.

Enrol therefore also enables `paneldns-agent-acl.path`. It watches the zone directories and the
directories of named.conf, its includes and the owner file, and on any change starts
`paneldns-agent-acl.service`, which runs `paneldns-agent fix-acls` as root. That re-grants only
the agent's read access where it is missing (the agent's entry plus the read bit of the mask)
on the files and directories enrol planned; it never grants anything on named.conf, its includes
or key files, and never lowers a mask, so a group's write access stays. The one thing it removes
is the agent's own entry: from named.conf, its includes and key files, and the inheritable
(default) entry from a zone directory that also holds named's configuration or keys, such as
Debian's `/etc/bind`. Such directories never get a default
ACL, so a key file created there later is not readable by the agent; new zone files there wait
for the watcher's next run. Its log is one line per run.

Check it:

```sh
systemctl status paneldns-agent-acl.path
journalctl -u paneldns-agent-acl.service -n 20
paneldns-agent --check     # reports the watcher, and zone files the agent can't read
```

The watched directories differ per server. Enrol writes them to
`/etc/systemd/system/paneldns-agent-acl.path.d/watch.conf`, and the paths the service may change
to `/etc/systemd/system/paneldns-agent-acl.service.d/watch.conf`. When the panel adds a zone in a
new directory (HestiaCP, for a new hosting user), `--check` and the service's log say the watch
list is out of date; run `sudo paneldns-agent fix-acls` once by hand to fix the ACLs, rewrite
both drop-ins and restart the watcher. `sudo paneldns-agent fix-acls` is also the manual fix
whenever `--check` reports unreadable zone files.

The agent's own unit denies loopback, link-local, multicast and the private and shared address
ranges, and hides `/home`. Enrol writes what this server needs back into
`/etc/systemd/system/paneldns-agent.service.d/`: `10-paneldns-network.conf` allows the PowerDNS
API, the resolvers in `/etc/resolv.conf` and PanelDNS's own address when they fall in a denied
range, `20-paneldns-home.conf` makes home directories read-only instead of hidden when zone
data lives there (HestiaCP), and `30-paneldns-named-keys.conf` makes named.conf and any include
that holds a key inaccessible to the agent (D-45), which matters where their mode lets every local
user read them (Plesk). Package upgrades rewrite them (`paneldns-agent update-units`) before
restarting the agent. If the server's resolver changes later (a new DHCP lease on a LAN), the
agent can't resolve PanelDNS and `--check` says the drop-ins are out of date; run
`sudo paneldns-agent update-units && sudo systemctl restart paneldns-agent` (`fix-acls` run by
hand rewrites them too).

The agent applies the same rule itself (D-39): it reads `IPAddressAllow=` from the unit and its
drop-ins when it starts, as systemd does, and refuses any other connection into a denied range,
also on hosts where systemd's filter doesn't apply (cgroup v1). An address you need to add
yourself goes in a drop-in of your own, for example
`/etc/systemd/system/paneldns-agent.service.d/30-local.conf` with `[Service]` and
`IPAddressAllow=10.1.2.3`; enrol and `update-units` leave it alone. Restart the agent after
changing it. `--check` lists what the guard allows and from which files.

**Through a proxy.** To reach PanelDNS through an HTTPS proxy, set it for the service in a drop-in
(`[Service]`, `Environment=HTTPS_PROXY=http://proxy.example.net:3128`, and `NO_PROXY=` if needed).
The agent checks the address of the proxy, the one it connects to: a proxy on a private or loopback
address needs an `IPAddressAllow=` for that address as above. The proxy resolves PanelDNS's name
itself; TLS runs end to end and the certificate is still verified. The PowerDNS API is never
reached through a proxy.

With `--no-acl` or `--no-start`, enrol writes the drop-ins but doesn't enable the watcher; enable
it with `systemctl enable --now paneldns-agent-acl.path`. If a burst of changes ever trips its
trigger limit, `systemctl status` shows it failed; `systemctl restart paneldns-agent-acl.path`
starts it again.

## Portal edits and account emails (optional)

Both are off unless you turn them on here; PanelDNS can't turn them on (docs/DECISIONS.md D-36,
D-37). The PanelDNS setup must also allow them (Panel Sync, the setup, Owners, Client access).

**Account emails** (cPanel, DirectAdmin): fill in a client's address when the host creates a
PanelDNS client for a panel account.

```sh
sudo sed -i 's/^ACCOUNT_EMAILS=.*/ACCOUNT_EMAILS=yes/' /etc/paneldns-agent.conf
sudo systemctl enable --now paneldns-agent-accounts.timer
sudo systemctl restart paneldns-agent
```

The timer runs `paneldns-agent export-accounts` as root hourly; it reads only each account's
contact address and writes `/var/lib/paneldns-agent/accounts/account-emails.json`. That
directory is the helper's own: `root:paneldns-agent` 0750, the file 0640, so the agent user can
read the export but not change it, and the helper needs no capability to override file
permissions (docs/DECISIONS.md D-41). The package makes the directory; systemd puts its owner and
mode right before each run. Check that it worked with
`sudo systemctl start paneldns-agent-accounts.service` and
`sudo ls -l /var/lib/paneldns-agent/accounts/`.

**Upgrading from 0.1.9.** In 0.1.9 the helper tried to write the export to
`/var/lib/paneldns-agent/account-emails.json` and failed with a permission error, so
`ACCOUNT_EMAILS=yes` never sent anything. The 0.1.10 package removes a file left at that path (by
`export-accounts` run by hand as root); the agent no longer reads it, and the timer writes the new
one within the hour. Nothing else to do. On a tarball install, make the directory yourself
(`sudo paneldns-agent prepare-state`, which also replaces anything else at that name; the helper's
unit no longer makes it, D-42) and remove the old file.

**Portal edits** (cPanel and CyberPanel; other panels and PowerDNS without a panel answer
"unsupported"): a client's edit in the
PanelDNS portal is made in the panel by this agent, then synced as usual. Only A, AAAA, CNAME, MX,
TXT, SRV and CAA records; never SOA or NS; never over a change made in the panel since.

```sh
sudo sed -i 's/^WRITEBACK=.*/WRITEBACK=yes/' /etc/paneldns-agent.conf
sudo systemctl enable --now paneldns-agent-writeback.path   # whmapi1 / CyberPanel's CLI run as root
sudo systemctl restart paneldns-agent
```

On cPanel the helper reads the zone with the agent user's access (docs/DECISIONS.md D-44), and
cPanel writes a zone file anew, without the agent's ACL, on every edit, so the ACL watcher must be
on (`systemctl is-enabled paneldns-agent-acl.path`; enrol turns it on). On CyberPanel the root
helper makes the edit with CyberPanel's own CLI (`cyberpanel createDNSRecord`, `deleteDNSRecord`),
so the record is CyberPanel's, in its DNS editor like one made there; the owner is checked against
the owner helper's export (above), so `paneldns-agent-owners.timer` must be on. CyberPanel keeps
one A, AAAA, CNAME, SRV or CAA record per name: a second one is refused. TXT records the portal
makes are stored in quotes (`"v=spf1 -all"`), the form PowerDNS reads exactly; CyberPanel's
editor shows the quotes. A value over 1,000 characters is refused (CyberPanel's limit). Edits made
this way aren't sent to Cloudflare by CyberPanel's Cloudflare sync, if you use it. Each edit is
logged (`journalctl -u paneldns-agent` and `-u paneldns-agent-writeback`). To stop: set the line back to `no`, disable the units, restart the agent.

## Withdrawn versions

0.1.9 and 0.1.10 are withdrawn: they are no longer in the APT and YUM repositories (D-43).
Upgrade to 0.1.11 or later (`sudo apt update && sudo apt install paneldns-agent`, or
`sudo dnf upgrade paneldns-agent`). A server still on one of them keeps running it until
upgraded; `apt` and `dnf` offer 0.1.11 as the update. Their GitHub releases stay, marked
withdrawn.

## Other systems

Each GitHub release carries `paneldns-agent_<version>_linux_<arch>.tar.gz` (binary, unit files,
sample config), `SHA256SUMS` and `SHA256SUMS.asc`:

```sh
gpg --verify SHA256SUMS.asc SHA256SUMS && sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify paneldns-agent_<version>_linux_amd64.tar.gz --repo hostingsimple/paneldns-agent
```

## Verify a build yourself

Check out the release tag and build with the release flags; the binary inside the package must
match byte for byte:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
  -ldflags "-s -w -buildid= -X github.com/hostingsimple/paneldns-agent/internal/version.Version=<version>" \
  -o paneldns-agent ./cmd/paneldns-agent
```

## Downgrade in an emergency

`apt install paneldns-agent=<version>` or `dnf downgrade paneldns-agent`. Normally a bad release
is fixed by a newer version (spec 7.12). Up to 0.1.13 the agent read named.conf itself through a
read ACL: after downgrading to one of those versions, run `sudo paneldns-agent fix-acls` to give it
that access again, and disable the zone list helper
(`systemctl disable --now paneldns-agent-zones.path paneldns-agent-zones.timer`). Those versions
also refuse a named.conf with a key in it (Plesk's stock one).

## Remove

`apt remove paneldns-agent` / `dnf remove paneldns-agent` stops the service, the ACL watcher and
the zone list helper and removes the drop-ins enrol wrote for them; the ACLs already granted stay. The package tells PanelDNS
nothing, so decommission the server in the dashboard as well.
