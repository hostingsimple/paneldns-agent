# Installing paneldns-agent

The agent is published as signed `.deb` and `.rpm` packages at `https://packages.paneldns.com`
(spec 7.1, 7.12). `apt` and `dnf` check every package and the repository metadata against the
signing key, and refuse anything unsigned, tampered with or stale.

**Signing key fingerprint:** `AAE3 B3B1 258C AAB0 ED1A  E1C3 697D 46A6 32CB 9283`

Check it before trusting the key:

```sh
curl -fsSL https://packages.paneldns.com/gpg.key | gpg --show-keys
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

## RHEL, Rocky, Alma 9 (dnf)

```sh
sudo rpm --import https://packages.paneldns.com/gpg.key
sudo curl -fsSLo /etc/yum.repos.d/paneldns.repo https://packages.paneldns.com/rpm/paneldns.repo
sudo dnf install -y paneldns-agent
```

The `.repo` file sets `gpgcheck=1`, `repo_gpgcheck=1` and `metadata_expire=1d`. With
`dnf-automatic` (`upgrade_type = default`) updates arrive automatically.

### RHEL, Rocky, Alma 8

The package installs and runs on EL8 (systemd 239), but two things stand in the way
(docs/DECISIONS.md D-38):

- **The repository doesn't work there yet.** EL8's rpm (4.14) can't read the Ed25519 signing key:
  `rpm --import` fails with "key 1 import failed", and `dnf install` then refuses the signed
  packages. Don't work around this with `gpgcheck=0`. EL8 is installable from the repository once
  the packages are also signed with a key EL8's rpm can read.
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
and GnuPG can't read the signing key either.

## Enrol

```sh
sudo paneldns-agent enrol --url https://app.paneldns.example --code - <<< '<code from the dashboard>'
```

`--code -` reads the code from standard input. A code written as `--code <code>` also works, but
while enrol runs every user of the server can read it in the process list (`ps`), and someone
who sends it to PanelDNS first enrols a key of their own; enrol warns when it gets the code that
way. `PANELDNS_ENROL_CODE` works too, but not through `sudo VAR=value`, which puts it back on a
command line.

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
on the files and directories enrol planned; it never grants anything on key files and never
lowers a mask, so a group's write access stays. The one thing it removes is the agent's own
entry: from key files, and the inheritable (default) entry from a zone directory that also holds
named's configuration or keys, such as Debian's `/etc/bind`. Such directories never get a default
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
range, and `20-paneldns-home.conf` makes home directories read-only instead of hidden when zone
data lives there (HestiaCP). Package upgrades rewrite both (`paneldns-agent update-units`) before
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
is fixed by a newer version (spec 7.12).

## Remove

`apt remove paneldns-agent` / `dnf remove paneldns-agent` stops the service and the ACL watcher
and removes the drop-ins enrol wrote for both; the ACLs already granted stay. The package tells PanelDNS
nothing, so decommission the server in the dashboard as well.
