# Changelog

All notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.1.0] - 2026-12-12

### Security

- **Built with Go 1.27.5** for GO-2026-7052, a flaw in Go's HTTP/2 client
  (`net/http/internal/http2`), found in 1.27.4 and reachable from the agent's PowerDNS API
  calls. Every earlier release was built with an affected Go; update to this one.

### Added

- **Hybrid post-quantum request signatures** (D-50). Every signed request now carries, besides the
  Ed25519 signature, an ML-DSA-65 signature (FIPS 204, Go's `crypto/mldsa`, pure mode, empty
  context, hedged) of the same signing string, in `X-PanelDNS-Signature-MLDSA`. The key is
  `/var/lib/paneldns-agent/agent-mldsa.key` (0600, PKCS #8 seed form). `enrol` makes both keys and
  sends both public keys. A server enrolled with an earlier agent needs nothing: the service makes
  the key at its first start after the update (never when run as root, which would leave a file the
  service can't read) and registers it with the new `POST /mldsa-key` after a heartbeat that says
  PanelDNS holds none, signing that request with the new key as proof of possession. A rotation of a
  hybrid server replaces both keys, with the same lost-answer recovery as before (D-19).
  `--check` signs its heartbeat with both keys and checks the key file's mode. PanelDNS without
  hybrid signatures ignores the new header and fields, so this works against any PanelDNS.
- `testdata/signing/mldsa65-request-signing.json`: the shared hybrid vector (testdata/README.md).

## [1.0.1] - 2026-12-04

From a test on a full cPanel & WHM server (cPanel 138, AlmaLinux 10.3) on 2026-12-03 (D-49).

### Fixed

- **The YUM repository installs on EL10 (RHEL, AlmaLinux and Rocky Linux 10).** `repomd.xml.asc`
  carried two signature packets, RSA and Ed25519 (D-40). EL10's librepo checks it with rpm's
  Sequoia OpenPGP code, which refuses a second packet ("Expected a bare OpenPGP signature, but it's
  followed by a Signature Packet"), so `dnf install paneldns-agent` failed before it reached the
  package. The metadata is now signed with the RSA key only, and `publish.sh` refuses to publish
  metadata with more than one packet. The new metadata appears with the next release or re-sign
  run. **A server whose `/etc/yum.repos.d/paneldns.repo` was written before D-40** (`gpgkey=`
  naming `gpg.key`) must fetch the current `.repo` and the RSA key once (docs/INSTALL.md); its
  metadata check fails until then.
- **`enrol` no longer reports a failed self-check on a fresh install.** enrol's `fix-acls` changes
  every zone file's ctime a second before its self-check, and the check reported each sampled zone
  as failed because it was "changed less than 3s ago" (the settle window, D-46). The check now
  waits the window out once and reads those zones again; a zone still being written is a warning,
  since the service reads it on a later scan.
- **`--check` names PowerDNS as the DNS server on cPanel.** cPanel runs PowerDNS with its bind
  backend reading `/etc/named.conf`, with named stopped, and `--check` warned "DNS server unknown".
  The root zone-list helper now records whether pdns.conf's bind backend reads this named.conf
  (`powerdns_bind` in the zone list; only root can read pdns.conf), and the check then accepts an
  active `pdns.service` or `pdns-server.service`.

### Added

- CI installs, upgrades, removes and runs the services on AlmaLinux 10 and Rocky Linux 10, and
  installs from the signed test repository there with `repo_gpgcheck=1`. It also shows EL10
  refusing D-40's two-signature metadata (and EL8 and EL9 accepting it).

## [1.0.0] - 2026-12-01

The first stable release. It adds no new panel support over 0.1.14; it fixes what the ISPConfig and
Virtualmin lab retest found, and was checked again on both panels (4,000 zone-list exports during
live ISPConfig rewrites, none short).

From the ISPConfig and Virtualmin lab retest of 0.1.14 (ISPConfig 3.3 and Virtualmin on Debian
12, BIND 9.18).

### Fixed

- **The zone list is made only from a named.conf that held still (D-48).** ISPConfig rewrites
  `/etc/bind/named.conf.local`, where it declares its zones, in place (truncate, then write) on
  every DNS change. `export-zones` now stamps named.conf and every include (size, mtime, ctime,
  inode) before reading it and again after the parse, notes what each include pattern matched,
  and uses the read only when nothing changed and every file has been still for the settle window
  (`ZONE_SETTLE`, at least 1 s). Otherwise it reads again after a short wait; if named.conf keeps
  changing for 30 s it keeps the zone list it wrote last and logs a warning (with no list yet it
  writes nothing). A read in the truncated moment would have given a list without ISPConfig's
  zones. Not seen in 2,537 runs over 55 rewrites on the lab box, but not ruled out either.
- **A zone is reported deleted only when two listings agree (D-48).** A zone missing from one
  listing keeps its state (it stays in inventories and is neither pushed nor deleted), the next
  scan comes 10 s later rather than a whole `INTERVAL`, and only a listing at least 10 s after the
  first that still lacks it reports the deletion. A zone back in between is as if it had never
  gone.
- **`--check` before enrolment checks what enrol would set up.** Run as root on a server not yet
  enrolled, it runs enrol's own detection, shows the panel and the values enrol would write
  (`ZONE_SOURCE`, `ZONES_FILE`, `CHROOT`, `OWNERS_FILE`, the PowerDNS API address), reads the
  detected named.conf as root (the number of zones), and checks those values instead of the shipped
  template's. The template's `OWNERS_FILE=/etc/userdomains` (cPanel's) is no longer reported as
  failing on other panels, nor `ZONES_FILE=/etc/named.conf` on Debian; the ACL watcher, the zone
  list helper and the enrolment itself are not checked before enrol sets them up, and the hint for
  writing the zone list names the detected named.conf.
- `export-zones` run by hand before enrolment, with a `ZONES_FILE` that doesn't exist (the
  template's `/etc/named.conf` on Debian), also names the named.conf enrol detects (the zone list
  it writes still says named.conf can't be read, and the helper's unit doesn't run the detection).
- The lab harness (`-tags lab`) reads zones from the root helper's zone list, as the agent does,
  rather than parsing named.conf as the agent user (which worked only where named.conf is 0644),
  and its write-back test expects the documented answer on panels the agent doesn't write to
  (failed, `unsupported`).

### Documentation

- INSTALL.md: ISPConfig servers (zone files `/etc/bind/pri.<zone>`, changes applied by its
  once-a-minute cron, named.conf.local rewritten in place, `"` refused in TXT, `\` written
  unescaped) and Virtualmin servers (`/var/lib/bind/<zone>.hosts` declared in named.conf.local,
  each edit a temporary file renamed into place twice about 20 ms apart, `"` in TXT not escaped
  and so served as several strings); `--check` before enrolment.

## [0.1.14] - 2026-11-30

Measured on a Plesk lab server (Plesk Obsidian 18.0.82.5, Debian 12, BIND 9.18 chrooted in
`/var/named/run-root`).

### Security

- **The agent no longer reads named.conf (D-45).** Root does: a new root helper,
  `paneldns-agent export-zones`, parses named.conf and its includes (in named's chroot, in the
  view the agent syncs) and writes the zone list the agent reads,
  `/var/lib/paneldns-agent/zonelist/zones.json` (`root:paneldns-agent` 0750, the file 0640,
  written by descriptor as the account email export is, D-42): per primary zone its name, zone
  file, journal and reader options, plus named's directory and pid file. Never a key, a secret,
  `controls` or any other statement. `paneldns-agent-zones.path` starts it when named.conf, an
  include or the agent's config changes, `paneldns-agent-zones.timer` every ten minutes, and
  enrol once. Its unit has `CAP_DAC_READ_SEARCH` only, no network and no `AF_UNIX`, and may
  write only `zonelist/`. The agent still reads the zone files through their ACLs.
- **No read ACL on named.conf or its includes.** Enrol and the ACL watcher no longer grant the
  agent user anything there, and `fix-acls` removes the entry older versions granted. A zone
  whose file, or an `$INCLUDE` of it, is named.conf or an include is refused.
- **named's config files that hold a key are inaccessible to the agent's unit**
  (`30-paneldns-named-keys.conf`, `InaccessiblePaths=`), so a named.conf every local user can
  read (Plesk's, 0644) is still kept from the agent; the unit also makes the chrooted
  `rndc.conf` inaccessible.

### Changed

- **A key in named.conf no longer stops enrolment.** Enrol, the ACL plan and `--check` refused a
  `key` statement in named.conf or in an include with other configuration, because the agent read
  those files (D-22); it no longer does, so stock Plesk enrols without editing named.conf. Enrol
  notes the key, and the ACL plan warns when such a file is readable by every local user. A
  named.conf root can't parse still stops enrolment before PanelDNS is contacted.
- `--check` reports where the zones come from and whether the zone list helper's units run.
- `paneldns-agent prepare-state` also makes `zonelist/`; `fix-acls --strip-only` only takes the
  agent's entries away (the package's upgrade step); `read-zone` takes `--state-dir`.

### Upgrading

- On an enrolled server the package writes the zone list before restarting the agent, removes
  the agent's read entries from named.conf and its includes (`fix-acls --strip-only`, which adds
  nothing, also after `--no-acl`), rewrites the drop-ins, and enables
  `paneldns-agent-zones.path` and `.timer` where the agent reads a zone list (a BIND server whose
  agent is enabled). No re-enrolment. A server where 0.1.13's refusal had the key moved into a
  file of its own keeps working either way.
- CyberPanel servers enrolled with an earlier version get no owner export until it is turned on:
  `sudo paneldns-agent export-owners`, set
  `OWNERS_FILE=/var/lib/paneldns-agent/owners/domainowners`, `sudo systemctl enable --now
  paneldns-agent-owners.timer`, and restart the agent (INSTALL.md). The package makes
  `/var/lib/paneldns-agent/owners/` on every server.
- Downgrading to 0.1.13 or earlier: run `sudo paneldns-agent fix-acls` to give the agent its
  named.conf ACL back, and disable the zone list helper; those versions refuse a named.conf with
  a key in it.

### Fixed

- **A zone file being rewritten is never read half-written (D-46).** HestiaCP rewrites a zone file
  in place, truncating it and appending one record at a time (7.3 s for 23 records, measured);
  the agent read it as soon as its size and mtime changed, and 3 of 60 reads during an edit were
  accepted with only the SOA and one NS, which would have been pushed and served without the
  zone's other records. A BIND zone whose file, journal or `$INCLUDE` changed less than
  `ZONE_SETTLE` seconds ago (new key, default 3; mtime or ctime) is now read on a later scan, 10 s
  later rather than a whole interval, and a read during which any of them changed (size, mtime,
  ctime or inode) is discarded. Neither is reported or counted as a deletion; a zone whose files
  keep changing for 5 minutes is reported as a read error and keeps its last content. The
  write-back's conflict check waits up to 20 s for such a zone, then answers `conflict`.
- **PowerDNS API zones are read again even when their serial didn't change (D-46).** CyberPanel
  adds and deletes records without bumping the SOA serial or `edited_serial`, so its edits waited
  for the next full inventory (6 hours). Each zone is now also re-read every `PDNS_REREAD` seconds
  (new key, default 180; 0 restores serial-only), spread over the period and stretched on servers
  with more than 1,800 zones so that at most 600 zones are re-read a minute; nothing is pushed
  when a re-read finds no change. A serial change is still read on the next scan.
- `apply-writebacks` logs every spooled entry it removes unread (a link, not the agent's, more
  than one link, too large, not an edit, or named for another id): its name and the reason, never
  its content. It removed them silently.
- On a PowerDNS API server `--check` no longer advises enabling the ACL watcher, enrol no longer
  enables it, and `update-units` no longer prints "watching" with an empty list: there are no zone
  files to watch.
- `--check`'s text report prints each section once; a late `[config]` item printed a second
  `[config]` heading after `[zones]`.
- The sample config's comment no longer offers `pdnsutil` as a `ZONE_SOURCE` (it is refused).
- **Portal edits on a panel the agent can't write to answer `unsupported` (D-36).** On Plesk,
  and on any server without an owner file, the owner check ran first and answered `not_owner`
  ("this server reports no panel owners"), and an edit of a type the portal can't change answered
  `type_not_allowed`, so `unsupported` was never sent. The agent and the root helper now answer
  `unsupported` before anything else is checked, without reading the zone or counting the edit
  against the caps (tested again for the root helper: its replay set and caps are
  never touched by such an edit).
- **A chrooted named found by its `-t`.** Enrol took the running named's `-c` as a host path, so
  without Plesk's `/etc/named.conf` link into the chroot it chose Debian's unused
  `/etc/bind/named.conf` (no zones). The running named's `-t` now gives `CHROOT`, and its `-c` (or
  the `named -V` default) is read inside it.

### Added

- **Owners and portal edits on CyberPanel (D-47).** CyberPanel keeps no owner file; a new root
  helper, `paneldns-agent export-owners` (`paneldns-agent-owners.service`, every five minutes by
  `paneldns-agent-owners.timer`, and once at enrol), reads which account owns each zone, website
  and child domain from CyberPanel's database (read-only, with the `mysql` client and root's own
  `/root/.my.cnf`; no password is handled) and writes only "domain: user" lines to
  `/var/lib/paneldns-agent/owners/domainowners` (`root:paneldns-agent` 0640 in a 0750 directory,
  by descriptor). Enrol sets `OWNERS_FILE` to it. Zones are pushed with their owner. The
  helper's unit has `CAP_DAC_READ_SEARCH` only, no network (MySQL by its socket) and `/root`
  read-only.
- **Portal edits on CyberPanel (D-47)**, with `WRITEBACK=yes` and
  `paneldns-agent-writeback.path`, as on cPanel: the agent checks and spools the edit, and the root
  helper checks it again and makes it with CyberPanel's own CLI (`createDNSRecord`,
  `deleteDNSRecord`; an edit is a delete and a create, rolled back if the create fails), then reads
  it back with `listDNSJson` before answering `applied`. The records are CyberPanel's own, in its
  DNS editor. TXT values go in quoted presentation form (quotes, backslashes, `&`, `;`, `%`,
  non-ASCII text and long values measured to round-trip exactly); a second A, AAAA, CNAME, SRV or
  CAA of a name, which CyberPanel would silently not add, and values over 1,000 characters are
  refused. The helper's unit needed no new permission (measured with strace).
- `cmd/paneldns-agent/writeback_lab_test.go` (build tag `lab`) makes portal edits on the server it
  runs on with the agent's own applier, zone read and owner file and an in-memory PanelDNS, waiting
  for the root helper's results where the edits are spooled.

### Changed

- **Nothing writes through the PowerDNS API any more (D-47).** A PowerDNS server without a panel
  answers portal edits `unsupported`, like the other panels the agent can't check an owner on (it
  answered `not_owner`); CyberPanel's go through its CLI. The PowerDNS applier (an RRset REPLACE)
  is removed: a change through the API drops the records out of CyberPanel's editor.
- `internal/engine/panel_lab_test.go` (build tag `lab`, never in CI) runs the push cycle against the
  server's real zone source with an in-memory PanelDNS, to time a panel's changes offline.

## [0.1.13] - 2026-11-30

Hardening for 1.0.0: the write-back helper's values, zone read and sandbox measured on a cPanel
server, links below the zone directories, inherited ACLs, and the PowerDNS API address.

### Security

- **Every value the write-back helper passes to `whmapi1` is percent-encoded (D-42).** Measured
  on cPanel & WHM 11.138: `whmapi1` joins its `key=value` arguments into one query string, splits
  it at `&` and URI-decodes each part, so an `&` in a TXT or CAA value ended the value and started
  an argument of its own (`&type=NS` reached cPanel as a parameter). Every byte but letters,
  digits, `-`, `.`, `_` and `~` is now encoded, in every value; TXT values with `"`, `%22`, `+`,
  `%`, `&`, `;`, non-ASCII text and over 255 bytes were checked on the lab server to come back
  unchanged from `dumpzone` and from the zone file as a push reads it.
- **The write-back helper reads the zone as the agent user (D-44).** Its conflict check no longer
  has root read named.conf, the zone file, its `$INCLUDE`s or named-compilezone's output: it
  starts `paneldns-agent read-zone` as the agent user inside the agent service's own sandbox
  (`systemd-run`, as `--check` as root does) and compares the record set's hash from that
  child's output, capped. Without the sandbox the edit isn't made. The child's error reaches the
  result as one printable line of at most 200 bytes, and every result message is printable UTF-8.
- **The write-back helper's unit is narrowed to what `whmapi1` was measured to need (D-42):**
  `ProtectSystem=strict` with only the agent's state directory writable (`accounts/` read-only),
  `CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH`, private `/tmp` and
  devices, no home directories, `SystemCallFilter=@system-service`, no namespaces, no setuid,
  no writable executable memory. `whmapi1` hands each edit to cPanel's `dnsadmin` service over its
  socket; `dnsadmin` writes the zone and reloads the nameserver.
- **`$INCLUDE` targets are read without following symbolic links** at any component below the
  allowed directory (named's directory or a zone directory they are in), by the agent and the
  write-back helper's agent-user read. A link there is refused, never followed.
- **New state files get exactly their mode.** Files and directories the agent and the root helpers
  create in their state directories (and every file written through the agent's atomic writer)
  have any ACL inherited from a default ACL removed and their mode set exactly: with a default
  ACL the kernel ignores the umask, and its named entries could read a 0640 result or export.
  `prepare-state` removes a default ACL from `/var/lib/paneldns-agent` itself.
- **`PDNS_API_URL` must be a loopback address literal (D-44).** `localhost` and other names are
  refused when the config is loaded: the check of who owns the API socket is made for one
  address, and a name can be dialled at another (`::1` instead of `127.0.0.1`).

### Fixed

- **Long TXT updates on cPanel.** `editzonerecord` mangles a TXT value of more than one
  character-string (over 255 bytes): a quote moved and characters were lost, measured on WHM
  11.138. Such an update is now made as `removezonerecord` and `addzonerecord`, which stores it
  exactly; when the add fails the old record is put back.

### Changed

- **Upgrading:** a hand-written `PDNS_API_URL=http://localhost:PORT` stops the agent at start with
  a message; write `http://127.0.0.1:PORT` (or `http://[::1]:PORT`). Enrol has always written an
  address.
- **Portal edits on cPanel need the ACL watcher** (`paneldns-agent-acl.path`, which enrol turns
  on): cPanel writes the zone file anew, without the agent's ACL, on every edit, and the helper now
  reads the zone with the agent's access. A second edit to the same zone in one run waits up to 15
  seconds for the watcher.
- `internal/writeback/cpanel_lab_test.go` (build tag `lab`, never in CI) is the round-trip test
  run by hand on a cPanel lab server.

## [0.1.12] - 2026-11-30

Tagged but never published: superseded by 0.1.13, which includes everything below.

Hardening from a second review of the root helpers.

### Security

- **The accounts helper writes its export by descriptor (D-42).** `export-accounts` now opens the
  state directory and `accounts/` without following links, checks `accounts/` on its descriptor
  (a directory root owns that nobody else can write), and creates, renames and (with
  `ACCOUNT_EMAILS=no`) removes the export relative to it, as the write-back helper already does.
  A link the agent user puts at `accounts/` while the helper runs, including one swapped in
  after the check, is never followed; a missing `accounts/` made by a run by hand gets its group
  and mode only while it is still the directory root made.
- **What the agent-user child prints to a root shell is filtered.** `--check` run as root and
  enrol's self-check show control characters from their agent-user child (C0 but tab and
  newline, DEL, C1, and bytes that aren't UTF-8) as `?`, so zone names, file errors and reasons
  PanelDNS sent can't carry terminal escape sequences into the admin's terminal.
- **That child runs inside the agent service's sandbox.** `--check` run as root and enrol's
  self-check start it with `systemd-run` as a transient unit with every sandbox setting of
  `paneldns-agent.service` and its drop-ins (address deny list, read-only system, no new
  privileges), instead of as a plain process of the agent's uid. Without `systemd-run` or the unit,
  `--check` as root says so and doesn't run the check; it never runs it unsandboxed.
- **The write-back helper keeps its own record of the edits it made.** The replay check and the
  daily caps (200 edits a zone, 2,000 a server) are now also enforced by `apply-writebacks`
  itself, from `/var/lib/paneldns-agent-writeback` (its unit's `StateDirectory=`, root 0700),
  whatever the agent spooled; an edit is recorded before `whmapi1` runs. An unreadable record stops
  the helper. Every edit must carry an expiry no more than seven days ahead (`expires_at` 0 is
  refused), on the agent and in the helper. Purging the package removes the directory.
- **Root never waits for ever on the sequence lock**: it waits at most 30 seconds, then fails with
  a message.
- **`prepare-state` never adopts an `accounts/` the agent user made**: such a directory is moved
  aside with whatever is in it, and a new one made.

## [0.1.11] - 2026-11-29

0.1.9 and 0.1.10 are withdrawn; upgrade to 0.1.11. Security hardening of the root helpers and of
the values passed to the panel; upgrading is recommended for every server.

### Security

- **Root helpers handle the agent's state directory by descriptor (D-42).** The write-back helper,
  enrol, `--check` run as root and the package's postinstall open the state directory and its
  subdirectories once, without following links, check owner and type on the descriptor, and do
  every read, write, chown, rename and removal relative to it. The new `paneldns-agent
  prepare-state` makes `accounts/` for the package, and the accounts helper's unit no longer
  uses `StateDirectory=` for it.
- **The write-back helper does nothing with the spool while `WRITEBACK=no`**: spooled edits are
  removed unread and no result is written.
- **Write-back values are checked more strictly**: no control characters in any field, a CAA
  value of printable ASCII, absolute record names held to the same label rules, a nonce that is a
  plain token, and `%` and `+` passed to `whmapi1` so that its decoding gives back exactly the
  checked value.
- **`--check` run as root** starts its agent-user child in a session of its own, with pipes for
  its output instead of the terminal.
- **Files root reads at enrolment and in `fix-acls`**, and the agent's BIND zone reader, refuse
  anything but a regular file without blocking; a `$INCLUDE` name with a backslash is refused.
- **RHEL family: the repository key is pinned locally.** `install.sh` writes
  `/etc/yum.repos.d/paneldns.repo` itself, keeps the verified RSA key in
  `/etc/pki/rpm-gpg/RPM-GPG-KEY-paneldns`, and `gpgkey=` (also in the published `paneldns.repo`)
  names that file. `install.sh` refuses a key file that holds more than the pinned key. Servers
  set up earlier: see docs/INSTALL.md (four commands, once).
- **Limits**: the server's interval and resync settings are clamped; named.conf and zone
  `$INCLUDE` expansion have total file, byte and record limits; contact emails are printable
  ASCII; a self-check PanelDNS requests reports other-view zones as a count; the `--no-acl`
  commands are shell-quoted.
- **Release workflow**: signing checks that the tag is on main in both modes, and that a resign
  runs on the latest release.

### Changed

- **Withdrawn versions (D-43).** `packaging/repo/withdrawn` lists versions removed from the APT and
  YUM repositories on every publish and re-sign, and never published again. 0.1.9 and 0.1.10 are
  on it; their GitHub releases stay.

## [0.1.10] - 2026-11-29

The account-emails export works (it failed in 0.1.9). Otherwise the same as 0.1.9.

### Fixed

- **Account emails work: the export has a directory of its own (D-41).** In 0.1.9,
  `ACCOUNT_EMAILS=yes` failed with a permission error: the root helper `export-accounts` runs
  without `CAP_DAC_OVERRIDE` and could not create `account-emails.json` in the agent's 0700 state
  directory. It now writes `/var/lib/paneldns-agent/accounts/account-emails.json`; the directory
  is `root:paneldns-agent` 0750 and the file 0640, so the agent user reads the export and can't
  change it. The package and the helper's unit (`StateDirectory=`) make the directory. The helper
  needs less than before: `CAP_DAC_READ_SEARCH` alone (no `CAP_CHOWN`; its unit runs with
  `Group=paneldns-agent`), and it can write only `accounts/`, not the rest of the state directory.
  It refuses an `accounts/` that isn't a root-owned directory writable by root alone. The agent's
  unit mounts `accounts/` read-only.
- **Upgrading from 0.1.9:** the package removes `/var/lib/paneldns-agent/account-emails.json` if
  a run by hand left one; the agent no longer reads that path and the timer writes the new export
  within the hour. Nothing to do on package installs; tarball installs see docs/INSTALL.md.

### Changed

- CI runs the helpers for real on AlmaLinux and Rocky Linux 8 and 9: the accounts helper writes
  an export the agent user can read, and the write-back helper takes an edit the agent user spooled
  and leaves a result the agent user can read and remove (it was already able to: it runs with
  root's full capabilities, D-36). The EL service test reports every release before failing.

## [0.1.9] - 2026-11-29

Support on more RHEL-family releases checked: Rocky Linux 8 and 9, AlmaLinux 8 and 9, CentOS 7
(D-38). RHEL 8, Rocky Linux 8 and AlmaLinux 8 install from the repository from this release
(D-40).

### Added

- **The `.rpm` packages are signed with an RSA key, so EL8 can install from the repository.**
  RHEL 8's rpm 4.14 can't read the Ed25519 key or its signatures. The rpms are now signed with a
  second key, `https://packages.paneldns.com/gpg-rsa.key` (RSA 4096, fingerprint
  `727B 68E4 EF86 2694 0BD8  FEE1 802A 6630 0367 7AAB`), and `repomd.xml.asc` carries an RSA and
  an Ed25519 signature. The `.deb` packages, the APT metadata and `SHA256SUMS` stay on the
  Ed25519 key. `paneldns.repo` now names `gpg-rsa.key`, and the RHEL-family install command
  imports it instead of `gpg.key`; `packaging/install.sh` checks its fingerprint.
- **The agent refuses denied addresses itself (D-39).** Every connection it makes (the PanelDNS
  API, enrolment, the PowerDNS API, its DNS lookups, anything on Go's default HTTP client) goes
  through one `net.Dialer` `Control` hook that checks the resolved address at connect time against
  the unit's deny list: loopback, link-local, multicast, RFC 1918, RFC 6598 and IPv6 unique local,
  plus `0.0.0.0/8`, `::`, all of `fe80::/10`, and IPv4-mapped, IPv4-compatible and NAT64 forms. It
  allows back exactly the unit's `IPAddressAllow=`, read from the unit and its drop-ins as systemd
  reads them. So on RHEL 8 with cgroup v1, where systemd ignores `IPAddressDeny=`, the agent still
  can't reach rndc, cloud metadata or the LAN, and a PanelDNS name that rebinds to such an address
  is refused. With `HTTPS_PROXY` the proxy's address is checked; the PowerDNS API never uses a
  proxy. The AXFR fallback's `dig` target is checked before `dig` runs. `--check` reports the
  guard and what it allows, next to the cgroup v1 warning, and the service logs it at start.
- **Portal edits written back to the panel (off unless you turn it on).** With `WRITEBACK=yes`
  in `/etc/paneldns-agent.conf`, a client's record edit in the PanelDNS portal is made in the
  panel by this agent, and the zone then syncs as usual. PanelDNS can't turn it on. The agent
  checks every edit again: A, AAAA, CNAME, MX, TXT, SRV and CAA only, never SOA or NS; the zone's
  owner in the panel must be the client's account; a record set changed in the panel since
  PanelDNS last saw it is a conflict and is never overwritten; at most 200 edits a day per zone.
  PowerDNS servers (CyberPanel among them) are written through the local API; cPanel through
  `whmapi1`, run by the new root helper `paneldns-agent apply-writebacks` and its path unit, so
  the agent itself stays unprivileged. DirectAdmin and the other panels answer "unsupported" for
  now (D-36). Needs PanelDNS 3.141.0 or later.
- **Panel accounts' contact emails (off unless you turn it on).** With `ACCOUNT_EMAILS=yes` and
  `paneldns-agent-accounts.timer` enabled, the root helper `paneldns-agent export-accounts` reads
  only each cPanel or DirectAdmin account's contact address, hourly, and the agent sends them to
  PanelDNS when the setup collects them, to prefill new clients (D-37). The agent user never reads
  the panel's account files.

### Fixed

- **The rpm requires `acl`.** 0.1.6 made `acl` a dependency (D-32), but only the `.deb` got it: the
  rpm's own dependency list replaced the shared one, so an EL server without `setfacl` could
  install the agent and then not read zone files a panel writes without world read.
- **The ACL watcher's root service has no AF_UNIX on RHEL 8.** systemd 239 ignores
  `RestrictAddressFamilies=none` (it needs 249), so on EL8 `fix-acls` could have reached systemd's
  private socket as root. The unit now sets an AF_INET-only allow-list first, which 239 applies
  and newer systemd replaces with `none`.

### Changed

- **The rpm requires systemd 239 or later, so it refuses RHEL and CentOS 7.** systemd 219 ignores
  most of the units' sandbox, including `ProtectSystem=strict` and `IPAddressDeny=` (no EL7
  equivalent), and its unknown system call group leaves the agent unable to start. EL7's rpm and
  GnuPG can't read the Ed25519 signing key either.
- **`--check` reports whether the sandbox applies:** it fails on a systemd older than 239 (a
  tarball install), and warns on a server with cgroup v1 only, the RHEL 8 default, where systemd
  skips `IPAddressDeny=` without saying so in the unit's status.

### Upgrading

- **RHEL-family servers that added the repository before this release** keep verifying the
  repository metadata (it is still signed with the Ed25519 key as well), but dnf refuses the
  RSA-signed package until the RSA key is imported. Run once:
  `sudo rpm --import https://packages.paneldns.com/gpg-rsa.key`, and fetch the new
  `paneldns.repo` (see `docs/INSTALL.md`). Older versions in the repository stay Ed25519-signed.

### Known issues

- On EL8 systemd 239 ignores `ProtectHostname=`, `ProtectKernelLogs=`,
  `ProtectClock=`, `ProtectProc=` and `ProcSubset=`. See `docs/INSTALL.md`.

### CI

- The package test also runs on AlmaLinux 8 and Rocky Linux 8 and 9 (Docker Official Images, pinned
  by digest), checks each package's declared dependencies, and proves the rpm refuses CentOS 7.
- On AlmaLinux 8 and 9 and Rocky Linux 8 and 9 the services are started under systemd as PID 1, and
  a probe reports the sandbox each unit gets (`packaging/ci/test-service.sh`).
- The same test starts the write-back and account-email helpers' units and checks their sandbox:
  the accounts helper gets no AF_UNIX on systemd 239 either (its unit now sets the ACL watcher's
  `AF_INET`-then-`none` pair), and the write-back helper reaches loopback only. CI also runs
  `systemd-analyze verify` on all seven units.
- The release's signing steps are scripts (`packaging/repo/check-keys.sh`, `import-keys.sh`,
  `sign-rpms.sh`, `yum-metadata.sh`), and a new CI job runs them and `publish.sh` (release and
  resign mode) against throw-away keys, serves the result over HTTP and installs it with dnf on
  AlmaLinux 8 and 9 and Rocky Linux 8 and 9 (`gpgcheck=1`, `repo_gpgcheck=1`), proving that a
  tampered or wrongly signed `repomd.xml` or rpm is refused. The signing passphrases now go to
  gpg-agent (`gpg-preset-passphrase`) instead of a file.

## [0.1.8] - 2026-11-28

### Added

- **Self-check reports reach PanelDNS.** `paneldns-agent --check --upload` sends the `--check`
  report to PanelDNS, where it shows on the server's page under **Self-check** and can be
  downloaded for a support ticket. **Request a self-check** on that page asks the running agent for
  one through the next heartbeat, so nobody needs to log in to the server; the service answers at
  most once every 10 minutes. A zone's text (`--zone`) is never uploaded (D-35). Needs PanelDNS
  3.136.0 or later; an older PanelDNS answers 404 to the upload.

## [0.1.7] - 2026-11-28

### Fixed

- **`--check` run as root no longer stops the service from syncing.** A root `--check` (for
  example `sudo paneldns-agent --check`) took a sequence number and left `sequence.json` and its
  lock owned by root, so the service could no longer sign a request and stopped pushing until the
  files were given back by hand. Run as root, `--check` now re-runs itself as `paneldns-agent`,
  which also means it shows exactly the service's access; it first gives back those two files if
  an earlier root run left them owned by root (D-34). Found in the PanelDNS b10 load test.

## [0.1.6] - 2026-11-27

Lab check of the agent on HestiaCP, Virtualmin, ISPConfig and CyberPanel (2026-11-27).

### Fixed

- **CyberPanel zones can be read.** CyberPanel stores TXT records without quotes, and PowerDNS 5's
  HTTP API then refuses the whole zone (HTTP 500), so no zone with an SPF record could be synced.
  When the API refuses a listed zone, the agent now reads it by AXFR from the local PowerDNS with
  `dig` (D-33). Found on a CyberPanel 3.0 lab server.
- **`acl` is now a dependency of the packages** instead of a recommendation, so a server that
  doesn't install recommendations still gets `setfacl` and the agent can read zone files a panel
  writes without world read (ISPConfig) (D-32).

### Changed

- Enrol's message for a PowerDNS without its HTTP API (CyberPanel's default) lists the `pdns.conf`
  lines to add.

## [0.1.5] - 2026-11-24

Security review 2026-11, the remaining agent findings.

### Security

- Enrol and `fix-acls` (both root) no longer hand `setfacl` a path that can change under them.
  The plan notes the object each path reaches, walking from `/` without following any symbolic
  link; when the ACL is set, the path is walked again the same way and must reach that same
  object, and `setfacl` gets the open descriptor (`/proc/self/fd/N`), not the path. A user who
  can write a directory on the path (a HestiaCP home directory, a `named`-writable zone directory)
  could swap a component for a link between the plan and `setfacl` and so have root grant the
  agent read access to any file (review A-3, residual of 0.1.4's fix). A path that changed stops
  enrol and is reported by `fix-acls`; a file with several hard links in such a directory is
  refused too.
- The service's unit now also denies link-local (cloud metadata services), multicast, RFC 1918,
  shared (RFC 6598) and IPv6 unique local addresses, not only loopback (review A-11), and hides
  home directories (`ProtectHome=yes`) instead of making them read-only on every server (review
  A-12). Enrol writes the exceptions this server needs into drop-ins: `IPAddressAllow=` for the
  PowerDNS API, the resolvers in `/etc/resolv.conf` and PanelDNS's own addresses when they fall
  in a denied range, and `ProtectHome=read-only` only when zone data lives under `/home`
  (HestiaCP), also through a symbolic link. The ACL watcher's home rule now follows links too.

- `named`, `named-compilezone`, `setfacl` and `systemctl` are run by absolute path, found in
  `/usr/sbin`, `/usr/bin`, `/sbin`, `/bin`, `/usr/local/sbin` or `/usr/local/bin` (in that order)
  and only when root owns the file and its directory and nobody else can write them; `$PATH` is
  never used. Enrol and `fix-acls` run as root, so a `PATH` set by the caller, or a writable
  directory early in it, chose the binary root ran (review A-13).

### Added

- `paneldns-agent update-units` (root) rewrites this server's unit drop-ins (the agent's and the
  ACL watcher's). The package runs it on upgrade before restarting the agent, so a server
  enrolled with 0.1.4 or earlier gets its exceptions before the stricter unit starts; `fix-acls`
  run by hand does it too. `--check` warns when the drop-ins are out of date (a resolver that
  moved). Removing the package now also deletes the agent's own drop-ins.

### Fixed

- A key rotation whose answer was lost (a timeout, a proxy error, a crash or restart right
  after `/rotate`) no longer locks the agent out a day later. PanelDNS may already have switched
  to the new key, accepting the old one for 24 hours only, but the agent threw the new key away
  (also at every start), so the server had to be enrolled again (review A-15). The agent now
  drops the new key only when PanelDNS refuses the rotation outright; otherwise it keeps both,
  goes on with the old one, and before its next requests asks again and, if needed, checks
  whether PanelDNS accepts the new key, then keeps whichever key PanelDNS holds. A switch
  interrupted by a crash is finished at the next start. Works with the released PanelDNS; no
  server change.
- Enrol reads `pdns.conf` as PowerDNS does: a `#` after white space starts a comment, so
  `api=yes  # on` is on (it was refused), and a line ending in `\` continues on the next.
  Booleans follow PowerDNS's `mustDo`: only `no` and `off` are off. `false`, `0` and other values
  PowerDNS also reads as on are now refused with that explanation rather than taken as off; write
  `api=yes`. The refusal says whether `api` was missing or set to off.
- The ACL plan reads named.conf's `key-directory` (options, views, zones). A DNSSEC key folder
  outside the zone directories was not known to the plan; now no key folder gets `rx` or a
  default ACL, even when a zone `$INCLUDE`s a public key from it, and `fix-acls` removes any agent
  entry from the folder and its key files.

## [0.1.4] - 2026-11-24

Security review 2026-11 (agent findings A-1 to A-10; A-3 for planted links only).

### Security

- Enrol now trusts a running `named` process to say which named.conf it reads only when the
  process runs as root or as the `named`/`bind` user. Before, any process called `named` counted,
  so a local user could choose the config enrol reads, and with it the zones the agent pushes and
  the files enrol grants it read access to.
- `enrol --code -` reads the one-time code from standard input, and `install.sh --code -` does
  the same. A code on the command line is visible to every user of the server while enrol runs,
  and whoever sends it first enrols their own key; enrol and `install.sh` now warn when given
  the code that way. The dashboard's install command should switch to `--code - <<< 'CODE'`.
- The read-access plan of enrol and `fix-acls` (both root) no longer grants an ACL through a
  symbolic link unless root owns the link and the directory holding it can only be changed by
  root. `setfacl` follows links, so a link a user or the `named` user could plant in a planned
  path redirected the grant to any file. Such paths are skipped with a warning; that zone then
  fails to read and is reported.
- The running agent applies the `$INCLUDE` rule enrol already enforced: a zone whose `$INCLUDE`
  (at any depth) leaves named's directory and the zone directories, or names the agent's state
  directory or key material, is not read (reported as `read_failed`). Before, `named-compilezone`
  and the built-in parser read any file the agent could open into the zone.
- The PowerDNS API client no longer follows redirects. Go forwards the `X-API-Key` header
  (a read-write key) to the redirect target, wherever it is.
- A zone whose name starts with `-` is not passed to `named-compilezone`, where it would be read
  as an option. Zone files and `$INCLUDE`d files the agent reads itself are capped at 16 MB, the
  limit `named-compilezone` output already had.
- Before each PowerDNS API request the agent checks, in `/proc/net/tcp` and `tcp6`, that every
  socket listening on the API address belongs to root or the `pdns`/`powerdns` user, and sends
  no API key otherwise. Any local user can listen on a free port above 1023, for example while
  PowerDNS restarts.
- Enrol (root) changes the owner of the state directory and of the files it wrote there only,
  instead of everything it finds in that agent-owned directory, and skips files with more than
  one hard link.
- A zone directory that also holds named's configuration or key files (Debian's `/etc/bind`, a
  directory with `rndc.key`, `*.private` or `*.key` files) no longer gets a default ACL. A key
  created there later (`rndc-confgen -a`, `tsig-keygen > x.key`) inherited
  `u:paneldns-agent:r`. New zone files in such a directory get their read ACL from the root
  watcher. `fix-acls` removes the agent's default entry that an earlier version left on such a
  directory, and the agent's entry on key files there, without recalculating the mask, and the
  plan warns about key files every local user can read (DECISIONS D-22).

### Fixed

- Enrol treated a bare `api` line in `pdns.conf` as unset and reported the PowerDNS API as off.
  PowerDNS reads a bare boolean key as on; `api=no`, `api=off` and `api=false` still count as
  off.

## [0.1.3] and earlier

### Added

- Root ACL watcher (DECISIONS D-30): `paneldns-agent fix-acls` (root only) re-grants the agent's
  read access the enrol plan grants where it was lost, adding only the agent's entry and the
  needed mask bits (never lowering a mask or widening other entries, never touching key files),
  and logs one summary line. `paneldns-agent-acl.path` watches the zone directories and the
  directories of named.conf, its includes and the owner file, and starts the hardened oneshot
  `paneldns-agent-acl.service` (`CAP_DAC_READ_SEARCH CAP_FOWNER CAP_FSETID` only, no network, no
  `AF_UNIX`, writable paths limited to the planned ones). Enrol writes the per-server drop-ins
  (`watch.conf` for both units), runs one fix pass and enables the watcher (not with `--no-acl`
  or `--no-start`). `--check` reports whether the watcher is active and enabled and which zone
  directories it doesn't watch. Both units ship in the packages; removal disables them and
  deletes the drop-ins. CI reproduces the 0600 case and runs the units end to end.

### Fixed

- New zone files that cPanel creates with mode 0600 were unreadable by the agent: the inherited
  `u:paneldns-agent:r` entry landed with `mask::---` (cPanel DNSOnly lab test, cPanel 11.138 on
  AlmaLinux 9). Files a panel replaces with a new inode (cPanel's `rebuilddnsconfig` and
  named.conf) lost their ACL. The ACL watcher restores both; the `--check` hint now names
  `paneldns-agent fix-acls`.

### Changed

- Repository re-signing: APT `Valid-Until` is now 30 days (was 14), and `resign-schedule.yml`
  dispatches the re-sign on the 1st and 15th of each month (was every Monday). Each run still
  waits for the owner's approval; one missed approval leaves about two weeks of margin.

### Fixed

- The stable repository no longer lists pre-release packages: a release or re-sign on `main`
  removes any version containing `~` (the P5 dry run's `0.1.0~p5.1` had reached it).
- `enrol` reads the named.conf the running named uses (its `-c`, else the `named -V` default)
  instead of the first file found. On DirectAdmin for Ubuntu a stale `/etc/named.conf` sat next
  to the live `/etc/bind/named.conf` (prototype P1 on fusion).
- Releases build the pushed tag when a commit carries several tags (`GORELEASER_CURRENT_TAG`);
  v0.1.0 failed its reproducibility check because goreleaser stamped `0.1.0-p5.1`.

### Added

- Packaging and releases (t044): GoReleaser/nfpm `.deb` and `.rpm` for linux amd64/arm64 with
  the systemd unit, sample config and user-creating maintainer scripts; reproducible tarballs
  with `SHA256SUMS`; `release.yml` (tag-only build, provenance, owner-approved signing job in
  the `release-signing` environment that signs the packages, checksums and APT/YUM metadata and
  publishes to `paneldns-packages` with a deploy key); weekly re-sign dispatch; install docs
  (`docs/INSTALL.md`) and `packaging/install.sh`; a CI job that builds snapshot packages and
  installs them on Debian, Ubuntu and AlmaLinux; stricter workflow lint.

### Fixed

- Integration CI: the PowerDNS service image `powerdns/pdns-auth-49:4.9` does not exist; use
  `powerdns/pdns-auth-51:5.1.5`, as the PanelDNS app's DNS suite does, pinned by digest.
- Enrolment's read ACLs (and `tools/aclplan`) now follow `$INCLUDE` inside zone files,
  recursively, granting read on the included files and their directories; without this the
  agent couldn't read zones that include other files. Includes outside named's directory and
  the zone directories, or at key material, are refused (DECISIONS D-22).

### Changed

- An inline `key` statement in named.conf, or in an include that also holds other configuration,
  is now refused instead of warned about: enrolment stops before contacting PanelDNS, and
  `--check` fails, naming the file and line and telling you to move the key into a separate
  include the agent doesn't read (DECISIONS D-22).
- D-21: the loopback-resolver residual risk is recorded as accepted by the owner.

### Added

- Repository skeleton: Go module, command, configuration reader and writer, sample
  `/etc/paneldns-agent.conf`, README, security policy, code owners.
- Zone readers (t040): named.conf parser with includes, glob includes, views and per-zone
  `check-names`/integrity/format options; `named-compilezone` reader with the built-in RFC 1035
  parser as fallback; PowerDNS local API reader; system-zone list, `EXCLUDE` matching and the
  DNSSEC/private-type strip list.
- Change detection and the push cycle (t041): canonical zone form and `sha256:` content hash
  (serial ignored), per-zone fingerprints, full resync every `RESYNC` seconds with a re-read of
  every zone, batches of up to 100 zones or 8 MB, deletions, inventories paged at 20,000 names,
  exponential backoff with full jitter and `Retry-After`, offline behaviour that sends only the
  latest content, empty-inventory and unreadable-include guards, atomic `state.json`.
- Enrolment and request signing (t042): `paneldns-agent enrol` with zone-source detection,
  Ed25519 key generated on the server (PKCS #8, mode 0600), identity, epoch and state files;
  signed requests with timestamp, nonce, epoch and sequence (sequence numbers allocated under a
  file lock so `--check` and the service never reuse one); `/epoch` recovery, key rotation,
  clear messages for a refused IP, a bad clock, a revoked key and a too-old agent;
  `paneldns-agent run`. `docs/PROTOCOL.md` describes the wire protocol and lists every choice
  made where the spec is ambiguous (P-01 to P-20).
- Shared fixtures in `testdata/`: the Ed25519 request-signing vector and the canonical-hash
  fixture, with `SHA256SUMS` (regenerate with `go test ./internal/fixtures -update`).
- Owner files and hardening (t043): cPanel `/etc/userdomains` (and `/etc/userdatadomains`) and
  DirectAdmin `/etc/virtual/domainowners`; the systemd unit with the spec 7.9 hardening
  (dedicated user, `ProtectSystem=strict`, `NoNewPrivileges`, no capabilities, seccomp filter,
  no loopback access, key files inaccessible, 128 MB memory cap, idle I/O); enrol grants read
  ACLs, writes the loopback drop-in when needed, runs `--check` as the agent user and starts
  the unit; `paneldns-agent --check` (`--zone`, `--json`).
- Licence: Apache-2.0 (`LICENSE`, `NOTICE`), copyright HostingSimple.
- CI (written, not yet run): lint (gofmt, vet, staticcheck, workflow rules), unit tests with
  `-race` and cross-compiles, govulncheck, a build-twice reproducibility check, a testdata scan
  for non-documentation names and addresses; integration tests against real `named`,
  `named-compilezone` and PowerDNS, and an ACL-only access test. Actions pinned by commit SHA.
  `tools/aclplan` prints the ACL commands enrol would run.
