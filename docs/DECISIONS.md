# Design decisions

Choices made while building the agent where the specification
(`docs/specs/panel-cluster-sync.md` in the PanelDNS app repository, "the spec") is silent,
ambiguous or contradicts itself. Protocol choices that the PanelDNS ingest side must match are in
[`PROTOCOL.md`](PROTOCOL.md); this file covers the agent's own behaviour. Each entry names the
spec section it touches. The owner may overrule any of them.

## D-01 No third-party dependencies (7.1, 7.11)

The agent uses only the Go standard library. The obvious candidate, `github.com/miekg/dns`, was
considered for zone parsing and rejected: the canonical hash (8.7) must be reproduced exactly by
the PHP side from the pushed text, so the canonical form has to be defined in a few pages of
rules (PROTOCOL.md section 5) rather than as "whatever a Go library prints". A token-level parser
of ~400 lines does that and keeps the audited surface small.

## D-02 named.conf is read by the agent's own parser, not `named-checkconf -p -x` (7.3, 7.9)

Spec 7.3 lists zones with `named-checkconf -p -x`, which reads every include. Spec 7.9 says the
agent must not be able to read rndc or TSIG key files at all, and those are normally pulled in
with `include "/etc/rndc.key";`. Run as the unprivileged agent, `named-checkconf` stops with
"permission denied" on that include, so on a correctly hardened server it would always fail.

(Since D-45 it is root's helper, `export-zones`, that runs this parser; the agent reads the zone
list it writes.) The agent therefore parses named.conf itself (`internal/namedconf`): the full statement grammar,
the three comment styles, `include` (also with glob patterns) at any level, views. The parser
also reads `named-checkconf -p` output, which is a subset. An include that can't be read because
of **permission denied** is skipped quietly and listed by `--check`; any other unreadable include
is a warning. To stop a lost read permission from looking like deleted zones, the sync engine
refuses to send an inventory or deletions while a config file that declared zones in the last
good scan can't be read (see D-14).

## D-03 The agent keeps the SOA record (7.3, 8.4)

Spec 7.3 says the agent strips the types in the app's `ZONE_READ_SKIPPED_TYPES`, which include
SOA. Spec 8.4 shows the SOA in the pushed text and 7.4 hashes "with the SOA serial removed", so
the SOA must be there. The agent strips RRSIG, NSEC, NSEC3, NSEC3PARAM, DNSKEY, CDS, CDNSKEY and
TYPE65280–TYPE65534, and keeps SOA; the server strips SOA itself (10.1 step 3).

## D-04 Relative paths in named.conf (7.3)

named resolves relative paths against its working directory. The agent resolves a relative
`include` (in any file) against the directory of the main named.conf, and a relative zone `file`
or `journal` against `options { directory }`. Without a `directory` option the main named.conf's directory is used.
Panels write absolute include paths, so this only matters for hand-made configs.

## D-05 Chroot handled by path prefix, not `-t` (7.2, 7.3)

`named-compilezone -t <dir>` calls chroot(2), which needs root; the agent has no capabilities.
With `CHROOT` set, the agent prefixes the chroot to every absolute path named would open
(includes, `directory`, zone files, journals, pid file) and passes host paths to
`named-compilezone`. `ZONES_FILE` is the host path of named.conf (for Plesk on RHEL,
`/var/named/run-root/etc/named.conf`; `/etc/named.conf` is a symlink to it). An absolute
`$INCLUDE` inside a zone file of a chrooted named is not rewritten when `named-compilezone` reads
it; the agent's own parser does rewrite it.

## D-06 `named-compilezone -i` mode (7.3)

Spec 7.3 passes the zone's "integrity options". named's `check-integrity` (default yes for a
primary zone) checks in-zone data only; `named-compilezone -i full` would also look names up in
the DNS, which the agent must not do. The mapping is: `check-integrity no` → `-i none`;
`check-integrity yes` with `check-sibling yes` (both default) → `-i local`; with
`check-sibling no` → `-i local-sibling`. `-k` takes the zone's effective `check-names` (zone, then
`check-names primary|master <mode>` in the view, then in options, default `fail`). `-f` follows
`masterfile-format`; a zone-level `journal` is passed with `-J`.

## D-07 Without `named-compilezone` (7.3)

`named-compilezone` is the reader of record. If it is not installed, the agent falls back to its
own parser, which handles `$ORIGIN`, `$TTL`, `$INCLUDE`, parentheses, quoted and multi-string
TXT, escapes, TTL units and class/TTL in either order, but refuses a zone that has a journal, is
not in text format, or uses `$GENERATE`. `--check` says which reader is in use.

## D-08 Which view is read (7.3, decision 23)

`VIEW` if set; else the view named `_default`; else the view named `external`; else the first
view in file order that matches any client, meaning it has no `match-clients` or its
`match-clients` list contains a plain `any` element. If no view qualifies, the agent stops with
an error asking for `VIEW`. Zones declared only in other views are listed by `--check` and are
never sent or counted as deleted.

## D-09 System zones (7.3)

The agent's list matches names exactly: `.` (the root hint), `localhost`, `localdomain`,
`localhost.localdomain`, `0.in-addr.arpa`, `127.in-addr.arpa`, `0.0.127.in-addr.arpa`,
`255.in-addr.arpa`, the `::1` reverse zone, `10.in-addr.arpa`, `16.172.in-addr.arpa` to
`31.172.in-addr.arpa` and `168.192.in-addr.arpa`. System zones are neither pushed nor listed in
the inventory (7.4). Secondary, forward, stub, hint, `in-view` and file-less zones are skipped
because they are not primary zones with a file.

## D-10 PowerDNS (7.3)

Zones of kind `Native`, `Master` or `Primary` are read; `Slave`, `Secondary`, `Producer` and
`Consumer` are skipped. The fingerprint is `serial` plus `edited_serial` from the zone list; a
change made without a serial change is picked up by the next full resync, which re-reads every
zone (D-13). The export is accepted as `text/plain` or as the older `{"zone": "..."}` JSON.

**Who listens on the API port.** The API key is read-write and travels in clear text to a
loopback port, which any local user can take while PowerDNS is not listening (a restart). Before
each request the agent reads `/proc/net/tcp` and `tcp6` and refuses, sending nothing, unless
every socket listening on the API address (or the wildcard of its family) belongs to root or the
`pdns`/`powerdns` user from `/etc/passwd`. Root covers a proxy such as `docker-proxy`.

## D-11 Change detection (7.4)

The fingerprint is: BIND, the zone file's size and mtime (nanoseconds), the journal's, the
zone's `check-names`, integrity and format options, and the size and mtime of every file the
zone `$INCLUDE`s at top level (found by a cheap scan of the zone file whenever its own stamp
changes); PowerDNS, `serial` and `edited_serial`. A zone whose fingerprint changed is read and
hashed; it is pushed only if the hash differs from the hash the server last acknowledged, so a
serial bump alone sends nothing. A zone that fails to read keeps its last acknowledged content on
the server, is reported in the heartbeat, and is retried every scan; it is never treated as
deleted.

## D-12 What "acknowledged" means (7.5, 8.4)

The agent records a zone's hash as acknowledged when the server answers `accepted`,
`unchanged`, `stored`, `skipped_records`, `held` or `excluded`. `refused` records the hash as
refused: that exact content is not sent again until it changes, or the server asks for it (an
inventory's `need` or a heartbeat's `resync_names`). An unknown status or a missing result leaves
the zone pending, so it is sent again next cycle. A non-retryable 4xx for a whole `/zones` batch
(not 401, 403, 409 `epoch_stale` or 426) marks every zone in the batch refused with reason
`http_<status>`. A changed owner (panel account) makes the agent push the zone again even if its
content is unchanged.

## D-13 Full resync re-reads every zone (7.4)

On start, every `RESYNC` seconds after the last acknowledged inventory, after an epoch reset, and
when the server asks, the next scan re-reads every zone (not only changed fingerprints) and the
inventory follows it. This catches edits that left the fingerprint unchanged. While PanelDNS is
unreachable the inventory stays due, but scans after the first full one are incremental again, so
an offline agent doesn't compile every zone every minute.

## D-14 Guards before reporting (7.4)

A scan is refused, and nothing but a heartbeat with the error is sent, when (a) the zone listing
fails, (b) a config file that declared zones in the last good scan can't be read now (D-02), or
(c) the spec's empty-inventory guard trips: the scan found no zones, or fewer than half of the
last acknowledged inventory, and the DNS server is not confirmed running. "Running" for BIND
means named's pid file (`pid-file` option or the usual paths) names a live process; for PowerDNS
that the API answers. An unknown state counts as not running, so the guard errs on the side of
not deleting.

## D-15 Offline behaviour and the state files (7.5)

What is pending is derived from the state, not queued: a zone is pending while its current hash
differs from the acknowledged one, and a deletion is pending while a name the server
acknowledged is gone. After an outage the agent therefore sends each zone's latest content once.
Zone text read during a scan is kept in memory (up to 8 MB) until it is acknowledged; zones beyond
that are read again when sent. `state.json` holds the per-zone fingerprints and hashes; the epoch
and sequence live in `sequence.json` (see PROTOCOL.md) because `--check` must take a sequence
number while the service runs.

## D-16 Backoff (7.5)

Full jitter: each delay is uniform in [0, min(10 min, 5 s × 2^n)), with a floor of 1 s. A
`Retry-After` (seconds or HTTP date, capped at one hour) wins when it is longer. 401 and 426 wait
the maximum 10 minutes between attempts. Scans continue on their interval during backoff.

## D-17 Keys and enrolment files (7.1, 8.1)

The key pair is generated on the server with `crypto/rand` and stored as PKCS #8 PEM in
`/var/lib/paneldns-agent/agent.key`, mode 0600, owner `paneldns-agent` (readable with
`openssl pkey`). The agent refuses to start if the key file is readable by group or others.
Enrolment writes nothing until PanelDNS has accepted the code; then it writes the key,
`identity.json`, `sequence.json` (the epoch from the answer) and an empty `state.json`, so the
first run sends a full inventory without an extra `/epoch` call. A re-enrol replaces all four.
The enrolment code is read from standard input with `--code -` (since 0.1.4, security review
A-2: `paneldns-agent enrol --url URL --code - <<< 'CODE'`; `install.sh --code -` likewise), or
from `PANELDNS_ENROL_CODE`. `--code CODE` still works but warns: a code on the command line is
visible to every local user in `/proc/PID/cmdline` while enrol runs, and whoever sends it first
enrols their own key.

## D-18 Zone source detection at enrolment (7.1, 7.3)

In order: a PowerDNS `bind-config=` pointing at an existing named.conf (cPanel's PowerDNS with
the bind backend) → BIND with that file; a chrooted named (`ROOTDIR` in `/etc/sysconfig/named`,
an enabled `named-chroot.service` with `/var/named/chroot/etc/named.conf`, or `/etc/named.conf`
linking into `/var/named/run-root` or `/var/named/chroot`) → BIND with `CHROOT`; the first of
`/etc/named.conf`, `/etc/bind/named.conf`, `/etc/namedb/named.conf`,
`/usr/local/etc/namedb/named.conf` → BIND; else a `pdns.conf` with `api=yes` and a plain
`api-key` on a loopback (or wildcard) `webserver-address` → `powerdns-api`, the key copied to
`pdns-api-key` (0600). A hashed PowerDNS API key can't be copied, so enrol stops and says what
to do.

**Plesk** (measured on Plesk Obsidian 18.0.82.5, Debian 12, 2026-11-30). named runs as
`named -t /var/named/run-root -c /etc/named.conf -u bind`; `/etc/named.conf` and `/etc/rndc.conf`
are root's links into the chroot, so the link rule above finds `CHROOT=/var/named/run-root`.
Without the link, enrol now takes the chroot from the running named's `-t` and reads its `-c` (or
the `named -V` default) inside it; before, it fell through to Debian's unused
`/etc/bind/named.conf`. Plesk writes the rndc key inline in named.conf (mode 0644, and the same
secret in `rndc.conf`, 0644). Up to 0.1.13 enrol refused that until the key was moved into a
key-only include inside the chroot (D-22; Plesk kept such an include through domain changes, DNS
setting changes and `plesk repair dns`). Since D-45 the agent never reads named.conf, and Plesk's
stock named.conf enrols as it is.

**Reading pdns.conf as PowerDNS does** (`ArgvMap::parseFile` and `mustDo` in PowerDNS's
`arguments.cc`). A line ending in `\` continues on the next; a `#` at the start of a line or after
white space starts a comment (`api=yes  # on` is `yes`; `api=no#x` keeps the `#`); a line without
`=` is a bare key with an empty value; key and value are trimmed. A boolean is off only when it is
exactly `no` or `off`; everything else, a bare key included, is on. Enrol takes `yes`, `true`, `1`,
`on` (any case) and the bare key as on, and `no` and `off` as off. **Decision:** `false`, `0`,
`No`, `OFF` and any other value are refused, with a message saying PowerDNS reads it as on.
PowerDNS does run its API with `api=false`, so treating it as off would be wrong; but whoever wrote
it meant off, and enrol is about to copy a read-write API key, so it asks for an unambiguous
`api=yes` (or `api=no`) instead of guessing either way. The refusal says whether `api` was missing
(PowerDNS's default is off) or set to off.

## D-19 Key rotation (8.1)

On `rotate_key: true` the agent writes the new key to `agent.key.next`, calls `/rotate` signed
with the old key, and on the answer switches: the new key id goes into `identity.json` as
`next_key_id`, the new key is renamed over `agent.key`, then the key id becomes the current one.
A start that finds `next_key_id` finishes that switch.

**A lost answer** (security review A-15). Up to 0.1.4 a failed `/rotate` removed the new key, and so
did every start. But PanelDNS may have registered the key before the answer was lost (a timeout, a
proxy's 502, a crash or restart in between): it then accepts the old key for 24 hours only and
never asks again (`rotate_requested_at` is cleared), so the server had to be enrolled again. Now
the agent drops the new key only on a 4xx refusal, which PanelDNS sends without registering
anything. Otherwise it keeps both keys, goes on signing with the old one, and at the start of
each cycle, before any other request:

1. sends `/rotate` again with the same new key, signed with the old key; if PanelDNS still wants
   a rotation it registers the key now and answers with its id;
2. on 409 `rotation_not_requested`, 400 (the key is already the current one) or 401 (the old key
   stopped working), signs a `/rotate` with the new key under the key id PanelDNS gives a rotated
   key (the old id plus one). PanelDNS checks the signature before anything about the request
   (order S-05 of its protocol notes), so any answer it gives only after that check (2xx, 400,
   409, 426) shows it holds the new key: the agent switches to it. 401 shows it never registered
   it: the agent drops it and keeps the old key.

Other answers (403, 429, 5xx, no answer) leave both keys in place for the next cycle. This needs no
PanelDNS change. It does lean on two things PanelDNS does but `PROTOCOL.md` leaves open: key ids
are decimal and a rotation adds one, and the order of its checks. If key ids weren't numbers the
agent can't check, drops the new key and logs that the server may need enrolling again. A
`/rotate` that answered a repeated public key with its existing key id would make step 2
unnecessary.

## D-20 Owner files (7.3, 18.4 item 4)

cPanel `/etc/userdomains` and DirectAdmin `/etc/virtual/domainowners` are read as `domain: user`
per line; cPanel's `/etc/userdatadomains` (`domain: user==owner==...`) works too. Domains are
matched exactly after lower-casing and dropping a trailing dot; cPanel's `* : nobody` catch-all,
comments, lines without a colon and users that are not 1–64 characters of `A-Za-z0-9._-` are
skipped. A later line wins. The file is re-read only when its size or mtime changes. Enrol
picks the file from the detected panel (cPanel, DirectAdmin); other panels send no owner in
v1. Both formats remain unverified against the owner's servers until prototype P1.

## D-21 Denied addresses, home directories and the unit drop-ins (7.9)

The unit has `IPAddressDeny=localhost link-local multicast 10.0.0.0/8 172.16.0.0/12
192.168.0.0/16 100.64.0.0/10 fc00::/7` (security review A-11; 0.1.4 denied `localhost` only), so
the agent can't reach rndc on 127.0.0.1:953, a cloud metadata service on 169.254.169.254, or
anything else on the LAN. The agent needs outbound HTTPS to PanelDNS, name resolution, and the
PowerDNS API, which is always on loopback (spec 7.2: `PDNS_API_URL` must be a loopback address;
enrol refuses a PowerDNS whose API listens on a LAN address only, and reaches one on `0.0.0.0` at
127.0.0.1). Spec 7.9 allows `IPAddressAllow=` for the PowerDNS API address. The other legitimate
needs are the resolvers in `/etc/resolv.conf` (systemd-resolved's `127.0.0.53`, a local named on
`127.0.0.1` as on many cPanel servers, a cloud's link-local or VPC resolver such as AWS's
`169.254.169.253` or `10.x.0.2`, Alibaba's `100.100.2.136`, a LAN resolver), and PanelDNS itself
when its name resolves into a denied range (a PanelDNS on the same LAN). Enrol therefore writes
`/etc/systemd/system/paneldns-agent.service.d/10-paneldns-network.conf` with `IPAddressAllow=`
for each of those addresses that falls in a denied range, and removes it when none does. The
addresses are worked out once, as root; a resolver that changes later (a new DHCP lease on a LAN)
stays blocked until the drop-in is rewritten, which `--check` reports.

**Home directories** (review A-12). The unit has `ProtectHome=yes`. 0.1.4 had `read-only` on every
server only because HestiaCP keeps zone files under `/home/<user>/conf/dns`. Enrol writes
`20-paneldns-home.conf` with `ProtectHome=read-only` when a path the ACL plan grants (named.conf,
includes, zone files, `$INCLUDE`d files, the owner file, zone directories and traversed parents)
is under `/home`, `/root` or `/run/user`, as named or with symbolic links resolved (a `/var/named`
linked into `/home`). The ACL watcher's drop-in uses the same rule. The other supported panels
(cPanel, DirectAdmin, Plesk, ISPConfig, Virtualmin, and PowerDNS servers) keep zone data under
`/var` or `/etc`, so they get `yes`.

**Keeping the drop-ins current.** `paneldns-agent update-units` (root) rewrites both drop-ins, and
the ACL watcher's, from the config and the ACL plan. The package runs it on upgrade, on an
enrolled server, before restarting the agent, with `--offline` (no network in maintainer scripts,
spec 7.1: PanelDNS's name is not resolved and every address the drop-in already allows is kept), so an upgrade that denies more can't cut off a
server enrolled with an older version (its LAN resolver, or HestiaCP zones). `fix-acls` run by
hand does the same. `--check`, which runs outside the unit, compares the drop-ins with what
`update-units` would write and warns when they differ.

`IPAddressAllow=` can't name a port, so on a server whose resolver is a local
named on `127.0.0.1` the agent can reach `127.0.0.1:953` too; it still can't use rndc, because it
can't read the rndc key (ACLs plus `InaccessiblePaths=`). `--check` reports a failed lookup of
the PanelDNS host with this hint.

**Accepted** by the owner (2026-11-20): on a server whose resolver is a local named on
`127.0.0.1`, the agent can reach `127.0.0.1:953`; that residual risk is accepted, since the rndc
key stays unreadable.

## D-22 Read ACLs (7.1 step 3, 7.9)

(Since D-45 nothing is granted on named.conf or its includes: root reads them for the agent.)
Enrol (as root) grants, with `setfacl`, `u:paneldns-agent:r` on named.conf, on every readable
include except files holding only `key`/`tsig-keygen` statements, on every zone file, existing
journal and the owner file; `u:paneldns-agent:rx` plus the default ACL `u:paneldns-agent:r` on
each zone directory (new zone files and journals inherit it), except a zone directory that also
holds configuration or keys (below); and `u:paneldns-agent:x` on parent
directories that others can't search. It never adds group membership. `--no-acl` prints the commands instead of running them. Panels
do lose these ACLs (the cPanel lab test found new zone files created 0600, so masked); the root
watcher of D-30 restores them. `--check` opens every zone file as the agent and fails with the
list of unreadable ones.

**Symbolic links.** `setfacl` follows symbolic links, so the plan only keeps a path whose
links root owns and sit in directories only root can change (owned by root and not writable by
group or others, or sticky), and whose target is not key material; Plesk's `/etc/named.conf`
link into its chroot qualifies. A link a user or `named` could have made (a home directory
component on HestiaCP, a link in a `named`-writable zone directory) drops that path with a
warning.

**The race between the plan and setfacl** (security review A-3, residual). A user who can write a
directory on a planned path could still swap a component for a link after the plan and before
`setfacl` follows it. So the plan also notes, for every path it keeps, the object the path reaches
(device, inode, owner, type), found by walking from `/` with `openat(O_PATH|O_NOFOLLOW)` one
component at a time (`O_DIRECTORY` for all but the last), which follows no link at all. When enrol
or `fix-acls` sets the ACL, it resolves the path again, walks it the same way, and refuses the path
unless it reaches that same object with the expected type (a directory or a regular file, never a
link); a file with more than one hard link in a directory a user other than root can change is
refused too. `setfacl` then gets the open descriptor as `/proc/self/fd/N` (passed to the child),
which names the opened object whatever happens to the path, and `fix-acls` reads the current ACL
through the same descriptor. A refused path is an error: enrol stops (someone is racing it), and
`fix-acls` reports it and carries on with the others. Lab test (HestiaCP 1.10.9, Debian 12): with
a user swapping a home directory component for a link in a loop, 0.1.4's `fix-acls` granted the
agent read access on the link's target in 55 of 400 runs, this version in none.

**`$INCLUDE` in zone files** (found by the CI ACL test). The plan follows `$INCLUDE` in every
text-format zone file, recursively up to 8 levels (the parser's limit), resolving relative names
against named's `directory` as named and `named-compilezone -w` do, and absolute names inside the
chroot. Each included file gets `u:paneldns-agent:r` and its directory `rx` plus the default
`r` (parents `x`), like a zone file (no default where keys live, as above). Enrol refuses, naming the zone file, line and target:
an include outside named's `directory` and the zone directories (after resolving `..`); one of
the key files the unit makes inaccessible or a `.private` DNSSEC key; and any included file whose
content holds key material (a `key`/`tsig-keygen` statement, a `secret "..."`, or
`Private-key-format:`). Public `K*.key` DNSKEY files are allowed. An include that can't be read
even as root is a warning: that zone fails to read and is reported, but enrolment goes on.

**No default ACL beside keys** (security review A-7; owner decision, 2026-11: the stricter
option). A default ACL is inherited by every file later created in the directory, key files
included: on Debian `/etc/bind` is both named's config directory and the zone directory, so a key
written there by `rndc-confgen -a` or `tsig-keygen > x.key` would get `u:paneldns-agent:r`. A zone
directory therefore gets `rx` but no default ACL when it holds named.conf or one of its includes,
is the directory of a key file the unit makes inaccessible (`/etc`, `/etc/bind`, `/etc/named`, also in the
chroot), holds key material now (`rndc.key`, `rndc.conf`, `*.private`, any `*.key`, by name;
symbolic links are not counted), or can't be listed. New zone files there get their read ACL
from the root watcher (D-30) instead of by inheritance. `fix-acls` also removes, with
`setfacl -n` (no mask recalculation, so no other entry widens), the agent's default entry that an
older version left on such a directory, and any agent entry on key files in planned directories
and on the key-only includes the plan skips. The plan warns about a key file others can read: no
ACL takes away what the mode gives everyone.

**DNSSEC key directories.** The plan reads every `key-directory` in named.conf (in `options`, any
view and any zone, whichever view is read; relative ones against named's `directory`, inside the
chroot). Such a folder never gets `rx` or a default ACL: when zone files live in it too it is a
zone directory without the default (above); otherwise it is left out of the zone directories even
when a zone `$INCLUDE`s a public `K*.key` from it (that file is still readable, and the folder gets
`x` only if the agent must pass through it). Key files in it are stripped of any agent entry, and
`fix-acls` removes the agent's default entry from the folder, and its access entry unless the
agent must pass through. Not covered: keys kept in named's working directory, the default when no
`key-directory` is set, are found only by name, as in any zone directory; a `key-store` directory
(BIND 9.20 `dnssec-policy`) is not read. A key created in a zone-only directory inherits the entry
until the watcher's next run strips it (named writes `K*.private` 0600, so that entry is masked).

**Superseded by D-45** (2026-11-30): the agent no longer reads named.conf or its includes and
gets no ACL on them; root writes it a zone list. The two paragraphs below are the 0.1.13 rule.

**Inline keys are refused** (owner decision, 2026-11-20; it replaced a warning). A `key` (or
`tsig-keygen`) statement, at top level or directly inside a `view`, in the main named.conf or in
an include that also holds other configuration, sits in a file the agent must read, so the agent
would see the secret. Enrol refuses before it contacts PanelDNS (nothing is written, the code is
not used), the ACL plan refuses, and `--check` fails; the message names each file and line and
says to move the key into a separate file holding only key statements, included from named.conf
and not readable by `paneldns-agent`. Such a key-only include is the supported setup and is never
flagged, even when `--check` runs as root and can read it. Key names inside other blocks (for
example the `keys { ... }` list of `controls`) are references, not secrets, and are ignored. The
running service does not stop on an inline key; it never sends config contents anyway.

## D-23 Low priority for `named-compilezone` (7.8)

Instead of wrapping each run in `nice 10` and `ionice -c3`, the unit sets `Nice=10` and
`IOSchedulingClass=idle`, which the agent and every `named-compilezone` child inherit. It needs
no extra binaries and no `ioprio_set` call inside the seccomp filter. At most two compiles run at
a time.

## D-24 `--check` (7.7)

`--check` reads the config, the state files, the zone source and the owner file, and sends one
heartbeat with `"check": true`. It takes a sequence number (under the same lock as the service)
but never writes `state.json`. It reads the first five zones that would be synced, opens every
zone file to find ones the agent can't read, and reports the service's last scan, failed,
refused and signed zones from `state.json`. Clock skew is measured against the HTTP `Date`
header of the heartbeat answer. Exit status 1 on any FAIL. `--check --zone NAME` only reads that
zone and prints its canonical text and hash; it makes no network call. Enrol runs `--check` as
the agent user (not root), so it sees exactly the service's access, and starts the unit only if
it passes.

## D-25 Is named running? (7.4)

The empty-inventory guard needs to know whether named runs. The agent first reads named's pid
file and sends signal 0 (EPERM still means the process exists); if the pid file is unreadable,
which is common because `/run/named` is often private to named, it asks systemd
(`systemctl is-active` for `named.service`, `named-chroot.service`, `bind9.service`). Unknown
counts as not running.

## D-26 CI (7.11, 17)

`ci.yml`: gofmt, `go vet` (also with the `integration` tag), staticcheck, the workflow rules,
unit tests with `-race`, a linux/amd64 and linux/arm64 cross-compile, govulncheck, a
reproducibility job that builds both architectures from two copies of the tree in different
directories with separate build caches and compares the bytes, and the testdata scan plus the
shared-fixture check. `integration.yml` installs the distribution's BIND 9 (`named`,
`named-compilezone`, `nsupdate`) on the runner rather than using a BIND service container,
because the tests need `named-compilezone` locally and the fixture files mounted before the
container starts, which service containers can't do; PowerDNS runs as a service container:
`powerdns/pdns-auth-51:5.1.5`, the image and version the PanelDNS app's own DNS integration suite
uses, pinned by the digest of its multi-arch index
(`sha256:77ff4efdbb9ec30e9309c8a1cbed6121a67fa3be25c848bbbfa756fc75bf9a27`, read from Docker
Hub and confirmed against the registry). The API key comes from `PDNS_AUTH_API_KEY`; the image's
startup script writes the API and webserver settings to `pdns.d/_api.conf`, as in the app's
suite. The app also mounts a `pdns.d` file with `secondary=yes` and an empty
`security-poll-suffix`; a service container starts before checkout and can't mount repository
files, and neither setting matters to these tests (no zone transfers; the runner has outbound
network). Bump the version together with the app's suite. Actions are pinned by commit SHA, every workflow
has `permissions: {}` at the top and `contents: read` per job, `actions/setup-go` runs with
`cache: false`, and checkout keeps no credentials. `tools/repocheck workflows` enforces the pins,
the top-level permissions, no `pull_request_target`/`workflow_run`, and no `environment:` outside
`release.yml`.

`tools/repocheck testdata` scans every `testdata/` directory: IPv4 addresses must be in
`192.0.2.0/24` or loopback; IPv6 in `2001:db8::/32`, `::1` or `::`; names must end in
`example.com`, `example.net` or a reserved TLD (`example`, `test`, `invalid`, `localhost`,
`localdomain`, `local`), and `.arpa` names must be reverse zones of documentation, loopback or
private space. Other dotted words count as names only if the last label is a known TLD (every
two-letter label except common file extensions, plus a list of generic TLDs), so file names
like `named.conf` pass. It is a heuristic: a customer domain under an unlisted generic TLD would
slip through.

## D-27 Publishing to paneldns-packages with an SSH deploy key (7.10, 7.12)

Spec 7.10 and 7.12 name a fine-grained personal access token (`contents: write` on
`hostingsimple/paneldns-packages` only). The release workflow uses an **SSH deploy key** with
write access on that one repository instead (secret `PACKAGES_DEPLOY_KEY`, owner decision
2026-11-20). Both are least privilege, one repository and write. A deploy key isn't tied to a
person's account, doesn't expire with a token policy, can be created and revoked through the
repository's API, and can't be used against any other repository. Rotate it together with the
signing subkey each year. The job pins `github.com`'s published ed25519 host key
(`SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU`), and deletes the key file at the end.

## D-28 Release workflow shape (7.10)

- `build` has no secrets. It runs GoReleaser (pinned, checksum-verified) on the tag, after checking
  that the tag points at a commit on `main`, and checks that the packaged binary equals a plain
  reproducible `go build`.
- `attest` has no secrets and attests the tarballs and `.deb` files.
- `sign-and-publish` is the only job naming `environment: release-signing`, and the only one that
  reads secrets. It installs `gnupg`, `rpm`, `createrepo-c` and `apt-utils` from the runner's
  distribution before the key is imported, verifies the artefacts against `SHA256SUMS`, and refuses
  to run unless `packaging/gpg.key` is a real public key with fingerprint
  `AAE3B3B1258CAAB0ED1AE1C3697D46A632CB9283` and `packaging/gpg-rsa.key` one with
  `727B68E4EF8626940BD8FEE1802A663003677AAB` (D-40). It imports both keys into a throw-away keyring,
  refusing if the Ed25519 primary secret key is present, since it must stay offline. It then signs the
  `.rpm` files with the RSA key (checked with `rpmkeys --checksig`), rewrites and signs `SHA256SUMS`, rebuilds and
  signs the APT metadata (`Valid-Until` 30 days) and the YUM metadata (`repomd.xml.asc`, both keys; clients
  expire it after `metadata_expire=1d`), commits to `paneldns-packages`, creates the GitHub
  release, and deletes the keyring (stopping gpg-agent, which held the passphrases) and the deploy key.
- `attest-signed` has no secrets and attests the signed `.rpm` files and the final `SHA256SUMS`,
  because signing changes the `.rpm` bytes.
- The keyless cosign signature of spec 7.10 step 2 is not added. The GitHub attestations are
  Sigstore-backed and verified with `gh attestation verify`; cosign can be added if wanted.
- Pre-release tags (containing `-`, e.g. `v0.1.0-p5.1`) publish to a `staging` branch of
  `paneldns-packages` and create a GitHub pre-release. Pages serves `main` only, so a P5 dry run
  never reaches customers.
- Fortnightly re-sign (owner decision 2026-11-21: `Valid-Until` 30 days, re-signed on the
  1st and 15th, so one missed approval is safe; was 14 days, weekly): `resign-schedule.yml` holds no secret and dispatches `release.yml` with
  `mode=resign` on the latest non-pre-release tag. That run needs the owner's approval like any
  signing run. The daily reminders from day 7 (spec 7.10) and the rollback mode (7.12) are not
  built yet.
- Pruning keeps the newest 5 versions per architecture and format. "Every version still at or
  above the minimum supported version" needs the minimum from PanelDNS and is not applied yet.
- `tools/repocheck workflows` (run in CI and as a unit test over the real workflows) enforces:
  actions pinned by SHA and images by digest; `permissions:` at the top and on every job; no
  `pull_request_target`/`workflow_run`; only `release.yml`'s `sign-and-publish` names an
  environment or reads secrets other than `GITHUB_TOKEN`; `release.yml` has no `pull_request`
  trigger and every one of its jobs is guarded by `startsWith(github.ref, 'refs/tags/v')`;
  `actions/setup-go` always runs with `cache: false`.

## D-29 Packages (7.1)

GoReleaser (nfpm) builds `.deb` and `.rpm` for amd64 and arm64. Each installs `/usr/bin/paneldns-agent`,
`/usr/lib/systemd/system/paneldns-agent.service`, `/etc/paneldns-agent.conf` (a config file, mode
0640 `root:paneldns-agent`, kept on upgrade), `/var/lib/paneldns-agent` (0700), its `accounts/`
directory (0750 `root:paneldns-agent`, D-41) and the licence files. The packages depend on `acl`
(for `setfacl`, D-32); the `.rpm` also on `shadow-utils` and `systemd >= 239` (D-38).
The maintainer scripts only create the system user and group, fix the three modes (and remove a
0.1.9 account export, D-41), run
`paneldns-agent update-units` on an enrolled server (D-21) and `systemctl daemon-reload`, restart
the unit on upgrade if it is enabled, and stop and disable it, and delete the drop-ins enrol
wrote, on removal. They never enable it on a first install (enrol does that) and download
nothing and make no network call (`update-units --offline` resolves no names and keeps the
addresses the drop-in already allows). `dpkg --purge` removes the state directory and leaves the user. File times come from the
commit, so packages and tarballs are reproducible. The package maintainer field is
`HostingSimple` until the owner names a contact address. `packaging/gpg.key` is the public half of
the release signing key (ed25519, fingerprint `AAE3B3B1258CAAB0ED1AE1C3697D46A632CB9283`,
"PanelDNS Packages"), the same file the repository serves at `https://packages.paneldns.com/gpg.key`;
`packaging/gpg-rsa.key` is the RSA key that signs the `.rpm` files and the YUM metadata (D-40),
served at `https://packages.paneldns.com/gpg-rsa.key`; the private keys are never in this
repository (SECURITY.md, "Release signing").

## D-30 The root ACL watcher (7.9)

**Finding** (cPanel DNSOnly lab test: cPanel 11.138, AlmaLinux 9, PowerDNS with the bind backend
reading `/var/named`). cPanel edits existing zone files in place, so their ACL survives, but
creates every new zone file with mode 0600. The file inherits `default:user:paneldns-agent:r`
from the directory, but the 0600 mode sets its mask to `---`, so `getfacl` shows
`user:paneldns-agent:r--  #effective:---` and the agent can't read new zones. `rebuilddnsconfig`
also replaces `/etc/named.conf` with a new file (new inode, ACL gone; harmless there only
because it is 0644). No default ACL can prevent the first case: the creating process's mode caps
the mask.

**Decision** (owner, 2026-11-21): a root systemd path watcher; the agent stays non-root.
`paneldns-agent-acl.path` watches (`PathChanged=`) every zone directory and the directory of every
other planned file (named.conf, its includes, the owner file), plus `/etc/paneldns-agent.conf`,
and starts the oneshot `paneldns-agent-acl.service`, which runs
`paneldns-agent fix-acls --settle 3s --no-units`.

**Scope of the root helper.** `fix-acls` (refused unless euid 0) builds the same plan as enrol
(`PlanACLs`) and, for each planned path, reads its access and default ACL from the
`system.posix_acl_*` xattrs and adds only what is missing: `u:paneldns-agent:r` on files, `rx`
on zone directories plus the default `r`, `x` on parents. Access through "other" bits counts
(a replaced 0644 named.conf needs nothing). The mask becomes the current mask OR'd with the
needed bits, never lower (a 0660 file keeps group write), and any other group-class entry
(`group::`, named users and groups) that the wider mask would expose is cut back to what the old
mask let through, so only the agent gains access: the 0600 case becomes
`u:paneldns-agent:r--,g::---,m::r--`. It never touches files outside the plan, files the plan
skips as key-only, the rndc key and config files, or `*.private` DNSSEC keys, whatever a plan
says; inherited entries on other files in a zone directory (a new `K*.private` there) stay masked,
and the next run removes the agent's entry from them and stops the directory's default ACL (D-22,
review A-7). Removing the agent's own entries, with `setfacl -n`, is the only thing it takes away.
It writes `setfacl` with the agent's numeric uid, so no NSS lookup is needed. It logs one line:
`fix-acls: N fixed (paths), M already fine`, plus any errors (exit 1).

**Races.** Events that arrive while the oneshot runs merge into that run. So each run first waits
`--settle` (3 s; the panel writes the zone file, then named.conf), and passes again, after
another wait, while a pass still fixed something (at most 5 passes). Its own `setfacl` calls
trigger one more, empty run. The service has `StartLimitIntervalSec=0` (the settle delay spaces
starts); the path unit has `TriggerLimitIntervalSec=10s`, `TriggerLimitBurst=2000`, which only a
runaway loop should reach. Hitting it leaves the watcher failed until restarted, and `--check`
reports that.

**Hardening.** Root, `CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_FOWNER CAP_FSETID`:
`CAP_DAC_READ_SEARCH` to read named.conf, includes and zone files (to follow `$INCLUDE` and
classify key files) and search directories owned by `named`; `CAP_FOWNER` because setting an ACL
on a file root doesn't own needs the owner or this capability; `CAP_FSETID` because the kernel
clears the setgid bit when it sets an ACL on a file or directory whose group the caller isn't in,
unless the caller has it. No `CAP_DAC_OVERRIDE`. `NoNewPrivileges`, `ProtectSystem=strict`,
`ProtectHome=yes`, `PrivateTmp`, `PrivateDevices`, `PrivateNetwork`, `IPAddressDeny=any`,
`RestrictAddressFamilies=none`, the `@system-service` filter minus `@chown @setuid`, and the
usual kernel/proc protections. The service drop-in written by enrol adds `ReadWritePaths=` for
the zone directories and for each planned file or traversed directory outside them (named.conf
itself, not `/etc`), and `ProtectHome=read-only` only when a path is under a home directory
(HestiaCP). The rndc key is not made inaccessible here, unlike in the agent's unit: the planner
must read include files to classify them as key-only, and an inaccessible (empty) node would read
as a harmless file.

**Who updates the watch list.** With no `AF_UNIX` the service can't reach systemd, and it can't
write unit files; letting it rewrite its own drop-in would let it widen its own sandbox. So the
service only reports a stale watch list (in its log, and `--check` lists unwatched zone
directories). Enrol, and `fix-acls` run by hand as root, rewrite
`/etc/systemd/system/paneldns-agent-acl.{path,service}.d/watch.conf` when they changed, then
`daemon-reload` and `try-restart` the path unit. Enrol writes the drop-ins even with `--no-acl`
or `--no-start` but enables the watcher only without them, and runs one fix pass right after
setting the ACLs, before `--check`. The packages ship both units without enabling them; removal
stops and disables them and deletes the two drop-ins.

**Residual risk.** A zone file created in the moment between a run's last plan and its exit
waits for the next change in a watched directory (or a manual `fix-acls`); the agent reports the
zone as unreadable meanwhile. A zone in a brand-new directory isn't watched until `fix-acls` runs
by hand. Watching named.conf's directory (`/etc`) means unrelated writes there start runs; each
re-reads named.conf and the zone files for `$INCLUDE`.

## D-31 System programs by absolute path (7.9)

**Finding** (security review A-13). Enrol and `fix-acls` run as root and started `named -V`,
`setfacl` and `systemctl` by `$PATH` lookup, so whoever set the caller's `PATH` (or could write a
directory early in it) chose the binary root ran. The agent looked up `named-compilezone` the same
way.

**Decision.** Every program the agent starts (`named`, `named-compilezone`, `setfacl`,
`systemctl`) is found in a fixed list of system directories, in this order: `/usr/sbin`,
`/usr/bin`, `/sbin`, `/bin`, `/usr/local/sbin`, `/usr/local/bin` (`internal/syspath`). `$PATH` is
never read. A candidate must be a regular executable file owned by root and not writable by group
or others, in a directory with the same property; one that fails is skipped and named in the "not
found" error. `/usr/local` comes last because some BIND builds install there. The agent's own
re-execution as the agent user (`--check` from enrol) uses `os.Executable()`, already absolute.

## D-32 acl is a hard dependency (7.1)

**Finding** (lab check 2026-11-28, ISPConfig 3.3.3p2 on Debian 12). The packages listed `acl` as a
recommendation. `apt install` and `dnf install` add recommendations by default, but a server with
recommendations turned off, or an install by `dpkg -i`, has no `setfacl`: enrol's ACL step,
`fix-acls` and the ACL watcher fail, and every zone file the panel writes without world read
(ISPConfig writes `0640 root:bind`) is unreadable by the agent. Virtualmin hid it by writing zone
files `0644`.

**Decision.** `acl` is a dependency of both packages (`dependencies` in the GoReleaser nfpm config: deb `Depends`, rpm
`Requires`). It is a small base-system package on every supported distribution.

**Correction** (2026-11-29, D-38). Up to 0.1.8 the rpm did not require `acl`. Its `overrides`
entry, which named `shadow-utils`, replaces the top-level `dependencies` list rather than adding to
it, and the CI test proved the refusal only where the image lacked `setfacl` (none of its EL images
did). The override now names `acl` again, and the package test checks each package's declared
dependencies before installing it.

## D-33 PowerDNS zones by AXFR when the API refuses them (7.3)

**Finding** (lab check 2026-11-28, CyberPanel 3.0 build 10 with PowerDNS 5.0.7 and the gmysql
backend). CyberPanel stores TXT content without quotes. PowerDNS 5's HTTP API parses stored content
and refuses the whole zone (`/export` and the zone JSON answer HTTP 500 "Data field in DNS should
start with quote"), so every zone with an SPF record was unreadable, while PowerDNS's DNS side
still answered the same records correctly. Stock CyberPanel also has the API off.

**Decision.** Zones are still listed through the API. When the API answers 500 or 404 for a listed
zone's export, the agent reads that zone by AXFR from the local PowerDNS with `dig` (found like
every program, D-31) at `127.0.0.1` (PowerDNS's default `allow-axfr-ips` includes loopback, and
the unit's `IPAddressAllow` for the API address covers it), drops the closing SOA and parses it
like an export. A transfer that is refused fails the zone with both errors. A zone name starting
with `-`, `+` or `@` is never passed to `dig`. Enrol's message for a PowerDNS without the API now
lists the exact `pdns.conf` lines to add.

**Residual risk.** A server that restricts `allow-axfr-ips` to other addresses gets the refusal
error for those zones. AXFR returns what PowerDNS serves, which for these zones is the intended
data; it is used only after the API refused the zone.

## D-34 `--check` as root runs as the agent user (7.7)

**Finding** (PanelDNS b10 load test, 2026-11-27). `--check` takes a sequence number (D-24). Run as
root, it wrote `sequence.json` and `.lock` as root, mode 0600, and the service, running as
`paneldns-agent`, could then no longer take a number: every push failed until the files were
given back with `chown`. Enrol was not affected, because it already runs `--check` as the agent
user.

**Decision.** When `--check` runs as root, it re-runs itself as `paneldns-agent` with the same
arguments, a fixed `PATH` and no inherited environment (as enrol's self-check does), streams its
output and returns its exit status. A root run therefore never writes state, and it reports the
service's own access rather than root's. Before re-running, it gives `sequence.json` and `.lock`
back to the agent user when an older root run left them owned by root, but only inside a state
directory the agent user owns, and only for regular files with one link that root owns, because
`--state-dir` is whatever the admin typed. The directory itself is never changed. If the
`paneldns-agent` user doesn't exist, `--check` warns and runs as root as before; a re-run that
can't start is an error, never a silent root run. Since the second review the re-run is a
transient unit with the service's own sandbox (systemd-run, D-42); where that can't be set up,
`--check` as root refuses instead of running the check unsandboxed.

**Residual risk.** None known: the re-run has less privilege than the caller, and the same
sandbox as the service.

## D-35 Self-check reports uploaded to PanelDNS (7.7)

**Why.** Support for a hosting company's server needed the `--check` report, which meant asking
the company to log in, run it and paste the output. The spec left uploading it for Phase 2.

**Decision.** `paneldns-agent --check --upload` sends the `--check --json` report to `POST
/check-report` after printing it. A `--zone` dump is never sent (`--upload` with `--zone` is
refused), and a report over 256 KB isn't sent. "Request a self-check" in PanelDNS sets
`check_requested` in the heartbeat answers; the service then runs the same checks itself after the
cycle (as the service's user, in its sandbox, so it reports exactly the service's access) and uploads
them with `trigger: "requested"`, at most once every 10 minutes however often PanelDNS asks. The
check's own heartbeat carries `check: true`, so it changes nothing on the server (P-11). PanelDNS
clears the request when a report arrives, or after an hour.

**Residual risk.** The report holds what `--check` prints: paths, zone names of the first five
zones, the hostname, addresses and error messages. It goes only to the PanelDNS the server is
enrolled with, which already receives every zone; PanelDNS keeps the checks only.

## D-36 Portal edits written back to the panel (PanelDNS PSYNC-WRITEBACK-01)

**Why.** Hosts map panel accounts to PanelDNS clients (spec 10.9), and their clients see their
zones read-only in the portal, because the panel is the source of truth and a portal edit would be
overwritten by the next push. The owner asked for clients to be able to edit them there. PanelDNS
never logs in to a panel (owner rule), so the edit has to be made by the agent, which is already
on the server and already trusted with every zone.

**Decision.**
- **Off unless the server's admin says so.** `WRITEBACK=yes` in `/etc/paneldns-agent.conf`
  (root's file). PanelDNS's own switch can't turn it on, so a compromised PanelDNS can't make a
  read-only agent a writer. The heartbeat reports `local.writeback`; PanelDNS offers edits only for
  zones of a server that reports it on.
- **Pull, never push.** The heartbeat answer says `writebacks_pending`; the agent pulls (signed
  like every request) and acknowledges each edit by its id and nonce (PROTOCOL 4.10). A result
  whose acknowledgement was lost is kept and sent again, never made again.
- **The agent checks everything again**: the type allowlist (A, AAAA, CNAME, MX, TXT, SRV, CAA;
  never SOA or NS), the name inside the zone, the values, the expiry, the zone's owner in the
  panel's owner file (re-read, D-20) against the edit's account, replay (ids kept), and caps (50 a
  pull, 200 a day per zone, 2,000 a day per server).
- **Never over a panel edit.** The edit carries the record set's hash as PanelDNS last received
  it; the agent re-reads the zone (the push's own reading and canonical form) and answers
  `conflict` when the set changed.
- **What is served comes from the push.** The panel rewrites its zone; the agent's normal change
  detection pushes it.
- **Per panel.** (Superseded for PowerDNS by D-47: CyberPanel's edits go through its own CLI from
  the root helper, as cPanel's, and nothing writes through the PowerDNS API; a PowerDNS server
  without a panel answers `unsupported`.) A PowerDNS API source (plain PowerDNS, CyberPanel): one
  RRset `REPLACE` through
  the loopback API the agent already reads with its key, as the agent user. cPanel: WHM API 1's
  `addzonerecord` / `editzonerecord` / `removezonerecord` (line from `dumpzone`), which need
  root. The agent stays non-root (D-30): it spools the checked edit to
  `writeback/inbox/<id>.json`, and `paneldns-agent-writeback.path` starts the root oneshot
  `paneldns-agent apply-writebacks`, which takes only regular files the agent user owns, checks
  everything again, removes the file before making the edit (at most once), runs
  `/usr/local/cpanel/bin/whmapi1` by absolute path with an argument vector (D-31: root-owned, not
  writable by others; no shell, no inherited environment) and writes the result to
  `writeback/outbox/`. cPanel's TXT limits (no backslash, at most one double quote) are refused
  before the call, as PanelDNS's cPanel driver does.
- **Not in this version:** DirectAdmin (its DNS API needs a login key the agent would hold),
  ISPConfig, Plesk, Virtualmin, HestiaCP, plain BIND (no panel to write to). They answer
  `unsupported`, before any other check: these panels have no owner file, so the owner check
  would answer `not_owner` first (measured on Plesk, 2026-11-30).

**Residual risk.** With `WRITEBACK=yes`, a compromised PanelDNS can change records (not SOA or NS)
of panel-owned zones on that server within the caps. It already serves those zones live, so it
could change their answers anyway; write-back makes such a change persist in the panel. The cPanel
helper can't be confined to a read-only filesystem, because whmapi1 rewrites cPanel's files; what
it runs is limited instead. Its unit allows whmapi1 only `localhost`; the agent's own address
guard (D-39) can't reach into a child process, so on cgroup v1 (EL8's default, D-38), where
systemd skips `IPAddressDeny=`, whmapi1's connections are limited by cPanel alone. The helper's
own connections (a PowerDNS API zone read) go through the guard.

## D-37 Panel accounts' contact emails (PanelDNS PSYNC-ACCOUNT-EMAIL-01)

**Why.** Creating a PanelDNS client for each mapped panel account needs an email for the portal
invite; the panel has it.

**Decision.** Off unless `ACCOUNT_EMAILS=yes`. The account files hold much more than the address
(plan, IPs, limits), so the agent user is never given access to them (unlike zone files, D-22).
The root oneshot `paneldns-agent export-accounts`, started hourly by
`paneldns-agent-accounts.timer`, reads only cPanel's `CONTACTEMAIL` (`/var/cpanel/users/<user>`)
or DirectAdmin's `email` (`/usr/local/directadmin/data/users/<user>/user.conf`), takes the first
plain address, and writes username to email to `accounts/account-emails.json` in the state
directory (0640 `root:paneldns-agent`; D-41 replaced the 0.1.9 location, which the helper could
not write). Symbolic links are never followed. Its sandbox (as amended by D-41):
`CAP_DAC_READ_SEARCH` only, a read-only filesystem but `accounts/`, no network (`PrivateNetwork=yes`, and
`RestrictAddressFamilies=AF_INET` then `none`, as for the ACL watcher, so systemd 239 leaves it no
AF_UNIX either; D-38). The service sends the list when
PanelDNS collects them (`collect_account_emails`) and its hash differs from what PanelDNS stored.
With the switch off the export is removed. Both file locations are unconfirmed until read on the
lab servers.

**Residual risk.** The address goes to the PanelDNS the server is enrolled with; the host is the
controller of its customers' contact data and decides by the switch.

## D-38 Supported RHEL-family releases: EL8 and later; EL7 refused (7.1, 7.9)

**Question** (owner, 2026-11-29). Does the rpm install and run on Rocky Linux 8 and 9, AlmaLinux 8
and CentOS 7 (EL7, end of life 2024-06-30), and does the units' hardening apply there?

**The binary** is built with `CGO_ENABLED=0` (`.goreleaser.yaml`, the release and CI builds): a
static ELF with no `PT_INTERP` and no `DT_NEEDED` entries, so the glibc version doesn't matter (EL7
has 2.17). Go 1.24 and later need Linux 3.2 or later (go.dev/wiki/MinimumRequirements); EL7's 3.10
qualifies. The binary is not what limits EL7.

**rpm.** nfpm writes a gzip payload with SHA-256 file digests and no rich dependencies; rpm 4.11.3
(EL7), 4.14.3 (EL8) and 4.16.1 (EL9) all install it, and the scriptlets are POSIX `sh` (tested on
each). `systemctl enable --now` and `disable --now` exist on all three (RHEL 7's systemd 219 has
`--now` backported). `setfacl -m` and `setfacl -n -x` behave the same with acl 2.2.51 (EL7) and
2.4.0 (EL8, EL9).

**systemd.** Versions come from systemd's own documentation (each directive's "Added in version" in
`systemd.exec(5)`, `systemd.resource-control(5)`, `systemd.unit(5)` and `systemd.path(5)`, and
NEWS). What EL8 does with each comes from `systemd-analyze verify` and a started unit (systemd
239-82.el8); what EL7 does, from the systemd 219-78.el7 binary's directive table and upstream
v219's parser (`src/core/load-fragment.c`, `src/shared/conf-parser.c`). An unknown directive is
skipped with "Unknown lvalue" at warning level, an unparsable value with an error, and the unit
still starts.

| Directive (unit) | Since | systemd 219 (EL7) | systemd 239 (EL8) |
|---|---|---|---|
| `ProtectSystem=strict` (both) | 214, `strict` 232 | upstream 219 takes only `yes`/`full`, so the setting is dropped and nothing is read-only | applied |
| `ProtectHome=yes` (both) | 214 | applied | applied |
| `ReadWritePaths=` (agent; ACL drop-in) | 231 | unknown (219 has `ReadWriteDirectories=`) | applied |
| `InaccessiblePaths=` (agent: rndc key, pdns.conf) | 231 | unknown (`InaccessibleDirectories=` takes directories only) | applied |
| `StateDirectory=`, `StateDirectoryMode=` (agent) | 235 | unknown (the package creates the directory anyway) | applied |
| `PrivateTmp=`, `PrivateDevices=`, `PrivateNetwork=` | 209 or earlier | applied | applied |
| `NoNewPrivileges=` | 187 | applied | applied |
| `CapabilityBoundingSet=` (empty, or three capabilities) | early | applied | applied |
| `AmbientCapabilities=` | 229 | applied (backported by RHEL 7) | applied |
| `SystemCallFilter=@system-service` (both) | 187; groups 231; `@system-service` 239 | group unknown ("Failed to parse system call, ignoring"); the allow-list keeps only `execve`, `exit`, `exit_group`, `rt_sigreturn` and `sigreturn`, and with `SystemCallErrorNumber=EPERM` every other call fails, so the agent can't run at all | applied |
| `SystemCallFilter=~@chown @setuid` (ACL) | groups 231 | unknown names, no effect | applied |
| `SystemCallArchitectures=`, `SystemCallErrorNumber=` | 209 | applied | applied |
| `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX` (agent) | 211 | applied | applied |
| `RestrictAddressFamilies=none` (ACL) | `none` 249 | ignored | ignored ("Failed to parse address family"), so AF_UNIX stayed open; **fixed**, below |
| `IPAddressDeny=`, `IPAddressAllow=` (both; agent drop-in) | 235 | unknown | applied only with the unified (v2) cgroup hierarchy. RHEL 8 boots cgroup v1 by default; systemd then logs "Proceeding WITHOUT firewalling in effect!" once, for the first unit it loads, and carries on (v239 `src/core/ip-address-access.c`; the reason, in `src/core/bpf-firewall.c`: "Not running with unified cgroups, BPF firewalling is not supported") |
| `LockPersonality=` | 235 | unknown | applied |
| `MemoryDenyWriteExecute=`, `RestrictRealtime=` | 231 | unknown | applied |
| `RestrictNamespaces=` | 233 | unknown | applied |
| `RemoveIPC=`, `ProtectKernelTunables=`, `ProtectKernelModules=`, `ProtectControlGroups=` | 232 | unknown | applied |
| `RestrictSUIDSGID=` | 242 | unknown | applied (backported by RHEL 8) |
| `ProtectHostname=` | 242 | unknown | unknown |
| `ProtectKernelLogs=` | 244 | unknown | unknown |
| `ProtectClock=` | 245 | unknown | unknown |
| `ProtectProc=invisible`, `ProcSubset=pid` (ACL) | 247 (kernel 5.8) | unknown | unknown |
| `MemoryMax=` | 231 | unknown (219 has `MemoryLimit=`) | applied |
| `TasksMax=` | 227 | applied (backported by RHEL 7) | applied |
| `StartLimitIntervalSec=0` (ACL, `[Unit]`) | 229 | unknown: the default start limit (5 in 10 s) applies and drops watcher runs | applied |
| `TriggerLimitIntervalSec=`, `TriggerLimitBurst=` (path) | 250 for path units | unknown | unknown: no trigger limit, so nothing stops a runaway loop; no sandbox is lost |
| `User=`, `Group=`, `UMask=`, `Nice=`, `IOSchedulingClass=`, `Restart=`, `PathChanged=` | early | applied | applied |

**EL7: refused.** On systemd 219 the agent's unit has no system call group it knows, so the service
can't start. Even without the filter there would be no `ProtectSystem=strict`, no `IPAddressDeny=`,
no `InaccessiblePaths=` and none of the kernel and namespace protections. Some have equivalents
(`ProtectSystem=full` with `ReadOnlyDirectories=/` and `ReadWriteDirectories=`, `MemoryLimit=`,
`StartLimitInterval=`, an explicit system call list). The network deny list has none: systemd's IP
firewall needs systemd 235 and cgroup BPF, which EL7's 3.10 kernel doesn't have, and it is what
keeps the agent away from rndc on loopback, cloud metadata on link-local and the LAN (D-21).
Replacing it would mean the package managing firewall rules. EL7 can't install the packages from the
repository either: rpm 4.11 can't import the Ed25519 signing key ("key 1 import failed"), and GnuPG
2.0.22 finds no valid user ID on it, so neither the package signatures nor `repo_gpgcheck` can be
checked. **Decision:** the rpm requires `systemd >= 239`, so rpm and yum refuse it on EL7 with
"systemd >= 239 is needed by paneldns-agent" before anything is written; CI proves that on
`centos:7`. `--check` fails on a systemd older than 239 (a tarball install).

**EL8 works, with three gaps.** Install, upgrade, remove, both services and the path unit work on
Rocky Linux 8.10 and AlmaLinux 8.10 (CI, with systemd 239 as PID 1). The gaps:

1. **Signatures** (owner decision 2026-11-29: D-40). rpm 4.14.3 can't read Ed25519 keys or EdDSA signatures:
   `rpm --import packaging/gpg.key` fails, and a package signed with an Ed25519 key reads "Header
   DSA signature: BAD (package tag 267: invalid OpenPGP signature)" while an RSA-signed copy
   verifies. So `dnf install` from the repository refuses the signed packages on EL8. (GnuPG 2.2.20
   does read the key, so `repo_gpgcheck` alone would pass.) Rocky and Alma 9 (rpm 4.16.1) verify
   EdDSA. **Resolved by D-40:** the rpms are signed with a separate RSA key.
2. **`IPAddressDeny=` on cgroup v1**, RHEL 8's default. The deny list silently does nothing, and no
   unit setting replaces it on cgroup v1. `--check` now warns and names the fix
   (`systemd.unified_cgroup_hierarchy=1` on the kernel command line).
3. **Ignored defence in depth**: `ProtectHostname=`, `ProtectKernelLogs=`, `ProtectClock=`,
   `ProtectProc=` and `ProcSubset=` have no 239 equivalent (the empty capability set and the
   `@system-service` filter, which leaves out `@clock`, still stop the clock and the hostname being
   changed), and the path unit has no trigger limit.

**Fixed for EL8.** The ACL watcher's root service had `RestrictAddressFamilies=none`, which 239 drops,
so on EL8 it could open AF_UNIX sockets and reach systemd's private socket as root, contrary to
D-30. It now has `RestrictAddressFamilies=AF_INET` followed by `RestrictAddressFamilies=none`: 239
keeps the one-family allow-list (AF_INET inside `PrivateNetwork=`, so loopback only), and 249 and
later empty it again with "none". CI checks on EL8 and EL9 that the service can't open an AF_UNIX
socket.

**EL9** (Rocky Linux 9.9, AlmaLinux 9.9, systemd 252, cgroup v2 by default): every directive
applies, and `systemd-analyze verify` prints nothing.

**What CI exercises.** The `packages` job builds the snapshot packages and, in containers pinned by
digest, installs, reinstalls (the upgrade path; the edited config is kept) and removes them on
Debian 13, Ubuntu 24.04, AlmaLinux 8 and 9 and Rocky Linux 8 and 9 (`test-package.sh`). It checks the
declared dependencies and proves the rpm refuses CentOS 7. On the four EL images it then boots
systemd as PID 1 in a privileged container and runs `test-service.sh`: both services start and stop
with the agent's own error (not enrolled), not a sandbox set-up failure. A probe swapped in for each
`ExecStart` then reports the sandbox: the user, no new privileges, seccomp, the capability set,
`/etc` and `/usr` read-only, the state directory writable, `/home` hidden, the rndc key
inaccessible, loopback blocked, and no AF_UNIX for the ACL service. **Not exercised:** the
containers run on the runner's kernel with cgroup v2, so neither EL8's cgroup v1 default nor the EL
kernels themselves (3.10, 4.18, 5.14: ACLs, xattrs, `O_PATH`) are tested. CentOS 7's systemd 219
can't run as PID 1 on that kernel, so its column above comes from its binary and upstream source,
not from a started unit. The Rocky Linux images are the Docker Official Images (`rockylinux:8`,
`rockylinux:9`, rebuilt 2026-11-17), not `rockylinux/rockylinux`, whose `8` tag was last rebuilt in
June 2024.

**Residual risk.** On EL8 with cgroup v1 the agent can reach loopback, link-local and private
addresses until the host moves to cgroup v2. `--check` says so on every run, but nothing enforces it.

**Update (D-39).** The agent now checks every address it connects to itself, against the same deny
list and the unit's `IPAddressAllow=`, so on EL8 with cgroup v1 its own connections are refused as
the unit intends. The kernel-level filter still needs cgroup v2; D-39 lists what the in-process
check does not cover.

## D-39 The agent refuses denied addresses itself (7.9)

**Problem** (D-38). The unit's `IPAddressDeny=` (D-21) is enforced by systemd's BPF firewall, which
needs the unified (v2) cgroup hierarchy. On RHEL 8's default cgroup v1 it does nothing, without an
error, so the agent could reach rndc on loopback, a cloud metadata service on `169.254.169.254` and
the LAN. Only a check inside the agent holds whatever the host's systemd and cgroup setup.

**Decision.** `internal/netguard` holds the deny list and the check. Every connection the agent
makes is dialled by a `net.Dialer` whose `Control` hook is the guard's. Go calls `Control` "after
creating the network connection but before actually dialing", with the network as `tcp4`, `tcp6`,
`udp4` or `udp6` (`go doc net.Dialer`: "Network and address parameters passed to Control function
are not necessarily the ones passed to Dial"; `src/net/sock_posix.go` passes the remote address's
string, an IP literal and port). So the check runs on the address actually being connected to,
after name resolution and for each address tried: a name that resolves, or later rebinds, into a
denied range is refused at connect time, and the dialer goes on to the name's next address. A
refusal is a `*netguard.RefusedError` (`errors.Is(err, netguard.ErrRefused)`); the API client
reports it as a transport error and backs off as for any other.

- **Denied:** the unit's list (`localhost`, `link-local`, `multicast`, RFC 1918, RFC 6598,
  `fc00::/7`, the keywords expanded as `systemd.resource-control(5)` defines them). It is the one
  copy: `cmd/paneldns-agent` takes `deniedNets` from `netguard.UnitDenied()`, and a test keeps it
  equal to the packaged unit's `IPAddressDeny=`. The guard also refuses what a check on the dialled
  address would otherwise miss but the kernel filter catches after the kernel's rewrite:
  `0.0.0.0/8` and `::` (Linux connects them to the host itself), the rest of `::/96` (deprecated
  IPv4-compatible forms such as `::127.0.0.1`), and all of `fe80::/10` (systemd's keyword covers
  `fe80::/64`). IPv4-mapped IPv6 addresses (`::ffff:127.0.0.1`) are unmapped first and IPv6 zones
  dropped; a NAT64 address in `64:ff9b::/96` (RFC 6052) is refused when the IPv4 address it
  carries is. Enrol's drop-in logic uses the guard's list too, so anything the guard refuses that
  this server needs is written into `10-paneldns-network.conf`.
- **Allowed back:** exactly what systemd would allow, read from the files systemd reads: the unit
  file and its `paneldns-agent.service.d/*.conf` drop-ins on systemd's system unit load path
  (`/etc/systemd/system.control`, `/run/systemd/system.control`, `/run/systemd/transient`,
  `/etc/systemd/system`, `/run/systemd/system`, `/usr/lib/systemd/system` and the rest of
  `systemd.unit(5)`'s table, plus `/lib/systemd/system`). Drop-ins apply in file-name order, a file
  in a higher directory hides one of the same name lower down, only `IPAddressAllow=` in
  `[Service]` counts, an empty assignment resets the list, and addresses, prefixes and the four
  keywords are understood. In practice that is `10-paneldns-network.conf`, which enrol and
  `update-units` write (the PowerDNS API, the resolvers, PanelDNS's own private addresses), plus
  anything an administrator adds in another drop-in or with `systemctl set-property`, which
  systemd would honour as well. An unreadable directory or a bad entry is skipped and reported by
  `--check` and the service's log. The list is read once at start, as systemd applies a changed
  drop-in only on restart.
- **Enrol** runs before the drop-in exists. Its guard adds what it is about to write for the URL
  being enrolled (`networkAllow`: the resolvers in `/etc/resolv.conf` and PanelDNS's addresses in a
  denied range), so the enrolment request reaches a PanelDNS on the LAN and nothing else in a
  denied range. `networkAllow`'s own lookup of the PanelDNS host goes through Go's resolver with the
  installed guard plus the resolvers it is about to allow, so `update-units` can repair a drop-in
  after a resolver change.

**Where the hook is.** `netguard.Install` runs first in `main`, for every command, and also routes
Go's process-wide defaults through the guard: `http.DefaultTransport` (so `http.Get`, and any
`http.Client` without its own transport, are checked) and `net.DefaultResolver` (`PreferGo`, and a
`Dial` through the guard; Go gives `Resolver.Dial` "a literal IP address and not a host name",
`go doc net.Resolver`). The dial sites:

| Connection | Command | How it is checked |
|---|---|---|
| PanelDNS ingest API: heartbeat, inventory, zones, deletions, epoch, key rotation and its probe, the requested self-check upload | `run` | `protocol.NewHTTPClient`: `netguard.Transport`, guarded `DialContext` |
| Heartbeat and `--upload` | `--check` | the same client |
| Enrolment request | `enrol` | the same client (enrol's default when no client is given) |
| PowerDNS HTTP API on loopback | `run`, `--check` | `source.PowerDNS`'s default client: `netguard.Transport(nil)`, never a proxy |
| Name lookups (for every connection above, `--check`'s lookup of PanelDNS, `update-units`) | all | the guard's resolver or the guarded `net.DefaultResolver`; release builds have `CGO_ENABLED=0`, so Go's resolver is the only one |
| Anything on `http.DefaultClient` or `http.DefaultTransport` | all | replaced by a guarded transport at start (nothing in the agent uses them today) |
| AXFR fallback (D-33): `dig @127.0.0.1` | `run`, `--check` | a child process, outside the hook; its server is an IP literal, checked against the same guard before `dig` starts |
| Portal edits pulled and acknowledged, account emails sent (D-36, D-37) | `run` | the PanelDNS client above |
| Portal edit on a PowerDNS API source: the RRset `REPLACE` (D-36) | `run` | `source.PowerDNS`'s default client, the same as its reads |
| Zone re-read by the cPanel write-back helper (D-36) | `apply-writebacks` (root) | the configured source; the helper is the agent binary and installs the same guard, from the agent's unit and drop-ins |
| `whmapi1` (D-36) | `apply-writebacks` (root) | a child process, outside the hook, with no target the agent chooses; its own unit allows only `localhost` (`IPAddressDeny=any`, `IPAddressAllow=localhost`) |

`named-compilezone`, `named -V` (enrol's detection), `setfacl` and `systemctl` open no IP connections,
nor does `export-accounts` (D-37), whose unit has `PrivateNetwork=yes`;
`--check` run as root and enrol's self-check start the agent binary itself, which installs its own guard.

**Proxies.** `NewHTTPClient` honours `HTTPS_PROXY` and `NO_PROXY` (`http.ProxyFromEnvironment`;
the unit sets none, an administrator can with `Environment=` in a drop-in). With a proxy the one
connection the agent makes is to the proxy, and that is what the guard checks: a proxy in a denied
range (a LAN squid) needs `IPAddressAllow=` for its address in a local drop-in, as it would for
systemd's filter. The proxy resolves PanelDNS's name and connects onward itself, so the agent can't
check where the name leads; a PanelDNS URL with an IP literal is checked before the proxy is used.
TLS still runs end to end through `CONNECT`, with the certificate verified and no redirects
followed, so a proxy can't make the agent talk to anything but a server holding a valid
certificate for PanelDNS's name. Go never proxies a request for `localhost` or a loopback address.
The PowerDNS client has no proxy at all: its read-write `X-API-Key` must not leave the host.

**`--check`** reports the guard (under "service"): active, and the addresses the unit allows back
with the files they come from; a warning when the allow list covers every address
(`IPAddressAllow=any`), and one for each skipped drop-in entry. On cgroup v1 the D-38 warning
stays, and now says the agent's own guard still refuses those addresses. `--check` run as root
re-runs as the agent user (D-34), outside the unit; with the guard its network view matches the
service's, so a resolver the drop-in doesn't allow fails the lookup there too. `run` logs the
allow list at start.

**Not covered.** The guard is not a sandbox: code running inside the agent's process could open
sockets without the hook, and only the kernel filter (cgroup v2) stops that. Child processes are
not hooked (`dig` is pre-checked, above). `whmapi1`, which the cPanel write-back helper runs as root
(D-36), talks to cPanel's own services on the server; only its unit's `IPAddressAllow=localhost`
keeps it there, and on cgroup v1 (EL8's default) systemd doesn't apply that, so nothing does.
Like `IPAddressAllow=`, the allow list is per address,
not per port (D-21: a loopback resolver lets the agent reach `127.0.0.1:953`). On Google Cloud the
resolver is `169.254.169.254`, the metadata server's address, so the drop-in, and with it the
guard, allows it; limiting resolver-only entries to port 53 would close that, and is not done
here. A cgo build using the system resolver (not the release builds) would bypass the resolver
hook for lookups, though not for the connections that follow.

**Tests.** `internal/netguard`: refusals for loopback, `169.254.169.254`, RFC 1918, RFC 6598,
multicast, `0.0.0.0`, `::1`, `::`, `fe80::` with and without a zone, IPv4-mapped,
IPv4-compatible and NAT64 forms; public IPv4, IPv6 and mapped addresses allowed; listed addresses
allowed and their neighbours refused; real dials to a listener on `127.0.0.1` and `::1` refused
with no connection accepted, then accepted once listed; the resolver's name server dial refused;
the drop-in reader against systemd's precedence rules. `internal/protocol/guard_test.go`: the real
`NewHTTPClient` against a TLS server on loopback is refused before the server accepts a connection
(heartbeat and enrol), and connects once loopback is allowed; a loopback proxy is refused, a
denied IP-literal target behind an allowed proxy is refused, an allowed proxy is connected to;
`http.Get` is refused after `Install`. Taking the hook out (`control` returning nil), or building
the client without the guarded transport, makes those tests fail. `internal/integration` (CI, a
real PowerDNS on `127.0.0.1:8081`): the PowerDNS reader is refused with no allowance and lists
zones with the address allowed.

## D-40 A second, RSA key signs the rpms and the YUM metadata (7.10, 7.12, decision 36)

Numbered D-40: D-36 and D-37 are on PR #18, and D-39 is taken by `feat/dial-guard`.

**Question** (owner, 2026-11-29). EL8's rpm 4.14.3 can't import the Ed25519 release key ("key 1
import failed") and reads an EdDSA package signature as "Header DSA signature: BAD" (D-38), so
`dnf install` from the repository fails on RHEL, Rocky Linux and AlmaLinux 8. How do the rpms get
a signature EL8 can check, while the `.deb` packages and the APT metadata stay on the Ed25519 key?

**Why a separate key.** An RSA subkey on the Ed25519 key is not enough: rpm 4.14 rejects the
whole certificate because its primary is Ed25519 (D-38), so `check-keys.sh` requires every key
and subkey in `gpg-rsa.key` to be RSA (3072 bits or more). An rpm carries one OpenPGP header
signature, so a package can't carry both keys' signatures; rpm 4.16 (EL9) verifies RSA as well as
EdDSA ("Add support for DSA2 (gcrypt) and EdDSA", rpm.org/wiki/Releases/4.16.0), so RSA alone
serves both.

**The key** (owner, 2026-11-29): RSA 4096, fingerprint `727B68E4EF8626940BD8FEE1802A663003677AAB`,
"PanelDNS Packages RSA (rpm signing) <packages@paneldns.com>", created 2026-11-29, expires
2029-11-28. It signs with its primary and has no subkey, so the release secret
`PACKAGES_RPM_RSA_KEY` holds the primary secret key (passphrase `PACKAGES_RPM_RSA_PASSPHRASE`),
unlike the Ed25519 key, whose primary stays offline and whose secret holds only the signing
subkey; `import-keys.sh` enforces the offline primary for the Ed25519 key only. The public half is
`packaging/gpg-rsa.key`, pinned as `RPM_RSA_FINGERPRINT` in `release.yml` and in
`packaging/install.sh`, and published at `https://packages.paneldns.com/gpg-rsa.key` next to
`gpg.key`.

**Expiry.** Both primaries expire three years after creation (Ed25519 2029-11-19, RSA
2029-11-28); the Ed25519 signing subkey expires 2027-11-20 and is renewed yearly, with the deploy
key (D-27). Extend the RSA key (`gpg --quick-set-expire`) or replace it before 2029-11-28, then
republish `gpg-rsa.key` and update the pins in `release.yml` and `install.sh` (a replacement
needs the same migration step as below). `check-keys.sh` stops the release 30 days before any key
or subkey in either public key file expires, so a lapse can't go unnoticed.

| Signed | Key |
|---|---|
| `.deb` packages (unsigned as before: APT checks them through the signed metadata), APT `InRelease` and `Release.gpg`, `SHA256SUMS.asc` | Ed25519 only |
| `.rpm` packages | RSA only |
| YUM `repomd.xml.asc` | RSA and Ed25519: one armored detached signature with two signature packets, RSA first |

**Which key signs `repomd.xml`: both.** dnf checks `repomd.xml.asc` against a keyring librepo
builds from the repository's `gpgkey=` URLs (dnf.conf(5): `gpgkey` lists "URLs of a GPG key files
that can be used for signing metadata and packages of this repository"; `repo_gpgcheck`, "Whether
to perform GPG signature check on this repository's metadata"). librepo walks every signature in
the file and accepts the metadata on the first valid one; a signature by a key that isn't in the
keyring is skipped, not fatal (`lr_gpg_check_signature_fd`, librepo 1.14.2 `librepo/gpg.c`: a
loop over the signatures, valid on `GPGME_SIGSUM_VALID`, `GPGME_SIGSUM_GREEN` or a zero summary
with `GPG_ERR_NO_ERROR`, "Bad GPG signature" only when none is). EL9 ships librepo 1.19.0; CI
shows it behaving the same way with either key alone. So:

- the new `paneldns.repo` names only `gpg-rsa.key`, and its keyring verifies the RSA signature on
  EL8 and EL9;
- a `.repo` written before D-40 names only `gpg.key`, and its keyring verifies the Ed25519
  signature, so those servers' metadata check keeps working. GnuPG 2.2 on EL8 reads the Ed25519
  key, and CI proves that `repo_gpgcheck` passes with it there too.

RSA alone would serve every new install, but would break the metadata check of every server set
up before D-40 on its next refresh; with both, those servers need only the RSA key in the rpm
database. `publish.sh` checks each signature in a keyring holding only its key (`VALIDSIG` of that
primary), in release and in resign mode.

**`gpgkey=`: the RSA key only.** When a package's key isn't in the rpm database, dnf imports
every key from every `gpgkey=` URL and raises on the first import that fails instead of moving on
(`Base._get_key_for_package`, dnf 4.7.0 `dnf/base.py`: each key not yet installed goes to
`pgpImportPubkey`, and a non-zero result raises "Key import failed"). EL8's rpm fails the Ed25519
import, so a `gpgkey=` line that also names `gpg.key` stops the install on EL8 even after the RSA
key imported. CI shows exactly that on AlmaLinux 8 and Rocky Linux 8 ("Key import failed", with
the RSA key listed first), and that the same line works on EL9. A per-release `.repo` (one for
EL8, one for EL9) isn't needed: the RSA key alone works on both.

**The install command** (EL8 and EL9, from the first release signed this way):

```sh
sudo rpm --import https://packages.paneldns.com/gpg-rsa.key && \
sudo curl -fsSLo /etc/yum.repos.d/paneldns.repo https://packages.paneldns.com/rpm/paneldns.repo && \
sudo dnf install -y paneldns-agent
```

`rpm --import .../gpg.key` must not be the first link: on EL8 it fails, and `&&` stops the
chain. The `rpm --import` is optional (with `-y`, dnf imports `gpgkey=` itself; also proven in
CI), but it keeps the key import explicit, as before.

**Servers set up before D-40** (EL9 with the old `.repo`): the metadata still verifies through
the Ed25519 signature, but dnf refuses the first RSA-signed package ("The GPG keys listed for the
"PanelDNS agent" repository are already installed but they are not correct for this package")
until `rpm --import https://packages.paneldns.com/gpg-rsa.key`; CI proves that this one command is
enough, and INSTALL.md also says to fetch the new `.repo`. Putting both keys into `gpg.key` would
have made the switch silent for them, but would also have put the RSA key into every APT keyring
that trusts `gpg.key`, so APT would accept metadata signed by either key; not done. The rpms
already in the repository stay Ed25519-signed (re-signing would change published bytes and their
attestations); until pruning (5 versions) removes them, a downgrade to one needs `gpg.key` in the
rpm database on EL9 and isn't possible on EL8.

**Passphrases.** Signing `repomd.xml` with both keys in one gpg call needs both passphrases at
once, which `--passphrase-file` can't supply. `import-keys.sh` therefore hands each passphrase to
gpg-agent with `gpg-preset-passphrase --preset <keygrip>` on standard input, after writing
`allow-preset-passphrase` to the keyring's `gpg-agent.conf` (GnuPG manual,
"gpg-preset-passphrase": it seeds "the internal cache of a running gpg-agent", needs the agent
started with `--allow-preset-passphrase`, and the entries last until the agent is restarted or
reloaded, bounded by `max-cache-ttl`, 2 hours by default). No passphrase file exists any more.
Every signing call runs with `--pinentry-mode loopback` and no passphrase, so an uncached key
fails instead of prompting, and each key is probed right after import ("passphrase does not
unlock its signing key"). The job's last step stops the agent, which drops the passphrases, and
deletes the keyring.

**Release workflow.** `sign-and-publish` runs `check-keys.sh` (both public keys real and pinned,
only RSA in `gpg-rsa.key`, one key per file, nothing expiring within 30 days), `import-keys.sh`
(secrets `PACKAGES_SIGNING_KEY`, `PACKAGES_SIGNING_PASSPHRASE`, `PACKAGES_RPM_RSA_KEY`,
`PACKAGES_RPM_RSA_PASSPHRASE`), `sign-rpms.sh` (rpmsign with the RSA key, `rpmkeys --checksig`
against `gpg-rsa.key`, and a check that each header signature is `RSA/...`), and `publish.sh`,
which signs the YUM metadata through `yum-metadata.sh` and copies `gpg-rsa.key` to the repository
root. Resign mode runs the same `import-keys.sh` and `publish.sh`, so the fortnightly re-sign
renews both signatures on `repomd.xml`. A resign dispatch runs the workflow of the latest release
tag, so re-signs change with the first release made from this.

**CI** (`ci.yml`, job `signed-repo`, no secrets). It generates throw-away keys shaped like the real
ones (an Ed25519 certify-only primary with a signing subkey, exported without the primary; an RSA
4096 sign+certify primary; an attacker RSA key). It checks that the real `packaging/gpg-rsa.key`
and `install.sh` match `release.yml`'s pins (or, should the file become a placeholder again, that
`check-keys.sh` refuses it), and that `check-keys.sh` and `import-keys.sh` refuse a wrong
fingerprint, a placeholder, an Ed25519 key as `gpg-rsa.key`, two keys in one file, an online
Ed25519 primary, empty secrets, a wrong passphrase and a secret for another key. It runs
`sign-rpms.sh` and `publish.sh` in release and then resign mode, checks the signature packets
(`repomd.xml.asc`: RSA then EdDSA; `Release.gpg`: EdDSA only), builds tampered trees, serves them
over HTTP on the runner and, in AlmaLinux 8 and 9 and Rocky Linux 8 and 9 containers (the packages
job's digests), runs `packaging/ci/test-yum-repo.sh` with the published `paneldns.repo`, only its
host swapped:

- the install command above installs the package, and `rpm -q` shows the RSA key's signature;
- without the `rpm --import`, dnf imports `gpg-rsa.key` from `gpgkey=` and installs;
- refused, with nothing installed and no user created: `repomd.xml` changed after signing, and
  `repomd.xml.asc` made by the attacker key ("repomd.xml GPG signature verification error: Bad GPG
  signature"); an unsigned rpm ("is not signed"); an rpm signed by the attacker key ("not correct
  for this package"); an rpm with one byte of its signed header changed ("GPG check FAILED");
- evidence: `rpm --import gpg.key` fails on EL8 ("key 1 import failed") and works on EL9;
  `gpgkey=` naming both keys fails on EL8 ("Key import failed") and works on EL9; with a pre-D-40
  `.repo`, `repo_gpgcheck` passes on EL8 and EL9, the RSA-signed package is refused, and it
  installs after `rpm --import gpg-rsa.key`.

Versions in the containers (first green run, 2026-11-29): EL8 rpm 4.14.3, dnf 4.7.0, librepo
1.14.2, gnupg2 2.2.20; EL9 rpm 4.16.1.3, dnf 4.14.0, librepo 1.19.0, gnupg2 2.3.3. The packages
carry an `RSA/SHA512` header signature.

**Not exercised:** the real keys (only the protected job can use them), aarch64 clients, and RHEL
itself (Rocky Linux and AlmaLinux stand in, with the same rpm, dnf, librepo and GnuPG builds).

## D-41 The account email export gets a directory of its own (D-37, 7.9)

**Question** (found while merging PR #18, 2026-11-29). With `ACCOUNT_EMAILS=yes`,
`paneldns-agent-accounts.service` failed: `export-accounts` runs as root with only
`CAP_DAC_READ_SEARCH` and `CAP_CHOWN`, and D-37 had it write `account-emails.json` in
`/var/lib/paneldns-agent`, which is the agent user's, mode 0700. Without `CAP_DAC_OVERRIDE` root
can search that directory but not create a file in it ("permission denied"). CI's sandbox probe
showed `write state denied` for the unit on EL8 and EL9; nothing exercised the write itself, so
0.1.9 shipped with the feature unable to work. It is off by default.

**Decision** (owner: least privilege; no `CAP_DAC_OVERRIDE`). The export moves to
`/var/lib/paneldns-agent/accounts/account-emails.json`:

| Path | Owner | Mode | Who writes, who reads |
|---|---|---|---|
| `/var/lib/paneldns-agent` | `paneldns-agent:paneldns-agent` | 0700 | the agent; the helper only searches it (`CAP_DAC_READ_SEARCH`) |
| `/var/lib/paneldns-agent/accounts/` | `root:paneldns-agent` | 0750 | the helper writes; the agent user lists it |
| `/var/lib/paneldns-agent/accounts/account-emails.json` | `root:paneldns-agent` | 0640 | the helper writes (temporary file and rename); the agent user reads |

- **Who makes the directory.** The package (an nfpm directory entry, and `install -d` in
  postinstall, which also puts a changed owner or mode right on every upgrade), and the helper's
  unit, `StateDirectory=paneldns-agent/accounts` with `StateDirectoryMode=0750` (systemd 235;
  RHEL 8 has 239), so systemd makes it or puts it right before each run. `StateDirectory=` only
  manages the leaf; the agent's own `StateDirectory=paneldns-agent` doesn't descend into a tree
  whose top it already owns.
- **The helper's unit.** `Group=paneldns-agent`: what the helper creates gets the agent's group
  from its own gid, so it needs no `CAP_CHOWN` (an owner may give its file to a group it is in;
  run by hand as root, `export-accounts` sets the group the same way). `CapabilityBoundingSet=`
  is now `CAP_DAC_READ_SEARCH` alone (CI: `CapBnd 0000000000000004`), and `ReadWritePaths=` is
  `/var/lib/paneldns-agent/accounts` only: the rest of the agent's state directory is read-only
  to it (CI: `write state denied`, `write accounts ok`). The rest of the D-37 sandbox is unchanged,
  including `PrivateNetwork=yes` and `RestrictAddressFamilies=AF_INET` then `none` (D-38).
- **The helper refuses a directory that isn't the package's.** The agent user owns the state
  directory around `accounts/`, so it could put something else at that name. Before writing,
  `export-accounts` checks with `lstat` that `accounts/` is a directory, not a link, owned by root,
  and not writable by its group or others, and writes the export through a new temporary file
  (`O_EXCL`, never through a link) then a rename. The file's mode is set explicitly, because the
  unit's `UMask=0077` would leave 0600 and the agent reads through its group.
- **The agent's unit** has `ReadOnlyPaths=-/var/lib/paneldns-agent/accounts`: it can't write
  there anyway (root's 0750), and as a mount point the directory can't be renamed away from
  inside the agent's sandbox either (CI: `write accounts denied`, `read accounts ok`). The leading
  `-` covers a tarball install where the directory doesn't exist yet.
- **Upgrade from 0.1.9.** The agent reads only the new path. The postinstall script removes
  `/var/lib/paneldns-agent/account-emails.json` (and its `.tmp`): the helper never wrote it there,
  but `export-accounts` run by hand as root (with all capabilities) could have. It is derived data,
  so it is removed rather than moved; the timer writes the new export within the hour.

**The write-back helper (D-36) checked for the same problem: it doesn't have it.**
`paneldns-agent-writeback.service` runs `apply-writebacks` as root with the full capability set
(whmapi1 rewrites cPanel's files and needs root, so its unit limits what it runs, not its
capabilities) and no `ProtectSystem=`, so it can read `writeback/inbox/` (the agent's, 0700) and
write `writeback/outbox/`, whose directory and result files it gives to the agent user. CI now
proves it on EL8 and EL9: an edit spooled by the agent user is taken from the inbox, and its
result in the outbox is the agent user's and can be read and removed by it. Moving the spool into
root-owned directories would gain nothing while the helper keeps `CAP_DAC_OVERRIDE`.

**Tests.** `packaging/ci/test-service.sh` (EL8 and EL9 under systemd) turns `ACCOUNT_EMAILS` on
with a fake cPanel account (`/usr/local/cpanel`, `/var/cpanel/users/alice`, root 0600), starts the
helper, and checks the directory and file owners and modes, that the agent user reads the export
and can't write it or create files beside it, and that nothing is written at the 0.1.9 path. On
main (0.1.9's units) that test fails on all four images (PR #23's first CI run). Unit tests pin
the paths, the modes under `UMask=0077`, the refusals (a directory the agent user owns, a file, a
link, a directory writable by others), that a link at the temporary name is replaced and never
written through, and that the units,
`.goreleaser.yaml` and postinstall name the same directory.

## D-42 Root never trusts a path in the agent's state directory (D-30, D-36, D-37, D-41)

**Question** (security review, 2026-11-30). Several root code paths worked by name inside
`/var/lib/paneldns-agent`, which the agent user owns: the write-back helper's spool
(`writeback/inbox/`, `writeback/outbox/`), enrol's chown of the files it wrote and the lock it
takes for `sequence.json`, `--check`'s repair of files an old root run left, and postinstall's
`install -d .../accounts`. The agent user can rename, replace and link entries in a directory it
owns, so a name checked once may resolve to something else when root uses it, or through a
symbolic link to anywhere. The design's boundary (D-30, D-36) is that the agent stays
unprivileged; that holds only if root's I/O there can't be steered by the agent user. This
replaces D-41's view that the write-back spool needed nothing more.

**Decision.** Root opens and changes nothing in the agent's state directory by path:

- `internal/safefs` opens a directory once, without following a link at its last component
  (`O_DIRECTORY|O_NOFOLLOW`), checks its type and owner on the descriptor (`fstat`), and does
  every later operation relative to that descriptor: list, open for reading
  (`O_NOFOLLOW|O_NONBLOCK`, then `fstat`: regular, the expected owner, one link, size), create
  (`O_CREAT|O_EXCL|O_NOFOLLOW`), `fchown` and `fchmod` on the open file, `renameat`, `unlinkat`. A
  link at a name is refused, or removed as the link itself; never followed. The directories
  above the state directory are root's and are followed as usual.
- **The write-back helper** (`apply-writebacks`, D-36) opens the state directory, `writeback/`
  and `inbox/` that way and requires each to be a directory the agent user owns. It reads only
  entries that are regular files the agent user owns, with one link and at most 64 KB, and
  removes anything else as an entry. The outbox is opened (or made, and given to the agent user)
  the same way; a result is written as a new file, chowned on its descriptor and renamed into
  place. A result's nonce must be a plain token (16 to 128 of `[A-Za-z0-9_-]`; PanelDNS sends
  32 hex characters), checked on the agent and again in the helper.
- **With `WRITEBACK=no` the helper acts on nothing the agent wrote.** It removes the spooled
  entries unread (so the path unit doesn't fire again) and writes no result. The agent spools only
  with `WRITEBACK=yes`, so this happens only when the switch was turned off with edits queued;
  PanelDNS lets those edits expire. The path unit is enabled by the admin together with
  `WRITEBACK=yes` (INSTALL.md); enrol doesn't enable it.
- **The write-back helper keeps its own record** (second review, the first review's L-2). The
  replay check and the daily caps (200 a zone, 2,000 a server) were only in the agent's
  `writeback-applied.json`, which the agent user can rewrite, and the agent decides what it
  spools. The helper now keeps them in `/var/lib/paneldns-agent-writeback/applied.json`, its
  unit's `StateDirectory=` (root 0700, under root's `/var/lib`, so no link can be planted at the
  name; made 0700 by a run by hand, and refused unless root's, 0700 and not a link): the ids it
  admitted, each kept until its edit expires, and today's counts. An edit that passed every other
  check is refused as `replayed` when its id is there, or `cap` over a cap; otherwise it is
  recorded and saved before whmapi1 runs, so a crash part-way never makes it twice. An unreadable
  or damaged record stops the helper (no edit made, the spool left as it is) rather than
  forgetting. Every edit must carry an expiry (PROTOCOL 4.10 always has one) no more than seven
  days ahead (`MaxLifetime`): `expires_at` 0 or further ahead is refused as `invalid`, on the agent
  and in the helper, which also bounds how long ids are kept. The package's purge removes the
  directory.
- **Enrol** gives the state directory and the files it wrote to the agent user through
  `safefs.ChownFiles`: each file is opened without following, checked to be regular with one
  link, and chowned on its descriptor, so a hard link renamed into place after the check isn't
  what gets chowned. `--check` as root repairs `sequence.json` and `.lock` the same way. The
  sequence lock is opened `O_NOFOLLOW|O_NONBLOCK` and must be a regular file, and is waited for
  at most 30 seconds (`LOCK_NB`, tried every 50 ms), then refused with a message: the agent user
  can hold it as long as it likes, and enrol must not hang on it (second review).
- **The package** makes `accounts/` with `paneldns-agent prepare-state` (root, from
  postinstall) instead of `install -d`, which follows a link: a link or a file at the name is
  removed, the directory made, and its owner and mode set on its descriptor. A directory there
  that root doesn't own (the agent user made it first) is moved aside as `accounts.replaced-*`,
  with whatever was put in it, and a new one made: never adopted with its contents (second review).
- **The accounts helper** (`export-accounts`, D-37) opens the state directory and `accounts/`
  the same way (second review, 2026-11-30: it still checked `accounts/` by name and then created,
  renamed, removed and chmodded by path, so the agent user, renaming `accounts/` and a link to
  another directory into each other, could steer those to a root-owned directory when the helper
  ran by hand). `accounts/` must be a directory root owns that nobody else can write, checked on
  its descriptor; the export is created there (`O_EXCL`), given its mode and group on its own
  descriptor and renamed into place, and with `ACCOUNT_EMAILS=no` removed, all relative to that
  descriptor. A missing `accounts/` (a run by hand on a tarball install) is made, and gets its
  group and mode only while it is still the directory root just made.
- **The accounts helper's unit no longer has `StateDirectory=paneldns-agent/accounts`** (D-41).
  Measured in CI with a link at `accounts/`: systemd 239 (EL8) set the link target's mode to
  0750, and systemd 252 (EL9) gave it the group `paneldns-agent`, before the helper started.
  `ReadWritePaths=-/var/lib/paneldns-agent/accounts` keeps the directory writable when it is
  there; the package makes it, and `export-accounts` refuses anything but a root-owned directory.
  Inside the agent's own sandbox `accounts/` is a read-only mount point, which it can't rename,
  so the link needs the agent user outside its unit, or a server where the directory is missing.
- **Files root reads before deciding to trust them** (enrol's and `fix-acls`' plan: named.conf,
  its includes, zone files and their `$INCLUDE`s) are opened without blocking and must be
  regular files of at most 32 MB, so a FIFO, or a link to a device, at a name can't hang enrol,
  the ACL watcher or a package upgrade. Links there are still followed: the panel's own files may
  be links, and root only reads them.
- **The agent's own readers** (BIND zone files and `$INCLUDE`s) open without blocking and refuse
  anything but a regular file. A `$INCLUDE` name with a backslash is refused, because named's
  lexer reads escapes in it that the allow-list check would not.
- **Children run as the agent user from a root shell** (`--check` as root, D-34; enrol's
  self-check) get a session of their own and pipes, never the caller's terminal: a process of the
  agent's uid can be taken over by the agent user, and with the root shell's terminal as its
  controlling terminal it could push input into it. What such a child prints reaches the root
  shell with its control characters shown as `?` (C0 but tab and newline, DEL, C1, and bytes that
  aren't UTF-8), so it can't send the terminal escape sequences either (second review).
- **And they run inside the agent service's sandbox** (second review). Started directly, the
  child was a process of the agent's uid without the unit's limits (no address deny list, a
  writable file system, setuid programs allowed), which the agent user could take over through
  `/proc/PID/mem` where ptrace isn't restricted (`kernel.yama.ptrace_scope=0`, the EL and Debian
  default). It is now a transient unit: `systemd-run --wait --pipe --collect` with every sandbox
  setting of `paneldns-agent.service` and its drop-ins, read from `systemctl cat` in the order
  systemd applies them (`ExecStart=`, `Restart=`, `StateDirectory=` and other non-sandbox
  settings are not passed). systemd-run parses each property itself (`bus-unit-util.c`) and
  refuses one it doesn't know, which a unit file only ignores, so settings it takes only from a
  later version are left out on older systemd, as the service itself goes without them:
  `RestrictSUIDSGID` and `ProtectHostname` from 242, `ProtectKernelLogs` 244, `ProtectClock` 245,
  `ProtectProc` and `ProcSubset` 247 (each checked in `bus-unit-util.c` at the tags and in NEWS;
  every other setting passed is there from 239). `LockPersonality` too is left out before 242:
  upstream 239 takes it, but RHEL 8's 239 backported `RestrictSUIDSGID` without a comma, which
  joins the two names, so its systemd-run takes neither. Measured in CI on Alma and Rocky 8:
  `Unknown assignment` for `RestrictSUIDSGID=yes`, then for `LockPersonality=yes`. There, and only
  there, the child goes without those two (NoNewPrivileges= still stops setuid programs). `IPAddressAllow=`/`IPAddressDeny=` are passed one prefix per value, the
  names `any`, `localhost`, `link-local` and `multicast` as their prefixes
  (systemd.resource-control(5)): systemd-run takes a name only as the whole value and 239's one
  prefix per value (252 refused `localhost` inside the list). Continued lines are joined, as
  systemd reads them; `-`/`+` path prefixes and empty resets pass as they are (both handled by
  the transient unit as by a unit file, since 239); a value with a specifier (`%h`), which a
  transient unit would not expand, is refused. An unknown systemd version is refused.
  Without systemd-run, without the unit, or with a unit that lacks `User=paneldns-agent`,
  `NoNewPrivileges=yes`, `ProtectSystem=` or `IPAddressDeny=`, the child is not started and
  `--check` says why; it never runs unsandboxed. Only a server without the agent user at all runs
  the check as root, as before (D-34).
- **RHEL-family repository key** (D-40). `install.sh` writes the `.repo` itself and keeps the
  verified RSA key in `/etc/pki/rpm-gpg/RPM-GPG-KEY-paneldns`; `gpgkey=` names that file, in
  `install.sh` and in the published `paneldns.repo`. dnf imports the keys `gpgkey=` names on its
  own (with `-y` and `dnf-automatic`), so a URL there would trust whatever key that server sends
  later. `install.sh` requires the downloaded key file to hold exactly one key, the pinned one,
  and exports that key alone from a keyring of its own. Servers set up before keep their `.repo`
  until the admin replaces it (INSTALL.md).

**Values handed to whmapi1** (D-36). Every field of an edit is refused when it holds a control
character, the CAA value is printable ASCII without `"` or `\`, and an absolute record name's
labels are checked like a relative one's. Every byte of every value but the unreserved ones
(letters, digits, `-`, `.`, `_`, `~`) is passed percent-encoded, so the value cPanel decodes is
exactly the checked one (0.1.11 encoded only `%` and `+`).

*Measured on the lab DNSOnly box* (cPanel & WHM 11.138, AlmaLinux 9, PowerDNS as the nameserver,
2026-11-30; a throw-away `.test` zone made with `adddns` and removed with `killdns`; `.invalid`
is refused by `adddns`):

| Raw `txtdata=` argument | What cPanel stored (`dumpzone`) |
|---|---|
| `"a+b"` | `a b` (`+` decoded as a space) |
| `"a%2Bb"`, `"100%25"`, `%22pct22%22` | `a+b`, `100%`, `pct22` (every `%XX` decoded, `%22` a quote) |
| `"amp&type=NS&x=y"` | refused: "Supplied NS is invalid": `&` splits the arguments, `type=NS` became a parameter |
| `"bs\b"`, `"bs%5Cb"` | `bsb` (WHM drops backslashes, encoded or not) |
| `"two" "strings"` | `twostrings` (strings joined; `addzonerecord` splits again at 255 bytes) |
| `"x\"y"` | `x"y` (one escaped quote kept); two or more quotes: only part kept |
| repeated key (`txtdata=` twice) | the first wins |
| every value fully percent-encoded, in every key (`domain`, `name`, `class`, `ttl`, `type`, `txtdata`, `address`) | decoded exactly |

So `whmapi1` builds one query string from its arguments and decodes it: encoding only `%` and `+`
left `&` free to end a TXT or CAA value and add a parameter of its own. With the full encoding,
the lab test (`internal/writeback/cpanel_lab_test.go`, build tag `lab`, run as root on the box
against the throw-away zone, through `CPanel.Apply`: the helper's own `addzonerecord`,
`editzonerecord`, `removezonerecord` and `dumpzone` calls) took TXT values with one `"`, `%22`,
`%5C`, `%0A` as text, `+`, `%` (also `%41`, `%zz`, a trailing `%`), `;`, `&type=NS&nsdname=…&line=1`,
`café` and 403 bytes mixing all of them, each created, changed and removed, and after every step
both `dumpzone` and the zone file read as a push reads it (named.conf, named-compilezone, the
canonical form) gave back exactly the value. Also A, AAAA, CNAME, MX, SRV, a wildcard name, and
CAA `issue "letsencrypt.org"`, `iodef "mailto:a+b@example.net"` (unencoded, cPanel refuses it: the
`+` arrives as a space) and `iodef "https://example.net/caa?x=1&type=NS"`. cPanel itself refuses
CAA `issue` parameters (`; validationmethods=dns-01`); that is reported as `refused_by_panel`.
The backslash and two-quote refusals stay (WHM still stores `back\slash` as `backslash` and keeps
only part of a value with two quotes).

*Long TXT values.* `editzonerecord` mangles a value of more than one character-string: an edit to
`"<250 a>" "ddd eee"` stored `<250 a>dd eee"`, one with an escaped quote in the first string lost
everything after it. A single quoted string over 255 bytes given to `addzonerecord` left the zone
file with nothing but cPanel's comment line (the throw-away zone was removed and made again). So an
update whose new TXT value is over 255 bytes is made as `removezonerecord` and `addzonerecord`
(the agent always sends 255-byte strings, which `addzonerecord` stores exactly), and the old
record is added back when the add fails. Measured on the box: short to long to short updates come
back exactly.

**Smaller limits from the same review.** The server's `interval` and `resync` overlays are
clamped (15 s to 1 day, 60 s to 30 days) before they become durations, which wrapped for huge
values. One named.conf load reads at most 1,000 files and 64 MB through includes; one zone parse
at most 256 `$INCLUDE`s and 64 MB, and 1,000,000 records. A self-check PanelDNS requested (D-35)
reports zones only in other views as a count, not by name. A contact email (D-37) is printable
ASCII only. The `--no-acl` commands are shell-quoted. A sticky directory that others can write
counts as shared for the hard-link refusal (D-30).

**Release signing.** The sign-and-publish job checks, in both modes, that the tag is on main and
isn't withdrawn (D-43), and in resign mode that it is the latest release. The workflow file is the
tag's own copy, so this stops a mistaken dispatch; against someone who can push tags the boundary
stays the environment's approval, with its deployment rules limited to `v*` tags and a tag
ruleset, in the repository settings.

**The write-back helper's unit, measured** (1.0 hardening, 2026-11-30; earlier this section said
the unit kept no `ProtectSystem=` until whmapi1 was measured). On the lab box the helper was run
through its unit with `ExecStart=` wrapped in `strace -f -e trace=file,process,network,ipc,signal`
(and once with every system call), with `WRITEBACK=yes` for those runs only, and the cPanel
`dnsadmin` daemon was traced (`strace -f -p`) during one edit:

| | What it did |
|---|---|
| programs run | `paneldns-agent`; `systemctl` (cat, --version) and `systemd-run` for the agent's zone read (D-44); `whmapi1` → `apitool` → `whostmgr/bin/xml-api` |
| files written by the helper's processes | the spool (`writeback/inbox` entries removed, `outbox/` and its results made), `/var/lib/paneldns-agent-writeback/applied.json`, and cPanel's API call counter `/var/cpanel/analytics/data/api_call_counts/root/<date>.ndjson` (appended) |
| sockets | AF_UNIX `/var/cpanel/dnsadmin/sock` (`whmapi1` → dnsadmin), `/run/systemd/private` and `/run/dbus/system_bus_socket` (`systemd-run`, `systemctl`); one AF_INET socket opened by `xml-api` and never connected |
| identity, capabilities | no `setuid`, `setgid`, `setgroups` or `capset`; `prlimit64` only within the hard limit; signals only within the process tree |
| dnsadmin (its own service) | wrote the zone file (lock, temporary file, rename), `/var/named/cache/`, `/var/cpanel/dnsrequests_db/`, and ran `pdns_control bind-add-zone` and `pdns_control reload` |

So `whmapi1` asks `dnsadmin` (`Cpanel::DnsUtils::AskDnsAdmin`: always the daemon's socket unless
`dnsadminapp` is set in cpanel.config, which is empty there; when the daemon doesn't answer it
asks systemd to restart it) and writes nothing it needs: with only the spool writable the API
call counter isn't appended and the edit is made as before. The unit now has `ProtectSystem=strict`,
`ReadWritePaths=/var/lib/paneldns-agent`, `ReadOnlyPaths=-/var/lib/paneldns-agent/accounts`,
`CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH` (root's access to the
agent's 0700 spool, and giving it the results; the result is no longer chmodded after the chown,
so no `CAP_FOWNER`), `PrivateTmp=`, `PrivateDevices=`, `ProtectHome=`, `RestrictNamespaces=`,
`RestrictSUIDSGID=`, `MemoryDenyWriteExecute=`, `SystemCallFilter=@system-service`, the kernel
protections, and `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6` with `IPAddressAllow=localhost`
as before. Verified on the box with the unit installed under `/run/systemd/system` (removed
afterwards): create, update, a short-to-long-to-short TXT update, delete and two edits to one
zone in one run all applied, and the sandbox probe showed `CapBnd 0000000000000007`, `write /etc
denied`, `write /usr denied`, `write state ok`, `write accounts denied` (`ls /home` succeeds only
because root with `CAP_DAC_OVERRIDE` lists `ProtectHome=`'s empty directory). Run under this unit,
0.1.11's helper failed to write its results (`chmod … operation not permitted`), which is what the
reordering is for. Not measured: other cPanel versions, and a server where `dnsadmin` is down (the
restart goes through systemd; cPanel's warning about it can't be written to
`/usr/local/cpanel/logs` here). If a cPanel version needs more, the place to add it is a drop-in
with `ReadWritePaths=`. The default ACL on zone directories (D-22) is unchanged (D-44).

**Tests.** Unit tests (Linux) plant links at the result's names; link `writeback/`, the outbox
and the inbox to other directories; put a FIFO, a hard-linked file and an oversized file in the
inbox; plant `.lock` as a link and as a FIFO; swap a file for a hard link between the check and
the chown; leave a link at `accounts/` for `prepare-state`; put a FIFO at an `$INCLUDE`d name for
enrol's planner and the BIND reader; and check that the child of `--check` has its own session
and a pipe for its output. `packaging/ci/test-service.sh` runs the real helper as root under
systemd on EL8 and EL9: a root file behind the agent user's links at the result's names is
unchanged, a linked inbox is refused and nothing in its target removed, a reinstall with a link at
`accounts/` leaves the link's target alone, and with `WRITEBACK=no` a spooled edit is removed and
gets no result. `test-yum-repo.sh` runs `install.sh` (throw-away fingerprints pinned), checks the
`.repo` it writes, has it refuse a key file with a second key and a host serving its own key, and
records whether a `.repo` with the key's URL in `gpgkey=` takes the host's key.

## D-43 Withdrawing a published version (7.12)

**Why** (owner, 2026-11-30). 0.1.9 and 0.1.10 are superseded by 0.1.11 (D-42) and should no
longer be installable from `packages.paneldns.com`. Pruning (five versions kept) would keep them
for several releases, and nothing could take a version out of the repositories on purpose.

**Decision.** `packaging/repo/withdrawn` lists the withdrawn versions, one per line, in one place.
`publish.sh` reads it (a line that isn't a plain version stops the run) and, in release and in
resign mode, removes every `.deb` and `.rpm` of each listed version from the APT pool and both YUM
repositories before the metadata is rebuilt and signed, so they don't count towards the five kept.
It refuses to publish a listed version again, and checks at the end that none is left in the tree
or the APT metadata. The release workflow refuses to build or sign a withdrawn tag. `SHA256SUMS`
is per release, so no later release's names them. The list in the release tag is the one that
applies: an entry takes effect with the next release (a resign runs the latest release tag's
copy). The GitHub releases and tags stay (the owner marks them withdrawn); the paneldns-packages
history keeps the files.

**Now withdrawn:** 0.1.9 and 0.1.10. Servers on them keep running until upgraded; `apt` and `dnf`
offer 0.1.11.

**Tests.** `packaging/ci/withdrawn-repo.sh` (CI signed-repo job, throw-away keys) builds real
packages of 0.1.8, 0.1.9, 0.1.10 and 0.1.11, publishes the first three as earlier releases did,
then 0.1.11 with the list, and checks that 0.1.9 and 0.1.10 are gone from the tree and from the
APT and YUM metadata in both architectures, that the metadata verifies, that resign mode keeps
them out, that publishing 0.1.10 again is refused, and that dnf (AlmaLinux 9) and apt (Debian)
list only 0.1.8 and 0.1.11 and install 0.1.11.

## D-44 1.0 hardening: root never parses zones; links, inherited ACLs and the PowerDNS address (D-22, D-36, D-42)

**Question** (the reviews' open items before 1.0.0, 2026-11-30). Four things were left: the
write-back helper re-read the zone for its conflict check as root (second review R2-4); an
`$INCLUDE` target was allowed by its path string, so a link below an allowed directory was
followed (first review L-7); a default ACL on a directory makes the kernel ignore the umask for
what is created there (first review L-6); and `PDNS_API_URL` took `localhost`, which the listener
check maps to 127.0.0.1 while the client may dial `::1` (first review I-1).

**Decision.**

- **The helper's zone read runs as the agent user, in the agent's sandbox.** `apply-writebacks`
  starts `paneldns-agent read-zone [--config FILE] ZONE` through the same transient-unit path as
  `--check` run as root (D-34, D-42: `systemd-run` with every sandbox setting of
  `paneldns-agent.service` and its drop-ins, `RuntimeMaxSec=300`), and `read-zone` reads the zone
  exactly as a push does (listing, the source's read, the canonical form) and prints
  `{"lines": [...]}`. `read-zone` refuses to run as root and takes only a lower-case zone name.
  Root takes at most 8 MB of that output, refuses unknown fields, and compares one record set's
  hash; nothing it parses comes from a zone file. Without `systemd-run` or the unit the read
  fails and the edit isn't made. The child's error is passed on as its first line, control
  characters and invalid UTF-8 shown as `?`, at most 200 bytes, and every result message the
  agent or the helper writes is printable UTF-8, at most 255 bytes, cut at a character
  boundary. *Consequence measured on the lab box*: cPanel's `dnsadmin` writes a zone file anew on
  every edit (mode 0600, ACL mask `---`), so the agent can't read it until the ACL watcher (D-30)
  has put its entry back. A later edit to the same zone in one run is therefore retried while the
  read fails with "permission denied", every 0.5 s for up to 15 s (on the box, with the ACL put
  back after 3 s as the watcher would, both edits were applied in 4 s). With the watcher off the
  edit fails, as the agent's own push of that zone does.
- **`$INCLUDE` targets are read beneath their root.** `includeAllowed` returns the allowed root a
  target is under (the longest, when they nest), and the file is read with
  `safefs.ReadBeneath`: the root is opened (it may itself be a link: named's directory and the
  zone directories come from root's named.conf), then each component below it with `O_NOFOLLOW`
  (directories `O_DIRECTORY`), the file `O_NONBLOCK`, regular and at most 16 MB. A link at any
  component is refused with `ErrLink`, in the pre-check and in the built-in parser. named-compilezone
  still opens the includes itself, by name; a link swapped in after the pre-check is followed by
  it, with the agent user's access only (the agent, and since this decision the helper's read,
  are that user). The zone file itself is read as named.conf names it, links included.
- **New state files get exactly their mode.** `safefs` `Create` and `Mkdir` (so `Ensure`, the
  outbox and its results, `accounts/` and the export) and `state.WriteAtomic` remove the access
  and default ACL a new file or directory inherited (`fremovexattr`, on its descriptor) and set
  its mode with `fchmod`. With a default ACL the umask doesn't apply, and the default ACL's named
  entries get access up to the new file's group bits, so a 0640 result could have been readable
  by a user an admin named in a default ACL on `/var/lib`. `prepare-state` also removes a default
  ACL from the state directory. The agent's 0600 files were safe already (mask 0), and are
  handled the same way.
- **The default ACL on zone directories (D-22) stays.** The first review's L-6 also noted that the
  agent's `d:u:paneldns-agent:r` on a zone directory without a default ACL makes setfacl add
  default base entries from the directory's mode, so a panel that creates zone files relying on
  its umask gets them as wide as the directory. Restrictive base entries (`d:g::---,d:o::---`)
  would stop named or the panel reading new zone files where they read through the group, and
  that can only be checked per panel. On the cPanel lab box `/var/named` has no default entry of
  the agent's, and dnsadmin writes zone files 0600 itself, so it doesn't arise there.
- **`PDNS_API_URL` must be a loopback address literal.** `localhost` (any case) and other names are
  refused when the config is loaded, with the address to write instead; IPv4-mapped and zoned
  forms and user info are refused too. The listener check and the client then use the same
  address. Enrol has always written a literal; a hand-written `localhost` stops the agent at start
  with that message (CHANGELOG, Upgrading).

**Tests.** `read-zone` prints the canonical lines and refuses root and bad zone names; the parse
of its output refuses unknown fields and makes the error safe and short; the helper's reader
refuses a bad zone name before starting anything and fails (never reads in process) without
`systemd-run`; the retry waits on "permission denied" only and is bounded. Linux: an `$INCLUDE`
through a link to a file outside, a link to a file inside and a linked directory are refused by
the pre-check and the parser, and the linked target's text is not in the error. Linux, with a
default ACL giving another uid rwx and others r: safefs `Create`, `Mkdir`, `Ensure`, `ExactMode`
and `state.WriteAtomic` leave no inherited ACL and exactly the mode; `StripDefaultACL` removes the
directory's. Config: `localhost`, `LocalHost`, a name, `::ffff:127.0.0.1`, a zoned address and user
info refused; 127.0.0.2 and `::1` taken. On the lab box: the round trip of D-42 and the helper
through its narrowed unit, reading the zone with `read-zone`.

**Residual risk.** The helper's read trusts the agent user's answer for the conflict check: a
compromised agent can make a conflict look absent. That check protects panel edits from being
overwritten by PanelDNS, not the server from the agent, and the agent already decides what it
spools (D-36, the first review's I-4).

## D-45 Root reads named.conf; the agent reads a zone list (D-02, D-14, D-18, D-22, D-30, D-42)

**Question** (owner, 2026-11-30). Stock Plesk writes its rndc key inline in named.conf (D-18),
and D-22 refused that at enrolment because the agent user read named.conf through an ACL, so the
admin had to move the key into a file of its own before enrolling. Instead of refusing (or
warning), have root read named.conf and give the agent only what it needs, on every panel.

**Decision.** The agent never reads named.conf or its includes. Root does, and writes a zone
list the agent reads instead (`internal/zonelist`):

- **What the list holds.** What the BIND source used from named.conf and nothing else: the view
  read (`VIEW`, else the D-08 rule) and the views there are; named's directory and pid file; per
  primary zone of that view (file order) its name, zone file, journal, `check-names`, integrity
  mode, `masterfile-format` and the config file declaring it; the number of other zones skipped
  and the zones only in other views; the config files read, the include patterns, and any include
  root couldn't read (path and error, for D-14). Paths are host paths, the chroot applied (D-05).
  The type has no field that could hold a key, a secret, `controls` or any other statement. The
  config values it was made for (`ZONES_FILE`, `CHROOT`, `VIEW`) are in it too. A named.conf
  root can't read or parse gives a list with `error` set and no zones; more than 1,000,000 zones
  or 64 MB of list is such an error, never a cut list. The same named.conf always gives the same
  bytes.
- **Where.** `/var/lib/paneldns-agent/zonelist/zones.json`, as the account email export (D-41,
  D-42): the directory `root:paneldns-agent` 0750, made by the package (`prepare-state` and an
  nfpm directory entry), the file 0640. The helper opens the state directory and `zonelist/`
  without following a link, requires `zonelist/` to be root's and writable by nobody else,
  compares the current file (a regular file root owns, one link, the expected mode and group) and
  writes only when the bytes differ: a new file (`O_EXCL`, exact mode, no inherited ACL), its
  group set on its descriptor, renamed into place. A link at either name is replaced, never
  followed.
- **Who writes it.** `paneldns-agent export-zones` (root; refused otherwise) reads named.conf with
  the reader enrol's ACL plan uses (regular files only, without blocking, 32 MB a file, 1,000
  files and 64 MB through includes). `paneldns-agent-zones.service` runs it with `--settle 2s
  --no-units`: it waits, writes, and passes again while the list keeps changing (at most five
  passes), since events that arrive while a oneshot runs merge into that run. Its sandbox:
  `CAP_DAC_READ_SEARCH` only (named.conf is often 0640 `root:named`), `Group=paneldns-agent` (no
  `CAP_CHOWN`), `ProtectSystem=strict` with only `-/var/lib/paneldns-agent/zonelist` writable,
  `ProtectHome=yes` (`read-only` by drop-in where a config file is under `/home`), no network,
  `RestrictAddressFamilies=AF_INET` then `none` (D-38: no `AF_UNIX`, so no systemd), and the
  usual kernel and system call filters. Not `StateDirectory=` (D-42). With another
  `ZONE_SOURCE` it removes the list.
- **When.** `paneldns-agent-zones.path` watches `/etc/paneldns-agent.conf` and, from a drop-in,
  the directories of named.conf and of every include (also where a link among them leads, and the
  directory of each include pattern); `paneldns-agent-zones.timer` runs the helper every ten
  minutes as a safety net; enrol runs it once, as root, before the self-check. The drop-in is
  written by enrol, `update-units` and `export-zones` run by hand; the service itself, with
  `--no-units`, only logs that it is out of date. Enrol enables both units on a BIND server
  (`--no-start` prints the command instead).
- **The agent** (`run`, `--check`, `read-zone`) takes its BIND zones from the list
  (`source.BIND.ZoneList`). It reads at most 64 MB, a regular file only, refuses unknown fields,
  another format, data after the list, relative paths and option values `named-compilezone`
  doesn't take (they become its arguments), and a list made for other `ZONES_FILE`, `CHROOT` or
  `VIEW` values (until the helper ran after the config changed). A missing list, or one with
  `error`, fails the listing, so D-14 (a) holds: no inventory and no deletions from it. Zone files
  are still read by the agent itself, through the D-22 ACLs, exactly as before; their
  fingerprints, `$INCLUDE` checks and `named-compilezone` runs are unchanged.
- **ACLs.** The plan no longer grants anything on named.conf or its includes; they are all in
  `Skipped`, so `fix-acls` strips the agent's entry from them (with `setfacl -n -x`). The ACL
  watcher still watches their directories, so a zone file written before the zone is declared is
  planned after named.conf changes, but no longer has them in `ReadWritePaths=`. A zone whose file
  is named.conf or an include, or that `$INCLUDE`s one, is refused rather than made readable: the
  agent must never need a file of named's configuration.
- **The inline-key refusal is gone** (enrol, the ACL plan, `--check`). Enrol parses named.conf
  as root before contacting PanelDNS (an unparsable one still stops it) and prints one line naming
  the key statements, which no longer matter to the agent.
- **Keys the mode gives everyone.** No ACL takes away what the "other" bits give, and Plesk's
  named.conf is 0644, so the agent user can read the key outside its unit as any local user can
  (measured; so can `rndc.conf`, also 0644). The agent's unit gets a drop-in,
  `30-paneldns-named-keys.conf`, with `InaccessiblePaths=` for named's config files that hold a
  key (`ACLPlan.Inaccessible`): the file's directory when it is inside the chroot and holds
  nothing the agent reads (no planned file, zone or traversed directory in or below it, not
  named's directory), else the file. *Measured on Plesk*: a mount on the file itself lasted only
  until Plesk's next DNS change. Creating a domain rewrote named.conf (the same inode number
  afterwards), and the running service's mount was gone within 3 seconds: its probe read the
  file. So a file-level mount protects a running agent only until the panel replaces the file; a
  mount on the directory (`/var/named/run-root/etc`) doesn't depend on the files in it. Outside a
  chroot the directory is `/etc` or the like, which holds what every process needs, so only the
  file is hidden there. The ACL plan warns about such a file, saying to make it 0640 with named's
  group (`chmod o-r` alone would stop named re-reading it on a reload where the file is
  `root:root`). The unit also makes the chrooted `rndc.conf` paths inaccessible (`/etc/rndc.conf`
  is Plesk's link to one).
- **Upgrade** (no re-enrolment). On an enrolled server postinstall runs, before restarting the
  agent: `export-zones --if-enrolled --no-units` (the list), `fix-acls --strip-only --no-units`
  (only takes the agent's entries away, so it adds nothing on a server enrolled with `--no-acl`),
  and `update-units` (the zone helper's watch list and the key drop-in); then, where the agent is
  enabled and a zone list was written (a BIND source), it enables and starts
  `paneldns-agent-zones.path` and `.timer`. Removal disables them and deletes their drop-ins and
  the key drop-in. **Downgrade** to 0.1.13 or earlier needs `fix-acls` by hand (those versions
  read named.conf themselves), and they refuse a named.conf with a key.

**Alternatives.** Letting the ACL watcher write the list: it already runs as root on named.conf
changes, but it needs `CAP_FOWNER` and `CAP_FSETID` and writes named's files, and it isn't
enabled with `--no-acl`; the list needs neither. A list under root's `/var/lib` (a
`StateDirectory=` of the helper's own) would avoid the agent-owned parent altogether, but the
accounts export already has the checked pattern, the agent's unit already mounts its sibling
read-only, and purge already removes the state directory. Passing the agent a filtered
named.conf would keep the agent parsing a file root rewrote, with every statement but keys; the
list is smaller and has nothing to filter.

**Tests.** `internal/zonelist`: the list from Plesk's real named.conf (inline key, `controls`), a
cPanel-style one with a key-only include, a key inside a view, `named-checkconf -p` output and a
DirectAdmin-style include with a key and zones holds no secret, key name, algorithm or `controls`
and no field but its own; views (default rule and `VIEW`), zones only in other views, chroot
paths, journals, formats, includes, patterns and an unreadable include survive the round trip;
errors give no zones; the same input gives the same bytes; `Parse` refusals; the zone cap. Linux:
modes under `UMask=0077`, an unchanged list not rewritten (same inode), a `zonelist/` the agent
user owns, writable by others, a file or a link, or a link as the state directory, refused and the
link's target untouched; links at the file and temporary names replaced; the directory swapped
for a link after the check or after it was made; `Remove` likewise; a FIFO at the list refused by
the agent's read. `internal/source`: the agent lists from the list with named.conf and the key
unreadable, reads the zone, and refuses a list made for another config, an error list and a
missing one. `internal/enrol`: no config file among the grants, all of them stripped, keys
accepted everywhere and listed, config files used as zone data refused, enrol going on to
PanelDNS with an inline key but not with an unparsable named.conf, `--strip-only` removing without
granting, the inaccessible paths per layout. `cmd`: `export-zones` from Plesk's tree (no secret in
the list, unchanged not rewritten, a new zone listed, an unparsable named.conf, another source,
non-root), `--no-units`, a foreign `zonelist/`, the units, `.goreleaser.yaml` and the maintainer
scripts agreeing, and `update-units` writing both drop-ins. CI: `test-service.sh` (EL8, EL9)
starts the helper without a named.conf (its own error, not a sandbox failure) and with one holding
an inline key (the list's owner and modes, no key material, the agent user reads it but not
named.conf, can't write it or create files beside it); the path unit adds and drops a zone; an
upgrade of an enrolled server writes the list, removes the agent's ACL on named.conf, enables the
units and writes the key drop-in; the agent's sandbox can't read a 0644 named.conf through that
drop-in; and the helper's sandbox probe shows `CapBnd 0000000000000004`, only `zonelist/`
writable, named.conf readable and no `AF_UNIX`. The integration workflow's ACL-only test reads the
zones from the list as the agent user with named.conf and the rndc key unreadable, and a step runs
the helper's units against a named.conf.

**Residual risk.** On a server whose named.conf (or an include) holding a key is readable by
everyone and lives outside a chroot, the agent's unit hides only the file, until the panel
replaces it; outside its unit the agent user reads it like any local user. That is the panel's
mode, which enrol and `fix-acls` report. The list lags named.conf by the settle time (about four
seconds measured on Plesk), or up to ten minutes for a change the path unit doesn't watch (an
include moved to a new directory): a new zone is synced late, and a removed one keeps its last
content at PanelDNS meanwhile, never counted as deleted early.

## D-46 Settle window for zone files; PowerDNS zones re-read without a serial change (D-11, D-14, D-36)

**Question** (lab regression, 2026-11-30). Two panels change a zone in ways the D-11
fingerprint handles badly.

- *HestiaCP writes zone files in place, a record at a time.* `update_domain_zone`
  (`/usr/local/hestia/func/domain.sh`, about line 579) truncates the file with `> "$zn_conf"`
  and appends one record per loop iteration; an edit of a 23-record zone took 7.3 s. The engine
  saw the fingerprint (size and mtime) change and read at once: in 60 `read-zone` calls during a
  `v-add-dns-record`, 50 read the old complete zone, 7 failed in named-compilezone ("has no NS
  records") and 3 were *accepted* with only the SOA and one NS (already carrying the new serial),
  which would have been pushed and served without the zone's A, MX and TXT records until the next
  change.
- *CyberPanel never bumps the SOA serial.* The PowerDNS API source's fingerprint was
  `s=<serial>;e=<edited_serial>` only; CyberPanel's record add and delete write PowerDNS's
  database directly and left both at 1, so its edits waited for the next RESYNC (6 hours).

**Decision.**

- **Settle window (BIND).** A zone whose file, journal or any file it `$INCLUDE`s was changed
  less than `ZONE_SETTLE` seconds ago (default 3, 0 turns it off, at most 60) is not read on this
  scan: the read answers `source.ErrUnsettled`. "Changed" is the later of mtime and ctime; ctime
  can't be set back by a writer, so `touch -d` doesn't make a file look settled. A file time more
  than the window in the future is a clock set back, not a write, and doesn't hold the zone. The
  clock is injectable (`BIND.Now`).
- **Re-stat after the read.** Whatever the window, the size, mtime, ctime, device and inode of
  the zone file, the journal and each `$INCLUDE` are taken before the read and compared after it
  (named-compilezone's run, or the built-in parser's); any difference, a file that appeared or
  went away included, discards the read as `ErrUnsettled` ("changed while it was read"), also
  when the read itself failed (the "no NS records" case). A file renamed into place has a new
  inode and counts as a change. A zone file missing before and after is still the read error it
  always was.
- **What the engine does with `ErrUnsettled`.** Nothing changes for the zone: its last
  fingerprint, hash, acknowledgement and error stay, so it is neither pushed from a half-written
  file nor reported, and it stays in the listing, so it is never counted as deleted (D-14: a
  deferral is not a disappearance). The next scan comes `DeferredRescan` (10 s) later instead of
  a whole `INTERVAL`. A zone whose files keep changing for `MaxDeferral` (5 minutes, such as a
  zone with constant dynamic updates) is reported as a read error ("its files have kept changing
  for ...", keeping its last content at PanelDNS) and goes back to the normal interval; it is read
  as soon as it is still for the window. A zone that needed a re-read for its push (cache miss) is
  skipped for that cycle the same way.
- **The write-back's conflict check** (D-36, D-44) reads through the same path. It waits for an
  unsettled zone, looking again every second for up to 20 s; past that it answers the edit
  `conflict` ("the zone is being changed on the panel right now; try the edit again"), never
  checking an edit against a half-written zone. On cPanel the root helper's read is
  `read-zone` in the agent's sandbox: `read-zone` waits the same way and marks this case with
  `read-zone: changing:`, which the helper turns into the same conflict.
- **PowerDNS API zones are re-read on a schedule** (`PDNS_REREAD`, seconds, default 180, 0 for
  serial changes only, else 30 to 86,400). The PowerDNS API has no change marker other than the
  serials: the zone object carries `serial`, `notified_serial` and `edited_serial`, and no change
  counter, ETag or content hash
  ([zone.html](https://doc.powerdns.com/authoritative/http-api/zone.html); GET
  `/servers/{id}/zones` takes `dnssec=false`, which the agent sends, to make the listing "a lot
  faster"). So the fingerprint also carries a re-read slot, `;r=<n>`, that changes once a period:
  each zone's periods start at an offset of its own (an FNV hash of its name), so a scan re-reads
  about `zones × INTERVAL / period` zones rather than all of them at once. A serial change is
  still read on the next scan. The canonical hash comparison (D-11) stops a push when the re-read
  finds nothing new, so the cost is one export (`GET .../zones/{id}/export`) and a parse per
  re-read. With many zones the period stretches so that no more than 600 zones are re-read a
  minute on average (1,800 zones or fewer keep 3 minutes; 10,000 zones about 17 minutes;
  60,000 zones 100 minutes), always below RESYNC's 6 hours. Upgrading changes every PowerDNS
  zone's fingerprint once, which only re-reads it.

**Alternatives.** Fingerprinting PowerDNS zones from their RRsets (`GET .../zones/{id}` with
`rrsets=true`) costs the same as the export it would avoid; `rrsets=false` returns no content
marker. Waiting for HestiaCP's lock (`$HESTIA/data/queue`, or a `flock` on its user directory)
would tie the agent to one panel's internals; the window works for any panel that writes in
place. A longer default window would delay every edit; 3 s is ten times HestiaCP's measured gap
between appends (0.3 s).

**Tests.** `internal/source`: the window defers a just-written zone file, journal and include,
reads after the window, ignores a clock set back, and is off at 0; a read during which the file
changed is discarded whether named-compilezone succeeded or failed, and the next still read is
taken; a missing zone file is still a read error; a zone file truncated and rewritten one record
at a time by another goroutine (the test's clock, 0.3 s an append) is never read half-written.
Linux: ctime holds a file whose mtime was set an hour back; a file renamed into place during the
read is a change; the same goroutine rewrite on a real file with the real clock. `internal/engine`:
an unsettled zone keeps its state, isn't pushed, reported or deleted and asks for an early
rescan; one that never settles is reported after `MaxDeferral`; a PowerDNS zone whose serials
stay at 1 is pushed within the period after a record is added, and re-reads that find nothing
push nothing. `internal/source`: every zone's re-read slot changes once a period, spread over it;
the period scales with the zone count. `cmd`: the write-back's read waits out an unsettled zone,
answers `ErrZoneChanging` past the wait, the helper recognises `read-zone`'s marker, and Verify
answers `conflict`.

*Measured on the HestiaCP lab box* (Debian 12, 2026-11-30; a 23-record zone, edits of 8.0 to
8.6 s with `v-add-dns-record`), with `internal/engine/panel_lab_test.go`'s `TestLabReadLoop`, which
reads the zone as a push does (`engine.Prepare`), as the agent user, every 150 ms during the edit:
with `ZONE_SETTLE=3`, 270 reads over four edits gave 20 accepted (all complete: the old zone
before the edit started, or the new one with its record, 3 s after it ended), 250 put off and
none failed; with `ZONE_SETTLE=0`, the re-read check alone, 60 reads during one edit gave 5
accepted zones with only the SOA and one NS. HestiaCP's file is still for about 0.3 s between
appends, far longer than a read takes, so the check after the read rarely sees a change: the
window is what holds. `read-zone` started 1 s into an edit returned after 12 s with the complete
new zone (the write-back's wait).

**Residual risk.** A panel that pauses for longer than the window in the middle of rewriting a
file, and writes nothing during the agent's read, can still be read half-written; 3 s is ten
times HestiaCP's measured gap, and `ZONE_SETTLE` can be raised. A zone changed continuously
(dynamic updates every few seconds) is read only in a quiet moment and is reported after five
minutes. PowerDNS zones edited without a serial change reach PanelDNS within the re-read period
(3 minutes by default, longer on servers with more than 1,800 zones), not at once.

## D-47 CyberPanel's domain owners from its database; portal edits there (D-20, D-36, D-41, D-42)

**Question** (owner, 2026-11-30). Make portal edits work on CyberPanel. D-36 had them answer
`unsupported` on panels without an owner file, and CyberPanel has none: which account owns a
domain is only in its MySQL database. And the edit must leave the records CyberPanel's own, visible
and editable in its DNS editor.

**Decision.**

- **Where the owners come from.** CyberPanel 3.0 (build 10, AlmaLinux 9, measured) records an
  account per DNS zone (PowerDNS's `domains` table, with CyberPanel's `admin_id`, set when the zone
  is made for a website or child domain), per website (`websiteFunctions_websites.admin_id`) and
  per child domain (through its website). Its `cyberpanel` CLI was considered first: it is
  documented and cheap (`listWebsitesJson`, 0.6 s), but lists websites only, not child domains or
  the zones made for them, and it runs CyberPanel's Python from `/usr/local/CyberCP`, whose
  site-packages the `cyberpanel` user owns. The helper instead runs the server's own
  `mysql`/`mariadb` client (found in the system directories, root-owned, D-31) as root with
  root's option file (`/root/.my.cnf`, which CyberPanel's installer writes; `HOME=/root`, nothing
  else from the environment), so it never reads, passes or stores a password, and asks one
  read-only transaction (`owners.CyberPanelQuery`) for zone, website and child-domain owners. A
  website's owner wins over its child domain's, which wins over the zone's `admin_id`: CyberPanel's
  "modify website" changes the website's owner but not its zone's. Rows whose domain or user the
  agent can't pass on are skipped and counted; any other output is refused, as is more than
  1,000,000 domains or 64 MB.
- **The export.** `paneldns-agent export-owners` (root; refused otherwise) writes the result as
  an ordinary owner file ("domain: user", sorted, a header line) to
  `/var/lib/paneldns-agent/owners/domainowners`, the pattern of the zone list (D-45) and the
  account email export (D-41, D-42): `owners/` is `root:paneldns-agent` 0750, made by the package
  (`prepare-state`, an nfpm directory entry), opened without following a link and checked on its
  descriptor (root's, writable by nobody else); the file 0640, written as a new file (`O_EXCL`,
  exact mode, no inherited ACL), its group set on its descriptor, renamed into place, and only
  when its bytes change. On any other panel the helper removes the export. Its unit,
  `paneldns-agent-owners.service`, started every five minutes by `paneldns-agent-owners.timer` and
  once by enrol: `CAP_DAC_READ_SEARCH` only, `Group=paneldns-agent`, `ProtectSystem=strict` with
  only `-/var/lib/paneldns-agent/owners` writable, `ProtectHome=read-only` (root's option file),
  `PrivateNetwork=yes` and `RestrictAddressFamilies=AF_UNIX` (the client reaches MySQL by its
  socket only), and the usual kernel and system call filters. The agent's unit has `owners/`
  read-only. Not `StateDirectory=` (D-42).
- **How the agent uses it.** Enrol on CyberPanel writes `OWNERS_FILE=` that path (owners.Detect),
  runs the helper before the self-check and enables the timer (`--no-start` prints the command).
  The agent reads it like any owner file: zones are pushed with their owner, and a portal edit's
  owner is checked against it (D-36). The ACL plan never grants anything in the state directory,
  so the export is read through its group, never through an ACL root set there.
- **Portal edits on CyberPanel go through CyberPanel's own CLI, as root** (owner's decision,
  2026-11-30, after the first version of this decision made them through the PowerDNS API and the
  lab showed why not: below). As on cPanel (D-36, D-42), the agent checks the edit (owner gate
  against the export, type allowlist, values, expiry, replay, caps) and spools it; the root
  helper (`apply-writebacks`, `paneldns-agent-writeback.path`) checks everything again, keeps its
  own replay set and caps, reads the zone as the agent user for the conflict check (D-44), and
  makes the edit with `/usr/bin/cyberpanel` (`writeback.CyberPanel`): by its checked absolute path
  (D-31), an argument vector, no shell, `PATH`, `HOME=/root` and a UTF-8 locale only, every value
  one `--key=value` argument (so argparse can't take a value starting with `-` for an option).
  CyberPanel's CLI has no edit function, so an edit is `deleteDNSRecord` then `createDNSRecord`,
  and a create that fails or doesn't read back puts the deleted record back as CyberPanel stored
  it. Every change is read back with `listDNSJson`: the row must hold exactly the value passed, and
  read as the edit. The record to change or delete is found in `listDNSJson` by its canonical form
  (CyberPanel's unquoted TXT read as one string, names without a dot as absolute, MX and SRV
  priority from its own column); one CyberPanel doesn't list (made outside its editor) is refused.
  The helper runs CyberPanel's own root tool: CyberPanel's Python under `/usr/local/CyberCP`, with
  site-packages the `cyberpanel` user owns. That is CyberPanel's trust boundary, not the agent's:
  CyberPanel runs the same code as root itself.
- **What the CLI does, read in its source** (`cli/cyberPanel.py`, `plogical/dnsUtilities.py` on
  CyberPanel 3.0 build 10; the commands are those of https://cyberpanel.net/docs, Command Line
  Interface): `createDNSRecord` stores name and content exactly as given, sets CyberPanel's
  `domainOwner_id`, bumps the SOA serial and prints `{"success": 1, ...}` (or 0 and a message;
  the exit status is 0 either way). It adds nothing, and still prints success, when a record of the
  same name, type and content exists, and for every type but TXT and MX when any record of that
  name and type exists, so the helper refuses a second A, AAAA, CNAME, SRV or CAA of a name before
  calling it (`refused_by_panel`) and treats adding a record already there as done. It picks the
  zone itself, from the name's registrable domain (`tldextract`), not from `--domainName`: for a
  zone below another (a `sub.example.com` zone next to `example.com`) the record would land in the
  parent, so a create that isn't in the zone afterwards is looked for in the parent zones, removed
  there, and refused. `deleteDNSRecord` removes one row by id; `listDNSJson` prints a JSON string
  holding the zone's rows CyberPanel manages.
- **Values.** The helper passes the record's canonical rdata as PowerDNS's database holds it: names
  without the trailing dot, MX and SRV priority as `--priority`, TXT in quoted presentation form,
  which PowerDNS parses as a zone file would. *Measured*: `"say \"hi\" now"`, `"a&b;c%d e"`,
  `"back\\slash"`, `"caf\195\169 \226\156\147"` (UTF-8 text as escapes), `"-leading dash"`
  and a 300-byte value as two strings were stored exactly and served by `dig` as the edit said; an
  unquoted value is served as one string. More than 1,000 characters (CyberPanel's `content` column
  is `varchar(1000)`) or a control character is refused as `invalid`.
- **Why not the PowerDNS API.** The first version of this decision made CyberPanel's edits through
  the API the agent reads zones with (REPLACE, then PRUNE and EXTEND). Measured: any API change of a
  record set rewrites all of its rows, and the new rows have CyberPanel's `domainOwner_id` NULL, so
  they drop out of CyberPanel's DNS editor and `listDNSJson`, untouched siblings of an EXTEND
  included; and a PRUNE of a TXT CyberPanel stored without quotes answers 204 and removes nothing.
  That code is gone: no server writes through the PowerDNS API now, and a PowerDNS server without a
  panel answers `unsupported`, as Plesk, HestiaCP, ISPConfig, Virtualmin, DirectAdmin and plain
  BIND do (D-36).
- **The helper's unit** needed no change for CyberPanel. Measured with strace inside its sandbox
  (`systemd-run` with its settings, `ptrace` allowed for the trace only): the CLI writes no file,
  connects to MySQL over `/var/lib/mysql/mysql.sock`, and tries to fetch the Public Suffix List
  from `publicsuffix.org` and GitHub, which `IPAddressDeny=any` stops (its DNS queries to the
  server's resolver go unanswered); `tldextract` then uses the copy it ships with. A create took
  1.7 s in the sandbox (0.7 s outside), each edit 3 to 4 s with the read-backs. The unit has
  `owners/` read-only. CyberPanel's Cloudflare sync, where a panel uses it, isn't reached from
  this sandbox (no internet): such an edit is in CyberPanel and served by PowerDNS, not synced to
  Cloudflare by this path.

*Measured on the CyberPanel lab box* (2026-11-30; a test user and a website `example.net`
made with the CLI, the PowerDNS API on for the test only: the agent reads zones through it). The
owner export listed `example.net` under the test user and CyberPanel's own zones under `admin`,
written by the helper in its unit's sandbox and readable but not writable by the agent user. The
round trip (`cmd/paneldns-agent/writeback_lab_test.go`: the agent's own applier, zone read and
owner file and an in-memory PanelDNS, the agent user spooling to the real state directory; the
root helper, the lab build, started in `paneldns-agent-writeback.service`'s sandbox whenever the
inbox filled, as the path unit does): an edit for another account `not_owner`; the six TXT values
above added, a TXT at the apex and an A record added, changed and deleted, and CyberPanel's own
unquoted `_dmarc` TXT changed, all `applied` in 2 to 4 s each; a second A at the apex
`refused_by_panel`. Every row the helper made had `domainOwner_id` set and was in `listDNSJson`;
`dig @127.0.0.1` served each value as the edit said; the apex's A and SPF rows CyberPanel made kept
their ids and content throughout; no row was left with `domainOwner_id` NULL. A record added with
`cyberpanel createDNSRecord` outside the agent left the zone's serial at 1 through the API
(`serial`, `edited_serial`; D-46), and a new zone was served by PowerDNS only after its zone cache
refreshed (5 to 15 minutes).

**Tests.** `internal/owners`: the query's output parsed with the website > child domain > zone
precedence, case and trailing dots, bad names and users skipped, other output refused, the result
read back by the owner file parser; Detect gives the export on CyberPanel. Linux: modes under
`UMask=0077`, an unchanged export not rewritten, the agent reads it through `owners.File`,
`RemoveExport`, an `owners/` the agent user owns, writable by others, a file or a link refused and
the link's target untouched, a link at the file replaced. `cmd`: `export-owners` writes the owners
from a fake database answer, keeps the last export when the query fails, removes it on another
panel without asking a database, refuses non-root; the unit, timer, package entries and preremove
agree; CyberPanel and cPanel spool, PowerDNS without a panel and HestiaCP answer `unsupported`.
`internal/writeback`, against a fake CLI that behaves as CyberPanel's was read and measured to: the
tricky TXT values stored exactly in quoted form beside the panel's unquoted ones, with a list,
create and list; an edit as delete and create, of the panel's own unquoted TXT too; an MX found by
its priority; MX, SRV and CNAME passed without the trailing dot and with the priority in its own
argument; a second A refused before the CLI runs; a record already there not added again; more than
1,000 characters refused; a failed create rolled back; a record CyberPanel put in the parent zone
removed there and the old one put back; every argument `--key=value`. `internal/enrol`: the ACL
plan grants nothing in the state directory for the export. CI: `test-service.sh` starts the
helper's unit (not a CyberPanel server: it removes the export and says so).

**Residual risk.** The helper runs as root with root's MySQL access, which can write anything in
CyberPanel's database; what it runs is fixed (one read-only transaction, by argument vector) and
it has no network and no capability but `CAP_DAC_READ_SEARCH`. The owner file the agent checks
edits against is root's, so the agent user can't change who owns a zone; a compromised agent can
decides what it spools, within the root helper's own replay set and caps (D-36, D-42). The
write-back helper runs CyberPanel's CLI as root, which trusts whatever the `cyberpanel` user can
change in CyberPanel's site-packages; CyberPanel itself runs that code as root. Owners lag
CyberPanel by up to five minutes: an edit for a website moved to another account in that time is
checked against the old owner.

## D-48 named.conf read only when it holds still; a zone gone from one listing is not yet deleted (D-14, D-45, D-46)

**Finding** (ISPConfig and Virtualmin lab retest of 0.1.14, 2026-12-01; ISPConfig 3.3 and
Virtualmin on Debian 12). ISPConfig rewrites `/etc/bind/named.conf.local`, where it declares every
zone it manages, *in place* on each DNS change: the file is truncated and written again, not
written to a temporary file and renamed. `export-zones` (D-45) read named.conf and its includes
with no check that they held still, so a read in the truncated moment would write a zone list
without any of ISPConfig's zones. The agent's empty-inventory guard (spec 7.4) only stops a
listing that lost its zones while named is *not* running, so on a healthy server the agent would
have reported every one of those zones deleted, until the next helper run or full scan put them
back. 2,537 back-to-back `export-zones` runs over 55 rewrites didn't catch the moment (the rewrite
takes well under a millisecond), but nothing ruled it out. Virtualmin writes zone files to a
temporary file and renames it into place, twice per edit about 20 ms apart; D-46's settle window
and re-stat already cover that.

**Decision.**

- **The zone list helper reads named.conf only when it holds still.** Each config file (named.conf
  and every include) is stamped (size, mtime, ctime, device, inode; `internal/filestamp`, shared
  with D-46) just before it is first read, and every include pattern's matches are noted; after the
  parse every file is stamped again and every pattern matched again. Any difference, a file that
  appeared or went away included, means the read is discarded (`zonelist.ErrUnsettled`), as does a
  config file changed less than a settle window ago: `ZONE_SETTLE`, but never under 1 s
  (`ZONE_SETTLE=0` turns the window off for zone files only: a truncated named.conf that looks the
  same before and after its read is caught only by the window). The helper waits what the read
  asks for (until the file has been still for the window, or the window after a change during the
  read) and reads again, for up to 30 s in all. If named.conf never holds still that long, the zone
  list written last is kept and the helper says so; the path unit runs it again on the panel's
  next write, and the timer within ten minutes. With no list written yet it writes nothing and
  fails. `update-units` leaves the watch list as it is on such a read, and `--check` before
  enrolment reports it.
- **A zone that disappears is reported deleted only when a second listing agrees.** The engine
  keeps a zone that is missing from a listing as it was (its hash and acknowledgement, so it stays
  in inventories, and the heartbeat's zone count) and neither pushes nor deletes it; the next scan
  comes `DeferredRescan` (10 s) later instead of a whole `INTERVAL`, and only if that listing, of a
  scan starting at least `DeletionConfirm` (10 s) after the first, still lacks the zone is it
  reported deleted (and dropped from the next inventory). A zone back in the listing in between is
  as if it had never gone. This is the agent's side of what PanelDNS's own settle window does with
  deletions: one observation of an absence is not a deletion. It also covers a list written from a
  named.conf whose writer paused mid-write for longer than the window, which no window can tell
  from a finished one.

**Alternatives.** Watching ISPConfig's own lock, or its cron's run, would tie the helper to one
panel's internals. Making the engine compare the zone list's own write time (two listings of the
same zones.json agree trivially) needs a format change the agent and helper would have to agree on
during upgrades; the time between the two listings plus the helper's own check gives the same
protection. A longer deletion delay would only delay real deletions further; 10 s is above the
helper's settle wait (2 s) and the window (3 s by default).

**Tests.** `internal/zonelist`: a named.conf.local truncated between its stamp and its read and
written back before the re-stat is discarded with nothing written; a file truncated before its
stamp (same before and after) is held by the window, and read once still for it; a clock set back
doesn't hold it; an include pattern gaining a file during the read and an include removed after
its read are changes; a simulated ISPConfig writing named.conf.local back in pieces at random
moments during 3,000 reads (seeded, every interleaving reachable): every list fit to write has every
zone. `cmd`: `export-zones` reads again after the wait asked for, keeps the list written last when
named.conf never holds still (unchanged, byte for byte), writes nothing and fails with no list yet.
`internal/engine`: twenty zones gone from one listing (with an inventory due) are neither deleted
nor left out of the inventory, and back in the next listing nothing is deleted; two listings at
least `DeletionConfirm` apart delete, one sooner doesn't; a missing zone waiting to be pushed is not
pushed from the cache.

**Also from the retest.**

- `--check` before enrolment (run as root, no identity yet) now runs enrol's own detection as root
  (`enrol.DetectAll`, which reads pdns.conf, named.conf and `/proc`), shows the detected panel and
  the values enrol would write (`enrol.PlannedValues`: `ZONE_SOURCE`, `ZONES_FILE`, `CHROOT`,
  `PDNS_API_URL`, `PDNS_API_KEY_FILE`, `OWNERS_FILE`; never the PowerDNS API key), and checks those
  in place of the shipped template's. Root also reads the detected named.conf as the zone list
  helper would and passes on only the zone count, the view or the error; the check run as the agent
  user gets all of it as one base64 argument, so nothing in it is expanded by `systemd-run`. The
  template's `OWNERS_FILE=/etc/userdomains` (cPanel's) is no longer a failure on other panels, nor
  `ZONES_FILE=/etc/named.conf` on Debian, whose named reads `/etc/bind/named.conf`; the ACL
  watcher, the zone list helper, the unit drop-ins and the enrolment itself are not checked
  before enrol sets them up. `export-zones` run by hand before enrolment with a `ZONES_FILE` that
  doesn't exist also names the named.conf enrol detects (the list it writes still says
  named.conf can't be read; the helper's unit, `--no-units`, doesn't run the detection).
- The lab harness (`internal/engine/panel_lab_test.go`, build tag `lab`) reads zones as the agent
  does, from the root helper's zone list (`PANELDNS_LAB_STATE_DIR`), not by parsing named.conf as
  the agent user, which worked only where named.conf is 0644. `TestLabWriteback` expects the
  documented answer on panels the agent doesn't write to (failed, `unsupported`; D-36).

## D-49 One signature on the YUM metadata; the self-check after enrol; PowerDNS on cPanel (D-40, D-45, D-46)

**Found** on a full cPanel & WHM server (cPanel 138.0.28, AlmaLinux 10.3, systemd 257), 2026-12-03,
with agent 1.0.0.

**1. EL10 refuses the two-signature `repomd.xml.asc`.** `dnf install paneldns-agent` stopped at the
metadata: "repomd.xml GPG signature verification error: Error during parsing OpenPGP packets:
Parsing an OpenPGP packet: Expected a bare OpenPGP signature, but it's followed by a Signature
Packet". EL10's librepo verifies through rpm's OpenPGP code (Sequoia), which takes exactly one
signature packet; EL8 and EL9 (librepo with GPGME) walk all of them (D-40). The keys and the rpm's
own RSA signature were fine (`rpm -K`: digests signatures OK).

**Decision.** `repomd.xml` is signed with the RSA key only. It is the key `paneldns.repo`'s
`gpgkey=` names since D-40, and EL8, EL9 and EL10 all verify it. `publish.sh` refuses metadata
holding more than one signature packet, and checks that the one is a good RSA signature. The APT
metadata, `.deb` and `SHA256SUMS` stay on the Ed25519 key.

**Cost.** D-40 kept the Ed25519 packet only for servers whose `.repo` was written before D-40
(`gpgkey=` naming `gpg.key`): their metadata check now fails until they fetch the current `.repo`
and the RSA key once, the commands INSTALL.md already gave them for the RSA-signed packages. Before
launch these are lab servers only. Two files (a second `repomd.xml.asc` name) aren't possible:
librepo reads only `repomd.xml.asc`.

**Tests.** The signed-repo CI job builds a `dual-signed/` tree (D-40's format) and shows EL8 and
EL9 accepting it and EL10 refusing it; installs with `repo_gpgcheck=1` on AlmaLinux and Rocky
Linux 8, 9 and 10; and shows a pre-D-40 `.repo` refused, then working after the INSTALL.md
migration. The packages job installs, upgrades, removes and runs the services on EL10.

**2. enrol's self-check failed on a fresh install.** Every visible line was OK, but the result was
FAILED; a `--check` six seconds later passed. enrol runs `fix-acls` on the zone files about a second
before its self-check, which changes their ctime, and the check's sample read refused each zone as
"changed less than 3s ago; it is read on a later scan" (D-46), reporting it as a failure. That is
not a failure: the service reads such a zone on its next scan.

**Decision.** The check waits once for the settle window plus half a second (at most 10 s) and
reads the unsettled zones again; a zone still being written after that is a warning. Other read
errors stay failures.

**3. `--check` warned "DNS server unknown" on cPanel.** cPanel's default nameserver is PowerDNS with
`launch=bind` and `bind-config=/etc/named.conf`; named is stopped. Running looked only for named.
The agent can't read pdns.conf (0600, named's), so the root zone-list helper, which can, records
`powerdns_bind: true` in the zone list when pdns.conf's `launch` names `bind` (or `bind:<name>`,
also through `launch+=`) and `bind-config` is the named.conf the list was made from (not in a
chroot). With that flag, an active `pdns.service` (or Debian's `pdns-server.service`) is the
running DNS server; named still wins when it runs. An active pdns without the flag proves nothing
about these files and isn't counted.

**Compatibility.** The zone list is parsed strictly (unknown fields refused), so 1.0.0 refuses a
list carrying `powerdns_bind` ("unknown field"), checked on the lab box. The field is written only
when true. On an upgrade the package's postinstall writes the list with the new binary and
restarts the agent seconds later: an agent still running the old code that scans in between fails
that one listing, which deletes nothing (a failed listing is no listing, D-48). On a downgrade the
older package's postinstall rewrites the list without the field.

**Verified on the lab box** (test build, 2026-12-03, read-only apart from the zone list its timer
rewrites anyway): `export-zones` wrote `powerdns_bind: true`; `--check` right after every zone
file's mode was set to itself (a ctime change, as fix-acls makes) read every zone OK and named
"PowerDNS: systemd unit pdns.service is active, and its bind backend reads this named.conf"; the
list was then rewritten by the installed 1.0.0 and the test binary removed.

## D-50 Hybrid Ed25519 + ML-DSA-65 request signatures (D-19, D-35; PanelDNS PSYNC-PQ-SIG-01)

**Why.** Every request already travels inside TLS with the hybrid `X25519MLKEM768` key exchange,
so recorded traffic is safe from a future quantum computer. The request signature is not: a
quantum computer that could forge Ed25519 could push zones as any agent whose public key it has.
A signature only has to hold when it is checked, so this is not urgent, but Go 1.27 has
`crypto/mldsa` (FIPS 204) and PanelDNS's image has OpenSSL 3.5, so both sides can do it now.

**Decision.** Hybrid, not a switch: every signed request carries the Ed25519 signature as before
and an ML-DSA-65 signature of the **same signing string** (`X-PanelDNS-Signature-MLDSA`), and a
server that holds the source's ML-DSA key checks both. A forger then has to break both
algorithms. Details:

- **ML-DSA-65** (FIPS 204 security category 3): 1952-byte public key, 3309-byte signature
  (4412 characters of base64, well inside nginx's 8 KB header line and every proxy limit we use).
  ML-DSA-44 would be smaller; 65 matches the category of the TLS key exchange's ML-KEM-768.
- **Pure ML-DSA, empty context.** PHP's OpenSSL binding (`openssl_verify(..., 0)`) can't pass a
  context string, so the server could not check one. Domain separation comes from the signing
  string itself.
- **Hedged signing** (Go's default `Sign`), as FIPS 204 recommends. The shared vector uses
  deterministic signing so it can be reproduced; a server never compares signatures byte for byte.
- **The key file** is the 32-byte seed in PKCS #8 (RFC 9881's seed form), `agent-mldsa.key`, 0600,
  checked like `agent.key`. OpenSSL 3.5 reads it, so an operator can print the public key.
- **Upgrade without touching the server.** An agent enrolled before 1.1.0 has no ML-DSA key.
  The service makes one at its first start (never as root: a root-owned file would be unreadable
  to the service) and signs every request with both keys at once; a server that holds no ML-DSA
  key ignores the header. A heartbeat answer with `"mldsa": false` makes the agent register the
  key with `POST /mldsa-key`, signed with the current Ed25519 key and with the new key, which is
  the proof that the agent holds it. Sending the same key again is fine (a lost answer); the
  answer is recorded in `identity.json` (`mldsa`).
- **Rotation** of a hybrid server replaces both keys in one `/rotate` (D-19's recovery applies to
  both: `agent-mldsa.key.next` is written before `agent.key.next`, renamed before it, and the
  probe signs with both new keys). A server whose key PanelDNS doesn't hold yet rotates Ed25519
  only; PanelDNS refuses a key there (`409 mldsa_not_registered`).
- **No downgrade.** Once PanelDNS holds a server's ML-DSA key it refuses a request without a valid
  ML-DSA signature. Until then the Ed25519 key alone can register an ML-DSA key: that window is
  the upgrade path, and PanelDNS closes it with a cut-off date (off by default) after which
  Ed25519-only agents, their enrolments and `/mldsa-key` are refused (`426 hybrid_required`); such
  a server is then enrolled again.

**Tests.** `TestMLDSASigningVector` (the shared vector, both halves, negatives), `state`'s key
file tests, and `cmd/paneldns-agent`'s `TestMLDSAKeyAddedByAnUpdatedAgent`, `TestRotateHybrid`
(with a lost answer), `TestRotateEd25519OnlyKeepsTheMLDSAKey` and
`TestRecoverRotationRenamesTheMLDSAKey`, against a fake that applies PanelDNS's rules. PanelDNS
checks the same vector inside its image with OpenSSL 3.5.
