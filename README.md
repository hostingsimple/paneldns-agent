# paneldns-agent

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/hostingsimple/paneldns-agent/badge)](https://scorecard.dev/viewer/?uri=github.com/hostingsimple/paneldns-agent)

The agent for **Panel Sync**, a PanelDNS feature. It runs as a systemd service on a hosting
server (cPanel, DirectAdmin, another panel, or plain BIND/PowerDNS), reads that server's own DNS
zones, and pushes every zone in full to the PanelDNS ingest API over HTTPS, with each request
Ed25519-signed.

**It only pushes.** PanelDNS never logs in to, polls or connects to the hosting server, and holds
no credential for it. The agent opens no listening socket, never writes zone files, named
configuration or panel data, and never downloads or replaces code.

This repository is public so that a hosting company can read exactly what it installs, rebuild it
and compare the result with the published packages.

> Status: released. Signed packages are published at `https://packages.paneldns.com`; the
> versions and what changed in each are in [`CHANGELOG.md`](CHANGELOG.md).

## Install

Signed `.deb` and `.rpm` packages come from `https://packages.paneldns.com`; see
[`docs/INSTALL.md`](docs/INSTALL.md). Signing key fingerprints: `gpg.key` (Ed25519; `.deb`, APT,
`SHA256SUMS`) `AAE3 B3B1 258C AAB0 ED1A  E1C3 697D 46A6 32CB 9283`, and `gpg-rsa.key` (RSA; `.rpm`
and YUM metadata, from 0.1.9; the metadata's only signature since D-49) `727B 68E4 EF86 2694 0BD8  FEE1 802A 6630 0367 7AAB`.

On the RHEL family the agent needs systemd 239 or later. RHEL, Rocky Linux and AlmaLinux 9 install
from the repository, EL8 does too from 0.1.9, whose rpms are signed with the RSA
key that EL8's rpm can read (D-40), and EL10 once the YUM metadata carries the RSA signature alone
(D-49); on EL8 the network sandbox needs cgroup v2 (see
[`docs/INSTALL.md`](docs/INSTALL.md)). EL7 (CentOS 7) is not supported, and the rpm refuses to
install there.

## How it works

1. `paneldns-agent enrol --url https://app.paneldns.example --code - <<< '<one-time code>'` (as root)
   detects the zone source and the panel's owner file, generates an Ed25519 and an ML-DSA-65
   key pair on the server, sends only the public keys with the code, grants the `paneldns-agent` user read
   access through POSIX ACLs (never group membership in `named`, `bind` or `pdns`), runs
   `--check` as that user and starts the service. It also enables `paneldns-agent-acl.path`, a
   root watcher that runs `paneldns-agent fix-acls` when the panel writes zone files, because
   panels such as cPanel create new zone files with mode 0600, which masks the agent's
   inherited ACL entry. On a BIND server it writes the zone list (below) and enables
   `paneldns-agent-zones.path` and `.timer`, which rewrite it when named.conf changes.
   `--no-acl` prints the `setfacl` commands instead; `--no-start` leaves the service and the
   watchers stopped.
2. `paneldns-agent run` (the systemd unit) scans the zones every `INTERVAL` seconds, pushes
   changed zones and deletions, sends a heartbeat, and every `RESYNC` seconds sends a full
   inventory of names and content hashes. A zone is reported deleted only when two listings at
   least 10 seconds apart both lack it, and the zone list is made only from a named.conf that
   held still while root read it (docs/DECISIONS.md D-48).
3. `paneldns-agent --check` is a read-only self-test: config and file modes, the zone source and
   view, the first five zones read and hashed, zones the agent can't read, the owner file,
   PanelDNS reachability, certificate, key, IP allowlist, clock skew, version, and whether this
   server's systemd applies the unit's sandbox (systemd 239 or later; cgroup v2 for the address
   deny list), and the agent's own address guard with what it allows. It exits 1 on any failure. `--check --zone example.com` prints one zone's canonical text and hash;
   `--json` gives the report as JSON. Run as root, it re-runs itself as `paneldns-agent`, so it
   shows the service's own access. `--upload` also sends the report to PanelDNS (the server's
   page, **Self-check**), where **Request a self-check** asks the running service for one.
   Before enrolment, run as root, it shows the panel enrol detects and the values enrol would
   write, and checks those instead of the shipped template's.

## What it reads

- **BIND** (`ZONE_SOURCE=bind`): the zones of one view (`VIEW`, else `_default`, else
  `external`, else the first view matching any client), every `type primary`/`master` zone with a
  `file`. The agent never reads named.conf or its includes, which may hold keys (stock Plesk writes
  its rndc key there): a root helper, `paneldns-agent export-zones`, parses them and writes a zone
  list with each zone's name, file, journal and reader options and nothing else
  (`/var/lib/paneldns-agent/zonelist/zones.json`, D-45), only from a read during which named.conf
  and its includes held still (D-48). Each changed zone is read with `named-compilezone` (journal applied, `$INCLUDE`
  and `$GENERATE` expanded, the zone's own `check-names` and integrity options), or with the
  built-in parser when `named-compilezone` isn't installed.
- **PowerDNS** (`ZONE_SOURCE=powerdns-api`): the local HTTP API on a loopback address, zone list
  and `/export`. Only Native and Master zones.
- System zones (`localhost`, loopback and RFC 1918 reverse zones and the like) are never sent.
  DNSSEC records (RRSIG, NSEC, NSEC3, NSEC3PARAM, DNSKEY, CDS, CDNSKEY) and private types
  (TYPE65280–TYPE65534) are stripped; a zone that had DNSKEY or RRSIG records is reported as
  signed at the source.

Design choices are recorded in [`docs/DECISIONS.md`](docs/DECISIONS.md); the wire protocol,
including the canonical zone text and content hash, in [`docs/PROTOCOL.md`](docs/PROTOCOL.md).

## Security model

- The private key is generated on the server and never leaves it (`/var/lib/paneldns-agent/agent.key`,
  mode 0600). PanelDNS stores only the public key, so a leak on the PanelDNS side can't be used to
  push zones.
- Every request is signed with Ed25519 over the method, path, time stamp, a random nonce, the
  server-issued epoch, a sequence number that only increases, and the SHA-256 of the body bytes
  as sent. Replays and reordered requests are refused by the server.
- From 1.1.0 the same bytes are also signed with **ML-DSA-65**, the post-quantum signature of
  [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) (Go's `crypto/mldsa`; the private key is
  `/var/lib/paneldns-agent/agent-mldsa.key`, mode 0600). Once PanelDNS holds a server's ML-DSA-65
  public key it requires both signatures, so a forger would have to break both algorithms. An
  agent updated from an earlier version makes the key at its first start and registers it itself,
  proving it holds it (`POST /mldsa-key`, [`docs/PROTOCOL.md`](docs/PROTOCOL.md) section 4.11):
  nothing to do on the server. A rotation replaces both keys ([D-50](docs/DECISIONS.md)).
- HTTPS only, certificate always verified. PanelDNS also refuses requests from addresses that
  are not on the server's IP allowlist; the agent says so plainly in its log and in `--check`.
- The service runs as the `paneldns-agent` user with no capabilities, `NoNewPrivileges`,
  `ProtectSystem=strict` (only `/var/lib/paneldns-agent` is writable, not its `accounts/` and
  `zonelist/` directories, which the root helpers write), `ProtectHome=yes`, a
  `@system-service` seccomp filter, no access to loopback (so not to rndc), link-local (cloud
  metadata), multicast or private and shared address ranges, the rndc key, `rndc.conf` and
  `pdns.conf` made inaccessible, and `MemoryMax=128M`; see
  [`packaging/systemd/paneldns-agent.service`](packaging/systemd/paneldns-agent.service). Enrol
  adds a drop-in with `IPAddressAllow=` for exactly the addresses in those ranges this server
  needs (the PowerDNS API, its resolvers, PanelDNS itself), one with `ProtectHome=read-only`
  only where zone data lives under `/home` (HestiaCP), and one making named.conf and any include
  that holds a key inaccessible (D-45); package upgrades rewrite them
  (`paneldns-agent update-units`). The sandbox needs systemd 239 or later, and the address deny
  list needs cgroup v2, which RHEL 8 doesn't use by default; `--check` warns where it doesn't
  apply ([`docs/DECISIONS.md`](docs/DECISIONS.md) D-38).
- The agent also enforces the deny list itself, whatever the host's systemd and cgroup setup: every
  connection it makes (to PanelDNS, the PowerDNS API, its name servers) is checked by a
  `net.Dialer` `Control` hook on the resolved address at connect time, so a name that resolves or
  rebinds to loopback, link-local or a private address is refused. It allows back exactly the
  unit's `IPAddressAllow=` (enrol's drop-in and any of your own). With `HTTPS_PROXY` set, the
  proxy's address is what is checked. `--check` reports the guard and its allow list
  ([`docs/DECISIONS.md`](docs/DECISIONS.md) D-39).
- The agent itself never runs as root. The root pieces it always uses are two oneshots. The zone
  list helper's `paneldns-agent-zones.service` (`export-zones`) reads named.conf and writes only
  the zone list, with `CAP_DAC_READ_SEARCH` only, no network and no `AF_UNIX`; see
  [`packaging/systemd/paneldns-agent-zones.service`](packaging/systemd/paneldns-agent-zones.service).
  The ACL watcher's `paneldns-agent-acl.service` (`fix-acls`) only adds the agent's read entry
  and the read bit of the mask on the files and directories enrol planned, never on named.conf,
  its includes or key files, never lowering a mask or widening anyone else's access. It runs with `CAP_DAC_READ_SEARCH CAP_FOWNER CAP_FSETID`
  only, no network and no `AF_UNIX`, and writes only to the planned paths; see
  [`packaging/systemd/paneldns-agent-acl.service`](packaging/systemd/paneldns-agent-acl.service).
- The optional root helpers are as narrow: `export-accounts` (`ACCOUNT_EMAILS=yes`) has
  `CAP_DAC_READ_SEARCH` only and no network; `export-owners` (CyberPanel) has
  `CAP_DAC_READ_SEARCH` only, no network and `/root` read-only, and runs one read-only query with
  the `mysql` client and root's own option file, never handling a password (D-47);
  `apply-writebacks` (cPanel and CyberPanel, `WRITEBACK=yes`) runs `whmapi1` with every value
  percent-encoded, or CyberPanel's own CLI with every value one `--key=value` argument and each
  change read back before it is reported (D-47), on a read-only system but for the agent's spool,
  with `CAP_CHOWN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH` only, and has the zone it checks read by the
  agent user in the agent's own sandbox, never as root
  ([`docs/DECISIONS.md`](docs/DECISIONS.md) D-36, D-42, D-44). Root never follows a link in the
  agent's state directory, and what the agent and its helpers create there gets exactly its mode,
  whatever default ACL is above it.

## Owners

The agent reports, per zone, the hosting account that owns it, read from the panel's own owner
file (never its API): cPanel `/etc/userdomains` (or `/etc/userdatadomains`), DirectAdmin
`/etc/virtual/domainowners`. CyberPanel keeps no owner file: a root helper,
`paneldns-agent export-owners` (`paneldns-agent-owners.timer`, every five minutes), reads the
owners from its database with root's own MySQL access and writes them as one,
`/var/lib/paneldns-agent/owners/domainowners` (docs/DECISIONS.md D-47). Other panels send no
owner in this version.

## Portal edits

With `WRITEBACK=yes` (off by default; PanelDNS can't turn it on) a client's edit in the PanelDNS
portal is made in the panel, on cPanel (WHM API 1) and CyberPanel (its own CLI), by a root helper
started by `paneldns-agent-writeback.path`, after the agent and the helper have both checked it.
Other panels, and PowerDNS without a panel, answer "unsupported" (docs/DECISIONS.md D-36, D-47).

## Configuration

`/etc/paneldns-agent.conf`; see [`packaging/paneldns-agent.conf`](packaging/paneldns-agent.conf)
for every key and its default.

## Building

Go 1.27 or later. No cgo.

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
  -ldflags "-s -w -buildid= -X github.com/hostingsimple/paneldns-agent/internal/version.Version=0.1.0" \
  -o dist/paneldns-agent-linux-amd64 ./cmd/paneldns-agent
```

The same command with `GOARCH=arm64` builds for arm64. Builds are reproducible: the same source
and Go version give the same bytes.

## Tests

```sh
go vet ./...
go test ./...
gofmt -l .                          # must print nothing
go run ./tools/repocheck testdata   # documentation names and addresses only
go test -tags integration ./internal/integration/ -v   # needs BIND 9 and PowerDNS; see CI
```

CI (`.github/workflows/`) also runs staticcheck, govulncheck, a reproducibility build and the
integration tests against real `named`, `named-compilezone` and PowerDNS.

## Dependencies

None outside the Go standard library (`go.mod` has no `require`). `crypto/ed25519`,
`crypto/sha256`, `crypto/x509` (PKCS #8 key file), `compress/gzip`, `net/http` and
`encoding/json` cover everything the agent needs. The zone and named.conf parsers are written
here rather than taken from `github.com/miekg/dns`, because the canonical hash must be
reproduced exactly by the PanelDNS (PHP) side from a short written rule set, not from a
library's presentation format (see `docs/DECISIONS.md` D-01). Fewer dependencies also means
less code to audit in a program that root installs on every hosting server. CI tools
(staticcheck, govulncheck) are run at pinned versions with `go run` and are not dependencies of
the agent.

## Repository layout

| Path | What |
|---|---|
| `cmd/paneldns-agent/` | The command |
| `internal/config/` | `/etc/paneldns-agent.conf` reader and writer |
| `internal/namedconf/` | named.conf parser: includes, views, primary zones and their options |
| `internal/zonefile/` | RFC 1035 zone-file parser and the DNSSEC/private-type strip list |
| `internal/source/` | Zone sources: BIND (the zone list + `named-compilezone`) and the PowerDNS local API |
| `internal/zonelist/` | The zone list root writes from named.conf for the agent (D-45): build, check, write by descriptor |
| `internal/filestamp/` | What the settle checks compare about a file: size, times, device, inode (D-46, D-48) |
| `internal/filter/` | System zones and `EXCLUDE` patterns |
| `internal/engine/` | Scan, change detection, batching, retries, inventory, heartbeat |
| `internal/backoff/` | Exponential backoff with full jitter |
| `internal/state/` | Atomic state files in `/var/lib/paneldns-agent` |
| `internal/safefs/` | How root touches the agent-owned state directory: by descriptor, never through a link (D-42) |
| `internal/protocol/` | Ingest API: wire types, Ed25519 + ML-DSA-65 request signing, HTTPS client |
| `internal/enrol/` | `enrol`: detection, key generation, enrolment, read ACLs, the zone list helper's watch list |
| `internal/host/` | Host name, OS, panel and public addresses |
| `internal/owners/` | Panel owner files; CyberPanel's owners from its database and their export (D-47) |
| `internal/check/` | `--check` |
| `internal/fixtures/` | Checks and regenerates the shared fixtures in `testdata/` |
| `internal/version/` | Version string, set at build time |
| `internal/integration/` | Tests against real BIND 9 and PowerDNS (`-tags integration`) |
| `tools/repocheck/` | CI rules: testdata scan, workflow pinning and permissions |
| `tools/aclplan/` | Prints the read-ACL commands enrol would run |
| `packaging/` | Sample config, hardened systemd units (the agent, the ACL watcher, the zone list helper, the optional root helpers), package scripts, the two public signing keys (`gpg.key`, `gpg-rsa.key`), repository signing and publishing (`repo/`), CI package tests (`ci/`), `install.sh` |
| `.goreleaser.yaml` | Package and tarball build (GoReleaser/nfpm) |
| `docs/` | Protocol and design decisions |
| `testdata/` | Shared fixtures the PanelDNS app copies and pins by checksum ([README](testdata/README.md)) |

## Licence

SPDX-License-Identifier: Apache-2.0

Copyright 2026 HostingSimple. Licensed under the Apache License, Version 2.0; see
[`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
