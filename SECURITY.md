# Security policy

`paneldns-agent` is installed by root on hosting servers and can read every DNS zone on them, so
we treat every report seriously.

## Reporting a vulnerability

Please report privately through GitHub's **private vulnerability reporting**: open the
repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue
for a security problem.

Include the agent version (`paneldns-agent version`), the operating system, the zone source
(BIND or PowerDNS) and the steps to reproduce. We acknowledge reports within three working days.

## Supported versions

The latest release, and every release at or above the minimum version PanelDNS currently
accepts. The minimum is raised only for security fixes, with at least 14 days' notice in the
PanelDNS dashboard.

## What the agent may do

The agent's design limits are part of its security model, and a change that breaks one is a
vulnerability:

- It connects out to the configured PanelDNS URL over HTTPS only, verifying the certificate.
  There is no option to turn verification off.
- It opens no listening socket.
- It reads zone data and the panel's owner file only. It never writes zone files, named
  configuration or panel data, and never reads named.conf, its includes, or rndc or TSIG key
  files: root reads named.conf and gives it a zone list holding no key material (D-45).
- It talks to the PowerDNS API only at a loopback address literal, after checking that root or
  the PowerDNS user owns the socket there.
- Its root helpers never parse zone data: the write-back helper has the agent user read the zone,
  inside the agent service's sandbox, and passes `whmapi1` only checked, percent-encoded values.
  The zone list helper parses named.conf and writes only zone names, file paths and reader
  options for the agent, never a key, a secret or any other statement.
- It never downloads or runs code; updates come only through the OS package manager.
- Its private key is generated on the server, stored with mode 0600, and never sent anywhere.
  PanelDNS stores only the public key.

## Release signing

Release packages are built and signed on GitHub-hosted runners, in a protected environment that
needs the owner's approval. The signing keys are never in this repository; only their public
halves are: `packaging/gpg.key` (Ed25519, fingerprint `AAE3B3B1258CAAB0ED1AE1C3697D46A632CB9283`:
`.deb` packages, APT metadata, `SHA256SUMS`) and `packaging/gpg-rsa.key` (RSA 4096,
fingerprint `727B68E4EF8626940BD8FEE1802A663003677AAB`: `.rpm` packages and YUM metadata, because
RHEL 8's rpm can't read Ed25519, and alone on the metadata because EL10 takes one signature;
docs/DECISIONS.md D-40, D-49). How to verify
packages, checksums and build provenance: [`docs/INSTALL.md`](docs/INSTALL.md).
