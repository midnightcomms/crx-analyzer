# CRX Local Analyzer 0.2.1-beta.1

Initial Linux beta, 30 December 2026. Publisher: midnightcomms.

This beta supports Linux x86-64 on Ubuntu 24.04 LTS and Debian 13 with native
Google Chrome Stable 158 or later. The tested Chrome versions are 158.0.8127.107
and 159.0.8154.112. Other distributions, architectures, browser channels,
Snap/Flatpak, Windows and macOS are outside this beta's support scope.

## Included

- Search the Chrome Web Store by name, ID or link, or search the local library
  separately. New archive downloads are restricted to Google's acquisition hosts.
- Analyze source, permissions, URLs, requests, bundled libraries and security
  patterns locally. Run Chrome behavior tests with network access blocked and
  a separate temporary profile. Failed isolation checks stop the scan.
- Read standard or advanced reports, inspect syntax-highlighted source and file
  hashes, and use hex, image and ExifTool metadata views.
- Search saved reports, retain CRXs by choice, and rerun saved archives offline.
  Track scan progress, cancel work, back up and restore the library, and preview
  storage cleanup before applying it.
- Install the signed extension automatically through a local Chrome policy.
  Use the Linux setup app for health checks, updates and Polkit-assisted removal.
  ExifTool 13.68 and its modules are included; no Rust installation is needed.
- Ship Apache-2.0 project sources, all locked Rust dependency sources, ExifTool
  sources, component notices, publisher signatures and SHA-256 checksums.

## Public release packaging

Debian packaging revision 2 uses the clean source tree, removes build-machine
paths from the executables and includes synthetic fixtures. Public test summaries
exclude local library details and report identifiers.

## Updating from development builds

The native version is `0.2.1-beta.1`, Debian version `0.2.1~beta1-2`, and Chrome
version `0.2.1.1`. Each sorts after development build `0.2.0~dev20261229.28` /
`0.2.0.28`. The packaged extension ID remains
`iolpdellfmojghkcgmdfanleeoaohefa`. The beta fixes verification of retained signed
runtimes across native version changes, so upgrades and explicit rollback can
validate the older runtime's own signed version and payload.

Install the new .deb and fully restart Chrome. Existing reports and saved CRXs
are kept. The report database schema remains version 4. Back up your library
before updating. If the older development prototype is still present, use
**Finish update** to verify the packaged copy before disabling that prototype.

## Limits to keep in mind

The score helps prioritize review. It is not a verdict that an extension is safe
or malicious. Reports distinguish confirmed observations, attempted checks and
checks that could not finish. In particular, the 13 Urban VPN caller-authorization
questions remain unconfirmed; this beta does not claim to have resolved them.
Offline tests cannot exercise remote service responses, signed-in state or every
possible extension action. Coverage limits stay visible in the report.

Store search and downloading a new archive require a connection. Analysis,
saved-archive reruns, report search, backups, restores and health checks are local.
This release was rebuilt and tested offline using cached software and a local
CRX fixture. Prior live Store intake tests belong to development build 28 and
are recorded separately; they are not a live test of this beta.

Chrome will label the packaged extension as installed by enterprise policy and
may show “Managed by your organization.” Removal is through the setup app or
package manager. Updates are manual. No automatic uploader or updater is included.

See [BETA_RELEASE.md](BETA_RELEASE.md) for verification and installation,
[LINUX_DEB.md](LINUX_DEB.md) for operating details, and
[THIRD_PARTY.md](THIRD_PARTY.md) for component licensing. Report beta issues through
the channel where you obtained this release. Include the version, OS, Chrome
version and steps to reproduce; review any diagnostic files before sharing them.
