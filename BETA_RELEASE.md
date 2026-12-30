# Linux beta: verification and installation

Release: **0.2.1-beta.1**, publisher **midnightcomms**, project license Apache-2.0.
Read RELEASE_NOTES.md before installing. The release directory contains the .deb,
complete source archive, public key, detached signatures and SHA256SUMS.

## Verify the files

The publisher's full OpenPGP fingerprint is:

```text
5A19 3FFF 5834 5432 D92C D9DB 86D1 B58B 31AC 5E73
```

Compare that fingerprint with a trusted copy obtained separately from the files.
A self-signed publisher key identifies this signing identity; it is not a distro
endorsement. No keyserver is needed. From the extracted release directory:

```sh
gpg --show-keys --with-fingerprint ./midnightcomms.gpg
gpgv --keyring ./midnightcomms.gpg SHA256SUMS.asc SHA256SUMS
sha256sum --check SHA256SUMS
gpgv --keyring ./midnightcomms.gpg crx-local-analyzer_0.2.1~beta1-2_amd64.deb.asc crx-local-analyzer_0.2.1~beta1-2_amd64.deb
gpgv --keyring ./midnightcomms.gpg crx-local-analyzer_0.2.1-beta.1_sources.tar.gz.asc crx-local-analyzer_0.2.1-beta.1_sources.tar.gz
```

Stop if verification fails. Debian's dpkg does not enforce the publisher's
detached signature; verify it first. The .deb also carries an embedded origin
signature and a signed payload inventory, checked by the setup app.

## Install or upgrade

Supported systems are Ubuntu 24.04 LTS and Debian 13, x86-64, with a native Chrome
Stable installation, working user namespaces and a systemd graphical user session.
Chrome 158 is the minimum. See LINUX_DEB.md for the complete dependency list.
Chrome and distro prerequisites must already be present for an offline install;
the release does not bundle Chrome, system packages or historical dependency kits.

```sh
sudo dpkg --install ./crx-local-analyzer_0.2.1~beta1-2_amd64.deb
```

Exit Chrome fully and reopen it. The extension installs through a root-owned local
Chrome policy; no Developer mode or folder dragging is required. Chrome may show
“Managed by your organization.” Open the extension's Options → System health and
run the deep check. A failed isolation check blocks analysis. On a managed work
computer, an existing conflicting policy can prevent installation.

Reports and saved CRXs stay in `~/.local/share/crx-local-analyzer/`. Package hooks
do not enter user homes. Back up the library in Options → Backup and restore
before upgrading. Store search and new archive downloads are online operations;
use a saved CRX for a fully offline scan. Analysis itself blocks outbound traffic.

## Remove

Use the application menu's CRX Local Analyzer → Uninstall, or:

```sh
sudo dpkg --remove crx-local-analyzer
```

Restart Chrome afterward. Removal and purge preserve reports, saved CRXs, backups
and private runtime copies. The Polkit Cancel button leaves the package installed.
An older disabled development prototype is not automatically reenabled.

## Build from the included sources

The source tarball contains the exact project inputs, vendored locked Rust crates,
ExifTool source and component notices. It excludes user reports, captured CRXs,
profiles and signing keys. With Rust/Cargo and a C toolchain already installed:

```sh
tar -xzf crx-local-analyzer_0.2.1-beta.1_sources.tar.gz
cd crx-local-analyzer-source
cargo build --release --locked --offline
```

SOURCE_INVENTORY.json records file hashes. SOURCE_BUILD.md describes the build.
Rebuilding an installer needs the packaging tools in LINUX_DEB.md and your own
signing identity; the publisher's private keys are not distributed. The signed
release.json and acceptance.json summarize the exact artifact and test scope.
