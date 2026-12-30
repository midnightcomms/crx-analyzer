# CRX Local Analyzer

A Chrome extension and Rust native host for reviewing extension code and behavior
on your own computer. Analysis and saved reports stay local.

The current Linux beta is **0.2.1-beta.1**. See the [release notes](RELEASE_NOTES.md)
and [installation and signature verification guide](BETA_RELEASE.md).

## Demo

A real analysis of **Google Docs Offline 1.113.1**, from Chrome Web Store ID
lookup and **Generate report** through scan completion and the saved report.
The 86-second, captioned video runs at normal speed and has no audio. It shows
standard and advanced reports, score details, URL inventory, Chrome isolation
checks and the forensic source viewer. The viewer segment covers highlighted
JSON and JavaScript, file-type filtering, Pretty/Raw views, and SHA-256, SHA-512
and CRC32 values calculated from the original file bytes.

https://github.com/user-attachments/assets/0bf3904e-fc42-4fae-aac2-974f20646eff

Only the Store lookup and archive download contact Google. Source analysis and
Chrome execution run locally with external connections blocked. The run verified
the CRX and Store signatures, analyzed 88 files and recorded 21 URLs.
The viewer opens that saved CRX offline. Its displayed file hashes were checked
independently against the archive bytes; the report and CRX remain unchanged.

Recorded on Linux in a fresh, signed-out profile with a separate report library.
The results are from the actual scan. Personal reports, browsing history,
accounts and local folder paths are excluded.

## What it does

- Search the Chrome Web Store by name, ID or link, or search your local library.
- Review source code, permissions, domains, request types and bundled libraries.
- Run extension behavior checks in a separate Chrome sandbox with outbound
  network access blocked.
- Read a standard or advanced report, inspect syntax-highlighted source, hashes,
  binary hex, images and image metadata.
- Save searchable reports, optionally keep a CRX, and rerun saved archives offline.
- Back up and restore the library, follow scan progress, cancel work and manage
  storage through the extension's Options page.

Store lookup and obtaining a new archive are Google-only online operations.
Static analysis, Chrome execution, triage, saved-archive reruns and library tools
run locally. The analysis engine does not query reputation or package services.

## Linux support

The beta targets **Linux x86-64**, Ubuntu 24.04 LTS and Debian 13, with a native
Google Chrome Stable installation. Chrome 158 is the minimum. The recorded test
matrix covers Chrome 158.0.8127.107 and 159.0.8154.112.

Analysis needs working user namespaces, Bubblewrap and a systemd graphical user
session with its memory controller. Failed containment checks stop the scan.
Windows, macOS, other architectures and Snap/Flatpak installations need separate
native isolation work and are outside this beta's support scope.

The signed Linux .deb installs the extension through a local Chrome policy and
provides a setup app, health checks and Polkit-assisted uninstall. Chrome labels
the extension as managed. Fully restart Chrome after an install or update.
Reports and saved CRXs remain in the private application directory across package
operations. See [Linux installation](LINUX_DEB.md) for prerequisites, management
policy, updates, backup and removal.

## Build from source

Use Rust/Cargo, a C compiler and the locked dependencies:

```sh
cargo build --release --locked
```

For an offline build with dependencies already cached or vendored:

```sh
cargo build --release --locked --offline
```

The build produces `crx-local-host`, `crx-static-worker` and `crx-setup` in
`target/release/`. A development installation uses:

```sh
./target/release/crx-setup install
```

Run that command as your desktop user. Follow its output to load the unpacked
development extension through `chrome://extensions`. The development extension
and the signed packaged extension have separate fixed IDs. Production installation
uses the signed .deb instructions above.

Runtime prerequisites, source packaging and dedicated publisher signing are
covered in [LINUX_DEB.md](LINUX_DEB.md), [LINUX_SIGNING.md](LINUX_SIGNING.md) and
[THIRD_PARTY.md](THIRD_PARTY.md). The release source archive includes locked
vendored crates for rebuilding without a registry connection. The pinned,
unmodified ExifTool source used by packaging is included under
`vendor-sources/exiftool/`.

## Tests and contributions

```sh
python3 tools/check_source.py --offline
python3 tools/check_public_tree.py
```

The source checks use a disposable home directory and synthetic fixtures. They
run Rust tests, Clippy, JavaScript checks and Python syntax/version checks. A fresh
checkout does not require captured extension reports or CRXs for these checks.
Omit `--offline` only when development dependencies need to be resolved.

Chrome containment, installer lifecycle and genuine Polkit tests require the
separate Linux fixtures and environments described in
[CONTRIBUTING.md](CONTRIBUTING.md), [release gates](RELEASE_GATES.md) and
[Polkit tests](tests/REAL_POLKIT.md). Source CI does not establish desktop acceptance.

Build outputs, captured reports, saved CRXs, browser profiles, screenshots,
benchmark captures and private signing material stay out of Git. Historical phase
notes refer to locally generated evidence that is deliberately excluded from the
source tree. Release binaries, signatures, checksums and matching source bundles
are distributed separately from Git source history.

## Reading the results

The score ranks review work. It can include concerns whose tests did not establish
who controls an input. Reports distinguish confirmed observations, attempted
checks and tests that could not finish. Missing coverage is recorded explicitly.
The 13 Urban VPN caller-authorization questions documented in the beta remain
unconfirmed. A primitive test does not establish authorization of a real caller.

See [security rules](SECURITY_RULES.md), [assessment model](ASSESSMENT_MODEL.md),
[validators](VALIDATORS.md) and [security reporting](SECURITY.md).

## Source layout

| Path | Purpose |
| --- | --- |
| `src/` | Rust acquisition broker, isolated worker, analysis, report store and setup |
| `extension/` | Popup, Options, saved reports and forensic source viewer |
| `tools/` | Offline Chrome driver, validators, build and release tools |
| `installer/`, `packaging/` | Linux setup UI, package metadata and public signing keys |
| `resources/`, `tests/fixtures/` | Guidance catalog and trusted synthetic fixtures |
| `tests/`, `examples/*.rs` | Source checks and optional integration helpers |

## License

Project code is Copyright 2026 midnightcomms, licensed under
[Apache-2.0](LICENSE). [NOTICE](NOTICE) and [THIRD_PARTY.md](THIRD_PARTY.md) describe
attribution and third-party scope. Bundled dependencies, fonts and tools retain
their own licenses.
