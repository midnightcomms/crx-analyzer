# Linux setup and health checks

December 29 release update: [current Linux instructions](LINUX_DEB.md),
[release gates](RELEASE_GATES.md) and [latest artifact/acceptance](dist/LATEST_INSTALLER.json)
supersede the historical milestones below. Backup/restore, migration snapshots,
scan cancellation and explicit runtime/storage cleanup are implemented. The main
package ships Apache-2.0 project terms, third-party notices and offline sources.

December 22, 2026. First implementation for Linux x86-64; production distribution remains a separate milestone.

December 24 package milestone: the [Linux development `.deb`](LINUX_DEB.md), desktop setup checklist, distro runtime dependencies, pinned baseline and report-preserving user uninstall are implemented. Fresh Ubuntu 24.04 and Debian 13 offline package lifecycle checks preserve all 56 saved report payloads; [acceptance](benchmarks/linux-deb-matched-owasp-2026-12-24/acceptance.json) also covers upgrade, rollback, purge, missing dependencies and native messaging. That historical milestone preceded the midnightcomms signing and native setup window added on December 25; public extension distribution remains open.

The final package also passes [booted Debian 13 Chrome/UI acceptance](benchmarks/linux-deb-vm-matched-owasp-2026-12-24/result.json), with a real user service manager, distro Node, no network device, Chrome sandbox verification and a ready extension/native session. Mixed package-upgrade files are rejected before activation. The [combined record](benchmarks/linux-deb-acceptance-2026-12-24.json) identifies the exact package hash and unchanged report payloads. The live desktop installation was not replaced by these disposable tests.

Earlier December 24 verification: the development bundle passed installed CLI health checks and disposable-profile Chrome UI acceptance. The normal library contained 56 reports; all 55 earlier canonical report payloads remained unchanged. Evidence is in [installed checks](benchmarks/input-traces-installed-2026-12-24.json) and [UI diagnostics](benchmarks/input-traces-ui-2026-12-24/installed-health.json).

December 25: midnightcomms package signing, a native GTK setup wizard, key details, visible progress, local health results and a report-preserving removal dialog are implemented. Package-manager installation remains separate from user activation. [Acceptance](benchmarks/linux-midnightcomms-acceptance-2026-12-25.json) covers Ubuntu/Debian GTK windows, signatures, tamper rejection, package lifecycle, identical signed rebuilds and the full offline Debian VM Chrome/UI check. All 56 existing report payloads remain unchanged.

December 26: the [Linux package](LINUX_DEB.md) now includes a locally signed CRX and Chrome’s Linux external-extension registration. A full Chrome restart installs the extension without Developer mode or Load unpacked. The packaged native host has its own exact-origin registration, verifies signed assets and serves from a private matched runtime; existing development registration and reports are preserved.

## Implemented

- `crx-setup` typed CLI relays to its matching host. `install`, `inspect`, `doctor [--deep] [--json]`, `repair --dry-run`, `repair --action native-registration`, and `rollback` are supported.
- Per-user version directories keep host, worker, setup and optional extension assets together. Payload inventory is SHA-256 checked before activation. The native messaging manifest switches atomically to the completed release; compatibility CLI aliases update afterward and report errors separately.
- Setup rejects unsafe ownership, writable destination ancestors, links, special files, oversized payloads, traversal, changed releases, and overlapping setup/analysis. Legacy flat installations are snapshotted before their compatibility paths change. Reports stay outside release directories.
- Quick diagnostics check the installed inventory/registration, actual native session, worker compatibility and file/socket/process restrictions, storage readability, local launcher dependencies and namespace/memory-controller preflight. Quick and deep diagnostics also extract PNG/JPEG metadata using the bundled ExifTool 13.68, checking dimensions, embedded tags and compressed PNG text. A failed metadata check marks health degraded and blocks that feature while static analysis remains usable. Old cached health refreshes after an extension upgrade.
- Deep diagnostics exercise a temporary SQLite schema/transaction and an embedded trusted Chrome extension. They verify fixture execution, blocked TCP/UDP/DNS, hidden home, read-only system mounts, Chrome's sandbox, limits and temporary archive disposal. No checkout is needed at runtime.
- Options includes System health, per-feature results, expandable evidence, local JSON export and preview/apply for the one allowlisted registration repair. The background native port keeps diagnostics alive when the Options tab closes.
- `tools/build_linux_bundle.py --output <new-directory>` stages release binaries and extension assets. The bundle needs no Rust toolchain and downloads no dependencies. `INSTALL.txt` explains the manual development extension load.
- Ubuntu/Ubuntu Mono fonts and their license are bundled; no OS-installed font or external font service is required.

## Usage

```sh
cargo build --release
python3 tools/build_linux_bundle.py --output dist/my-linux-bundle
./dist/my-linux-bundle/crx-setup install
~/.local/share/crx-local-analyzer/crx-setup doctor --json
~/.local/share/crx-local-analyzer/crx-setup doctor --deep --json
```

The install JSON supplies the release directory. Load its `extension/` directory from `chrome://extensions`. Then open Options > System health. The CLI correctly says that the host is waiting for Chrome: CLI execution alone cannot verify a browser connection. Only the extension/native session check supplies that result.

Normal upgrade and rollback preserve the SQLite report library. Registration repair derives its origin and path from a verified installed release, never a browser-supplied command or destination. If registration is absent and Chrome cannot connect, use the installed `crx-setup repair --dry-run`, inspect the proposed registration, then run its named repair action.

## Verification and limits

The installed-package Chrome acceptance passed on this machine: actual native connection, deep offline fixture, background continuation across Options navigation, local font loads and report interactions. The CLI lifecycle check passed installation, repair preview/apply, upgrade, rollback and byte-for-byte preservation of its test database. Installing the bundle into the existing user installation preserved all 17 saved report IDs and timestamps. Evidence is in [the acceptance record](benchmarks/linux-installed-2026-12-22/acceptance.json), [CLI checks](benchmarks/linux-installed-2026-12-22/setup-cli.json) and [installed health results](benchmarks/linux-installed-2026-12-22/installed-health.json).

Rust tests cover release publication, report preservation, previous-release retention, unsafe links/changed payloads, legacy migration and serialization. The installed-package browser test uses a disposable home and the deployed binaries/assets outside the checkout:

```sh
python3 tests/chrome_ui_smoke.py --installed-bundle dist/my-linux-bundle \
  --sample-report examples/urban-vpn-validated-2026-12-22/report.json \
  --screenshots-dir benchmarks/linux-installed-2026-12-22
```

The development bundle remains unsigned and uses manual unpacked loading. The current `.deb` is self-signed by midnightcomms, with embedded and detached package signatures and a signed payload manifest; see [verification](LINUX_SIGNING.md). It declares distro dependencies, supplies the native setup window and automatically registers the signed Chrome extension on Linux. Reports survive installation, upgrade and removal. `.rpm`, release pruning and public Store distribution remain open. Package lifecycle tests run on clean distro containers; native Chrome evidence is reported separately. Windows/macOS acceptance is not claimed. See [current package acceptance](LINUX_DEB.md) and the remaining [installer plan](INSTALLER_PLAN.md).

December 26 lookup update: the popup now defaults to live Chrome Web Store lookup and exposes Local search as a separate option. Store errors do not fall back to local records. Live name/ID metadata retrieval is checked separately; installer and analysis acceptance stay offline. [Current package and verification](LINUX_DEB.md).

December 26 migration and removal update: the packaged extension offers Finish update when the known prototype is still enabled. A native readiness check and bounded exclusive lease precede disabling that prototype; its Chrome data is kept. The native setup window now offers Uninstall with system authorization for a fixed package-removal helper, cancellation and saved-report preservation. [Current installer and test scope](LINUX_DEB.md).

December 26 real Polkit verification: revision 11 passes actual Polkit 124 Cancel and password-authorized uninstall using both MATE and GNOME agents on the booted offline Linux VM, repeated twice. Normal PAM Unix authentication and an active local seat are used; no authorizer stand-in or permissive rule is installed. The 56 copied reports and SQLite bytes remain unchanged, and a read-only comparison confirms the live report payloads are unchanged. VM staging/login issues were fixed in the regression harness; the installer needed no runtime change. [Evidence](benchmarks/linux-real-polkit-2026-12-26/acceptance.json) and [repeatable test instructions](tests/REAL_POLKIT.md).

December 28 Chrome recovery update: revision 12 detects when Chrome remembers the packaged extension being removed. Setup distinguishes registered files from actual browser installation and offers a verified source-folder drag control. The temporary recovery copy keeps the packaged ID; Finish Chrome recovery verifies native report access before removing only that copy. A full Chrome restart returns to the managed copy. No preference files, force-install policy or signature settings are changed. [Release acceptance](benchmarks/linux-chrome-recovery-2026-12-28/acceptance.json) covers real Chrome restoration, all 56 readable reports and the rendered Saved reports view, genuine MATE/GNOME Polkit Cancel/Uninstall, both distro lifecycle suites, signatures, source integrity and identical signed rebuilds. The live browser/profile is left for the user's explicit recovery action. [Steps and installer](LINUX_DEB.md#chrome-remembers-a-previous-removal).

December 28 automatic recovery follow-up: revision 13 supersedes the temporary-source recovery flow. A policy scoped to the packaged ID installs/restores the signed local CRX through a `file://` update source, without Developer mode, dragging, network access or a server. Chrome labels it managed; the app/package manager owns removal. The root pre-install checker refuses conflicting/customized extension policies and never enters profiles or reports. Native migration recognizes the policy-installed identity. The isolated analysis browser excludes host policy and checks that exclusion before execution. [Current package and acceptance](LINUX_DEB.md).

December 28 image metadata follow-up: revision 14 bundles ExifTool 13.68 with its complete module tree, adds Perl as a required dependency and provides a signed offline Perl dependency kit. Quick and deep health checks verify real PNG/JPEG extraction, compressed PNG text and a truncated-image control in the archive viewer’s isolated parser. Extension health caches refresh on version changes. The scoped Chrome policy requires the packaged extension version to trigger local upgrades. [Package and validation evidence](LINUX_DEB.md).
