# Installer and local health checker

Plan drafted December 22, 2026. The initial Linux installation core, doctor, Options health UI and development bundle are now implemented; see [LINUX_SETUP_STATUS.md](LINUX_SETUP_STATUS.md) for commands, evidence and remaining release work. The production packaging items below remain planned. Ship Linux first. Windows and macOS analysis stay disabled until their native isolation tests pass.

## Linux release gate update — December 29, 2026

The initial Linux release scope and exact-artifact acceptance are now tracked in
[RELEASE_GATES.md](RELEASE_GATES.md). Project code is Apache-2.0 by the owner's
choice, with component notices and complete offline sources in the package. The
Chrome floor is narrowed to 158. Local policy installs the signed extension;
public Store distribution is optional separate work for this Linux package route.

Backup/restore, pre-migration snapshots, real scan progress/cancellation and explicit
storage/runtime cleanup are implemented. The older pruning and migration entries
below are historical design work, not current missing features. The dependency APT
kits remain development artifacts outside the main .deb's release component review.

Exact-package booted VM acceptance, interruption/ENOSPC recovery and the current
installer hash are recorded through [LATEST_INSTALLER.json](dist/LATEST_INSTALLER.json).
This document's earlier implementation proposals remain design history; current
installation, support and removal instructions are in [LINUX_DEB.md](LINUX_DEB.md).

## Intended experience

1. Run the platform installer. It detects Chrome, explains the components and disk locations, and installs the compiled Rust host, worker and local assets. Users do not need Rust, Cargo, a checkout, or a developer terminal.
2. Set up the Chrome extension through the supported platform installation route. Show any Chrome confirmation that is still required.
3. Open setup status. The extension makes a real native messaging connection, checks compatible versions and runs local readiness checks.
4. Show **Ready**, **Setup incomplete**, or **Blocked**, with a result for each feature. Offer specific repair actions and a deeper offline test.
5. Open the report library. Existing reports survive upgrades and normal uninstall.

Use the extension as the application UI and Chrome native messaging as the transport. The current architecture does not need a listening HTTP service, permanent daemon, or additional desktop webview.

## Chrome extension installation

There are three distribution paths:

| Path | Proposed behavior |
| --- | --- |
| Consumer release | Publish the extension in the Chrome Web Store. The installer stages the supported external-install registration or opens the Store listing. Complete setup only after Chrome enables the extension and the extension connects to the native host. |
| Linux offline package | Ship a signed, versioned CRX and register it using Chrome's documented external-extension preferences. Validate ownership and permissions for the selected installation scope. Test the exact Chrome/package combination before shipping. |
| Managed deployment | Produce separate enterprise deployment instructions and policy templates for administrators. Consumer setup does not enroll the browser or create force-install policy. |

Windows and macOS external installation points to the Web Store and requires the user to enable the extension. Linux also supports a local CRX route. A published Store ID is a release prerequisite for the consumer flow; the current development ID and unpacked source directory are not a production distribution method. Chrome documents these requirements in [alternative installation methods](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions) and [extension distribution](https://developer.chrome.com/docs/extensions/how-to/distribute).

Keep the extension ID stable between releases. The host manifest allows only the intended extension origin. Development builds use their own explicit origin. Do not edit Chrome's profile databases, suppress its confirmation UI, turn on Developer mode automatically, or disable extension checks. The user's explicit request for automatic offline recovery is now implemented on Linux with one scoped installation-policy entry and a local file update source; the package owns and removes that entry. Other policies are preserved, and conflicts stop installation.

## Packaging and installation engine

Extract the current `src/install.rs` file-copy/registration code into a reusable Rust installation module. Add a small `crx-setup` executable with a machine-readable interface. The OS package invokes this engine; business logic is shared across package formats.

Proposed commands:

```text
crx-setup inspect --json
crx-setup install --scope user --browser google-chrome
crx-setup doctor --json
crx-setup doctor --deep --json
crx-setup repair --dry-run --json
crx-setup repair --action native-registration
crx-setup uninstall --keep-reports
```

Browser and repair arguments are closed enums, not arbitrary paths or commands. Installation can discover known browser locations, with an explicit user choice if more than one supported browser/channel is found. Honor the chosen OS/user scope and configuration directories instead of assuming the default Chrome profile. Validate sandboxed distribution variants separately; mark unsupported Snap/Flatpak combinations clearly.

| Platform | First package target | Native registration | Initial readiness |
| --- | --- | --- | --- |
| Linux x86-64 | `.deb`, then `.rpm`; user-scoped archive as a development option | Supported per-user/system native messaging manifest location | Static analysis, offline Chrome and optional image metadata each checked separately |
| Windows | Signed installer/MSI with per-user default | HKCU native messaging registration; system scope only when explicitly selected | Host setup can work before analysis is supported; analysis remains blocked pending AppContainer/Job Object acceptance |
| macOS | Signed and notarized package with an appropriate install scope | Supported Chrome NativeMessagingHosts location | Host setup can work before native analysis isolation is implemented and tested |

The native messaging manifest and registry/file locations must follow [Chrome's native messaging specification](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging). Register an absolute executable path and exact allowed origin. The installation engine verifies the resulting manifest and executable ownership before reporting success.

Package contents:

- `crx-local-host` and its matching `crx-static-worker`.
- `crx-setup`, installation manifest, release version and protocol compatibility range.
- Extension assets or the Store registration metadata for the selected distribution route.
- Embedded dynamic runner assets, local catalog snapshot when included, font/library notices, uninstall metadata.
- Build provenance, component inventory and release integrity metadata. Use established platform signing and release verification tools.

For Linux, declare or inspect Chrome, Python, Node, Bubblewrap, systemd user services and the memory controller. ExifTool remains optional. Prefer distro-managed dependencies; use known absolute executable paths at runtime. Do not copy arbitrary executables from PATH into the installation. A fully offline package includes permitted dependencies or documents the packages that must already be available; any redistribution of Chrome needs a separate licensing review.

The bootstrap installer may obtain signed release/dependency packages when the user selects online setup. Analysis and health checking do not use those download paths. Do not install a Rust toolchain on end-user systems.

## Upgrade, rollback and uninstall

Install a complete release into a private staging directory, verify it, then activate it atomically. Keep host and worker versions together. Use version directories and a stable launcher/registration location, with one previous version available for rollback. Reject links or unexpected ownership at destination paths. Serialize setup/upgrade operations with the analysis lock so an upgrade cannot replace an active worker halfway through a run.

Back up SQLite before a schema migration. Keep report data separate from release binaries and extension assets. Test upgrades from the currently installed layout. A failed install restores the previous registration and active release, and removes its staging directory.

Chrome updates the Store extension separately, so the host and extension negotiate protocol ranges. Compatible version differences can run. An incompatible pair receives a specific update instruction and cannot start a scan. Repair and rollback must not silently downgrade a migrated database.

Normal uninstall removes only components and registrations owned by this application. Preserve reports by default. Erasing reports is a separate explicit action. Never remove a shared system dependency as part of uninstall. A deliberately removed extension is not repeatedly re-registered behind the user's back.

## Health checker

One Rust implementation produces results for the CLI, installer and extension's **System health** page. Add native messaging operations `health_check` and narrowly scoped repair operations. All results and diagnostic files remain local.

Use per-check states `pass`, `warning`, `fail`, `unsupported`, and `not_run`. Derive feature readiness separately for report access, static analysis, offline Chrome, source viewing and image metadata. Do not turn a missing optional ExifTool dependency into a failure of static analysis. Do not turn an untested Windows sandbox into a passing status.

| Check | Quick mode | Deep offline mode |
| --- | --- | --- |
| Installation | Executable paths, ownership, version pairing, registered manifest and exact origin | Installed payload integrity against release metadata |
| Browser connection | Protocol/version/capability response from the extension's real native messaging session | A trusted test extension completes the end-to-end handshake in a disposable profile |
| Report storage | Open SQLite, validate schema and available storage; no saved-report mutation | Transaction/read/write/rollback check using a temporary diagnostic database |
| Static isolation | Supported platform and worker self-test availability | Trusted parser fixture plus file, socket and process-denial self-tests |
| Chrome runtime | Browser/runtime dependencies; actual namespace and user-cgroup preflight | Trusted Chrome fixture with Chrome sandbox, network, resource limits and cleanup checks |
| Source viewer | Installed worker and supported viewer capabilities | Trusted archive text/hash/hex/image fixture |
| Image metadata | ExifTool and Bubblewrap availability | Trusted small image through the isolated metadata path |
| Cleanup | Known stale app workspaces and active job state, without deleting anything | Verify the diagnostic run removes its own profile/archive and stops its scope |

A CLI check can confirm the host installation, but cannot prove that the user's extension is enabled. Report **Host ready; waiting for Chrome** until a real extension session completes the handshake. The UI's connection result identifies its extension ID, browser version, host version and protocol. No direct reads of Chrome's private profile databases are needed. A disposable diagnostic handshake uses the packaged analyzer or an isolated test registration; it never adds test origins to the production host manifest.

Quick mode should complete in a few seconds; publish measured budgets before release. Keep a separate deadline for each subprocess. Deep mode reuses existing trusted fixtures and runner limits, streams progress, and supports cancellation. It scans no installed third-party extension, acquires no CRX, contacts no target domains and calls no reputation/update service. Isolation probes run inside the network namespace. A failed isolation check blocks analysis; the checker does not weaken kernel, browser or endpoint protections to make a test pass.

Example result contract:

```json
{
  "schema_version": 1,
  "mode": "quick",
  "checked_at_ms": 1797970000000,
  "overall": "setup_incomplete",
  "features": {
    "report_library": "ready",
    "static_analysis": "ready",
    "offline_chrome": "blocked",
    "image_metadata": "unavailable"
  },
  "checks": [
    {
      "id": "chrome.user_memory_controller",
      "status": "fail",
      "duration_ms": 34,
      "message": "User memory controller unavailable.",
      "repair_action": null
    }
  ]
}
```

Include tool versions, check timestamps, bounded diagnostic codes and durations. Keep full local paths and detailed errors in an expandable panel and opt-in diagnostic export; redact temporary identifiers and unrelated personal paths in the default export. No automatic upload, telemetry or scheduled checks are introduced.

Repairs are explicit and allowlisted: restore this app's host manifest, restore its own missing release files, or reopen the extension setup step. Each repair shows its proposed change before execution and can be rerun safely. Dependency installation and OS-level changes remain a separate installer action. A health request from Chrome cannot supply a shell command, destination path, policy file, or arbitrary executable.

## Implementation sequence

1. **Installation core:** inventory current paths and registration; typed install state; staged activation, rollback, ownership/path checks; migration from `--install`. Keep the existing CLI compatible during transition.
2. **Linux doctor:** implement quick/deep JSON checks using existing isolation fixtures; deadline/cancellation handling; feature readiness. Run from an installed directory outside the repository.
3. **Setup UI:** add System health to options, feature status in the popup, a first-run checklist, a native connection handshake, and explicit repair actions.
4. **Linux package:** produce the `.deb`, dependency metadata, extension registration/setup flow, desktop launcher, uninstall behavior and an offline-package checklist. Verify on clean Linux VMs.
5. **Release lifecycle:** signed artifacts, component/version inventory, compatibility negotiation, transactional upgrades, report migrations and rollback checks.
6. **Windows/macOS packages:** implement native packaging and installation tests independently from their analysis sandbox milestones. Enable analysis only after the OS-specific isolation gates pass.

## Acceptance gates

- A clean supported Linux VM can install and reach a verified Chrome/native handshake without Cargo or the checkout. Test the supported Store route and the Linux local-CRX route independently.
- Normal user setup and explicitly selected system setup use the correct paths and permissions. Multiple profiles/channels do not accidentally authorize another extension origin.
- Missing Chrome, disabled extension, wrong origin, missing worker, version mismatch, read-only storage, full disk and unavailable cgroup/namespace support produce useful, distinct results.
- A quick check has no external traffic. A deep check uses only trusted local fixtures, blocks egress, enforces limits, stops processes/scopes, and removes its temporary data on success, timeout and cancellation.
- Upgrade from this repository's current installation preserves reports and authorized origin. Interrupted installation and failed migration recover without leaving a mixed host/worker release.
- Uninstall preserves reports by default. Repair changes only this application's components. Installation does not disable Chrome security checks or alter unrelated browser/profile data.
- Linux package tests pass on the supported distributions and architectures before advertising support. Windows/macOS installers and sandboxes require native machines or runners; Linux cross-compilation is not acceptance evidence.

Before packaging starts, choose the public release identity/Store listing, supported Linux distributions, package signing identities and the first supported browser channels. Those release choices do not block implementing the Linux installation core and health checker.

## Midnightcomms signing and native setup — December 25, 2026

The Linux `.deb` now carries a midnightcomms OpenPGP origin signature and detached package signature. Account activation verifies a signed manifest against a build-pinned public key and checks all shipped runtime, extension and setup UI files. The dedicated private key remains outside the project and package. This is a self-asserted publisher identity, with no automatic system trust enrollment. See [verification and custody](LINUX_SIGNING.md).

The desktop launcher opens a native GTK/libadwaita setup window with publisher details, account activation, Chrome instructions, local health results and a removal confirmation that keeps reports. Root package operations still run no GUI and do not open user data. Public Store distribution, licensing, release pruning and native Windows/macOS acceptance remain separate work.

## Automatic offline Chrome installation — December 26, 2026

The Linux `.deb` now supplies a signed local CRX3 plus Chrome’s system external-extension and native-host registrations. The packaged ID is `iolpdellfmojghkcgmdfanleeoaohefa`; the older development ID and host remain separate. Chrome installs or updates on its next full start, with no Store request or unpacked-load step. The package does not edit browser preferences, remove a user opt-out, kill Chrome or force an enterprise policy. Runtime staging happens as the desktop user and keeps active worker files immutable across dpkg upgrades. Reports remain shared in the existing local database. [Current installer details and acceptance](LINUX_DEB.md).

The prototype handover is now an explicit **Finish update** action in the installed extension. It verifies native readiness and report access under an exclusive, bounded lease before disabling only the known prototype. The prototype's Chrome data stays with its disabled copy. Subsequent package updates retain the packaged ID. The native setup window also offers **Uninstall…**, with administrator authorization for a fixed package-removal helper and report preservation. [Real Polkit VM acceptance](benchmarks/linux-real-polkit-2026-12-26/acceptance.json) now verifies Cancel and password-authorized removal with MATE and GNOME agents; all 56 reports and database bytes survive. See the [current installer instructions](LINUX_DEB.md) for the precise Linux test scope.
