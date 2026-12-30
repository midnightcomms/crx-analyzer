# Initial Linux release acceptance

The initial beta is **0.2.1-beta.1**. Its signed release directory contains the
exact package, matching complete sources, release notes, public key, signatures,
checksums and an acceptance summary. [Release notes](RELEASE_NOTES.md) distinguish
this beta's offline tests from the earlier development build's live intake tests.

The separately authorized [live Store/download follow-up](LIVE_STORE_TESTING.md)
is tracked by the current installer record. The original four-gate VM run below
remains an offline test; live intake results are recorded separately.

Scope: Linux x86-64, Ubuntu 24.04 LTS and Debian 13, native Google Chrome Stable
158 minimum. The test matrix records exact OS, kernel, Chrome and package hashes.
Only tested versions are certified by that evidence. Windows/macOS, Snap/Flatpak,
other architectures, other browser channels and RPM packages are outside this release.

## Gates

1. **Licensing and source inputs.** Project code is Apache-2.0 by the owner's choice.
   Ship LICENSE/NOTICE, the component/license inventory, original available nested
   notices and a complete offline source archive. Verify that the archive matches
   the package's source inventory and resolves its locked dependencies with an empty
   Cargo registry. Exclude reports, captured CRXs, browser profiles and signing keys.
   System prerequisites are not bundled in the main .deb. Historical dependency kits
   are development artifacts with a separate redistribution review outstanding.
2. **Exact package, real desktop.** Install the final signed artifact in fresh,
   booted offline Ubuntu and Debian VMs. Test actual managed Chrome installation and
   update, native report access, deep health, backup/restore, real scan cancellation,
   genuine Polkit Cancel/Uninstall, removal/reinstallation and report/CRX preservation.
   Record the final package hash; earlier prompt evidence is not a substitute.
3. **Interrupted operations.** Inject SIGKILL at real SQLite WAL writes during
   restore and schema migration, and on each side of native registration replacement.
   Inject ENOSPC during actual SQLite writes. Check integrity, original report/CRX
   hashes, valid recovery snapshots, matched runtimes and successful retry. Normal
   cancellation, preflight low-space checks and unsafe-backup rejection remain gates.
   Fault injection exists only in a test library; no product test bypass is added.
4. **Release instructions and support.** Use LATEST_INSTALLER.json for the current
   artifact. Explain prerequisites, management policy, restart, backup/restore,
   manual updates, removal, signing and offline boundaries. The minimum Chrome
   version matches the locally tested range instead of the old untested 130+ claim.

## Acceptance record

`dist/LATEST_INSTALLER.json` points to the aggregate acceptance and the exact
artifact hash after all gates pass. Native VM and container records identify their
own scope. Tests use disposable homes and read-only copies of existing reports.
The original library and saved CRXs are hashed before and after the work.

All tests in this release-gate run are offline: Docker never pulls images, test
containers have no network, VMs have no network adapter and archive analysis uses
an existing local Chrome cache fixture. No live Store/download check is claimed.
That check requires a separately authorized acquisition-only connected run. Offline
fixture/parser tests do not establish availability of a remote Store endpoint.

## Remaining analysis limits

The 13 Urban VPN caller-authorization questions remain unconfirmed. Unsupported
traces, absent startup state and unexercised callers are reported as such. A completed
primitive or source test does not establish caller authorization. These limits must
never be rendered as a passed security check or a confirmed exploit. The score can
include explicit assumptions with links to attempted tests and coverage limits.

The next public release step is publishing the verified artifacts, signatures,
checksums, trusted publisher fingerprint and release notes. Publishing is separate
from building and testing. No automatic updater or Store listing is introduced.
