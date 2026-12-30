# Linux installation

The initial release targets Linux x86-64, Ubuntu 24.04 LTS and Debian 13, with
native Google Chrome Stable. Chrome **158 is the minimum**. The local test matrix
covers Chrome 158.0.8127.107 and 159.0.8154.112; the earlier claim of Chrome 130+
is withdrawn. Other architectures, browsers/channels, Snap/Flatpak, Windows and
macOS are unsupported for this release. Analysis requires working user namespaces,
Bubblewrap, a systemd user session and its memory controller. Failed isolation
checks block analysis.

## Choose the current package

The initial beta is **0.2.1-beta.1** (Debian `0.2.1~beta1-2`, Chrome `0.2.1.1`).
See [release notes](RELEASE_NOTES.md) and [standalone verification instructions](BETA_RELEASE.md).

[Latest installer and acceptance records](dist/LATEST_INSTALLER.json) identify the
current .deb, its exact SHA-256 and tests. Use that record instead of historical
revision links. [Release gates](RELEASE_GATES.md) define the final acceptance scope.

The package needs no Rust, Cargo, npm, checkout, server or permanent daemon.
Before offline installation, install the declared distro prerequisites: Python
3.11+, Node 18.19+, Bubblewrap 0.9+, systemd 255+, dbus-user-session, GTK 4.14+,
libadwaita 1.5+, fontconfig, Perl 5.38+, coreutils, gpgv, libc 2.39+ and libgcc.
Chrome is a separate prerequisite. A graphical Polkit agent and pkexec are needed
for the app's Uninstall button; package-manager removal is also available.
ExifTool 13.68 and its complete module tree are bundled privately.

Verify the detached signature against the independently trusted midnightcomms
key before installing. [Signing instructions](LINUX_SIGNING.md) include the full
fingerprint. With dependencies already present, installation is local:

```sh
sudo dpkg --install ./YOUR_INSTALLER.deb
```

Exit Chrome completely and reopen it. The package installs or restores its signed
extension automatically. Developer mode, dragging folders and a download server
are unnecessary. Open the extension, then **Options → System health**. Run the
deep check before the first scan. The Linux application menu also provides the
native setup window and Uninstall.

## Chrome management and updates

The package owns one Chrome `ExtensionSettings` entry for extension
`iolpdellfmojghkcgmdfanleeoaohefa`. It installs the bundled CRX through
`file:///usr/lib/crx-local-analyzer/chrome-package/updates.xml`, requires that
bundled version and preserves the extension ID on updates. Chrome labels this
copy **Installed by enterprise policy** and may show **Managed by your
organization**. Chrome's Remove/Disable controls are unavailable for this copy;
use the app or package manager. Other extensions and policies are not managed.

Installation refuses conflicting or customized policies rather than replacing
them. It does not rewrite browser profile preferences, enable Developer mode,
relax debugger policy, enroll a browser, start a server or close browser windows.
The package's older external-CRX registration remains for compatibility.

Install a newer signed .deb using the same package-manager command, then fully
restart Chrome. Updates are manual; there is no background updater. An older
package cannot open a newer unsupported report schema. Keep a backup before a
version change. The development prototype has ID
`lfjkjihnfdfmkjpedohcfncaplbkckch`; **Finish update** verifies the packaged copy's
native connection and reports before disabling that exact prototype after a click.
Its Chrome data is kept. Active analysis blocks handover and runtime replacement.

## Reports, backups and removal

Reports, catalogs and batches live in
`~/.local/share/crx-local-analyzer/reports.sqlite3`. Kept CRXs live separately in
that private application directory. Package install, upgrade, removal and purge
never open or erase the library. Root package hooks never enter user homes.

**Options → Backup and restore** makes local `.crxbackup` bundles, including saved
CRXs by default. Restore validates input offline in a separate workspace, previews
conflicts and merges missing data. Conflicting report IDs block restore; existing
records and CRXs are never overwritten. Earlier-schema migrations first create a
consistent SQLite recovery snapshot. Interrupted operations can be checked and
retried; recovery is not an automatic schema downgrade.

**Analysis activity** shows real scan stages and elapsed time. Cancel stops the
worker or offline Chrome scope before report commit. Closing the popup leaves the
scan running. **Storage management** shows usage and previews explicit cleanup;
a CRX limit blocks new retention without deleting existing files.

Open **CRX Local Analyzer → Uninstall** and use the normal Polkit dialog. Cancel
keeps the package. Authorized removal invokes only the fixed package-removal
helper. Alternatively:

```sh
sudo dpkg --remove crx-local-analyzer
```

Removal deletes the package's own system files, policy and registrations. Reports,
saved CRXs, backups and private runtime copies remain. Restart Chrome afterward.
It does not reenable an older disabled prototype. Per-user development cleanup is
separate: `crx-setup uninstall --keep-reports`.

## Health and offline boundaries

```sh
crx-setup verify-package
crx-setup package-status
crx-setup chrome-status
crx-setup doctor --packaged --deep --json
```

Only a real Chrome/native session proves the extension is connected. Health checks
use trusted local fixtures, exercise image metadata extraction, preserve Chrome's
sandbox, block egress and clean up their temporary workspace. The analysis browser
cannot see host installation policy or the normal browser profile. Existing report
content is not changed by health checks.

Store lookup and obtaining a new CRX are explicitly online Google-only actions.
Rerunning a kept CRX, analysis, report search, backup, restore and health checks are
local. The separate [live Store checks](LIVE_STORE_TESTING.md) are linked from the latest
installer record; offline VM acceptance does not establish remote availability. A suspicion score ranks review work; unconfirmed callers and tests
that could not run remain visible and do not become confirmed vulnerabilities.

## Licensing, sources and distribution

Project code is Apache-2.0, Copyright 2026 midnightcomms. The .deb includes LICENSE,
NOTICE, component notices and complete offline project/dependency/ExifTool sources
under `/usr/share/doc/crx-local-analyzer`. See [THIRD_PARTY.md](THIRD_PARTY.md).
The main .deb does not redistribute Chrome or system dependencies. Earlier Perl
APT kits remain development artifacts outside this release's component review.
Public Chrome Web Store publication is a separate distribution route; this release
uses the Linux local-policy route described above.
