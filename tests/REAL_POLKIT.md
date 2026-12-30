# Real Polkit uninstall regression

Run from Linux amd64 with the prepared local `crx-deb-vm:debian13-midnight` image, Docker access, and the genuine local Polkit, MATE and GNOME authentication packages already installed:

```sh
python3 tests/run_real_polkit_vm.py \
  --package dist/crx-local-analyzer_0.2.0~dev20261226.11_amd64.deb \
  --output benchmarks/real-polkit-new-run
```

The output directory must be new. `--reports` selects a local SQLite report library; the default is the current user's analyzer library. The source is opened read-only and backed up to a private temporary file. Only that backup enters the VM. `--image` selects an already prepared local image; Docker uses `--pull never` and `--network none`. QEMU has no network adapter. No package, dependency, kernel or extension is downloaded.

The runner copies genuine local public Polkit binaries, policy files and only libraries absent from the guest. SHA-256 provenance is recorded, existing guest libraries are left in place, and distro setuid permissions are restored only inside the guest filesystem. It never installs these files on the host.

The booted VM starts the actual Polkit daemon and normal PAM Unix password authentication. A generated password belongs only to the disposable VM account. That account logs in on an active kernel virtual console, `seat0`, then runs the real MATE or GNOME graphical agent with Xvfb. A detached PTY is not equivalent to a local desktop seat: the package deliberately denies its `any` context. No policy exception or automatic authorization rule is added.

For each graphical agent, the test installs the exact signed package and opens its shipped GTK setup window. It proceeds through the app's uninstall confirmation, waits for the agent's real authorization window, presses Cancel, and verifies that the package, registrations and report bytes are unchanged. It then requests removal again, enters the VM account's password in the actual agent, and verifies successful removal, unchanged report count, unchanged report payload hashes and an identical SQLite file.

Polkit's own journal records cancellation and successful one-shot authorization for `org.midnightcomms.crx-local-analyzer.remove`. The runner saves screenshots, policy output, public binary provenance and per-agent results. Credentials, the VM disk and the private report backup are discarded. The live installation and Chrome profile are never removed or modified.

The saved VM is Debian 13. Polkit/agents are the genuine Ubuntu/Mint binaries listed in each provenance record, using the guest's standard PAM and remaining system libraries. This verifies the real authentication and package-removal path in a minimal Linux GUI session; it does not claim full desktop-environment or accessibility-service coverage.

To include Chrome removal/recovery before the Polkit checks, pass `--previous-package` with an earlier local `.deb`. The extra test installs that revision normally, asks Chrome to remove its own fixture extension, upgrades the package, and verifies setup detects the saved removal. It then enables Developer mode through Chrome’s visible switch and drags the shipped GTK recovery-folder control onto Chrome using native X11 pointer input, clicks Finish Chrome recovery, restarts Chrome, and verifies that the managed copy and native report connection return. The profile is disposable; no profile preferences are edited. Read-only `developerPrivate.getExtensionsInfo` is used only to observe the fixture state, never to install an extension.

For automatic policy recovery, use revision 13 or later with `--automatic-recovery --previous-package <revision-12.deb>`. The normal fixture profile records removal before the new policy package is installed. Chrome restarts with Developer mode off and reads the signed update file directly. The policy-installed extension is not inspected through a debugger: the test uses native desktop selection/copy and screenshots to verify its real Saved reports view. It also runs deep offline health checks, verifies policy removal after each real Polkit uninstall, and reinstalls the extension automatically. No global debugger policy is relaxed. Current evidence is linked from [LINUX_DEB.md](../LINUX_DEB.md).
