# midnightcomms Linux package verification

December 29, 2026. See [the current artifact and acceptance](dist/LATEST_INSTALLER.json). Publisher: **midnightcomms**, using a self-signed Ed25519 OpenPGP identity.

```text
5A19 3FFF 5834 5432 D92C D9DB 86D1 B58B 31AC 5E73
```

The public key is [midnightcomms.asc](packaging/debian/keys/midnightcomms.asc); its binary OpenPGP keyring and fingerprint are in the same directory. Compare the full fingerprint against a separately trusted copy before accepting a release. A valid signature establishes continuity with this key. It does not independently certify the publisher name, establish operating-system trust or assess the safety of the application.

## Verify before installing

With distro `gpgv` and `debsig-verify` already installed, run from this checkout:

```sh
python3 tools/verify_linux_deb.py \
  YOUR_INSTALLER.deb
```

The verifier checks both the whole-package detached `.deb.asc` signature and the standard embedded `debsigs` origin signature. It uses only the pinned public key and the supplied local policy. It does not modify personal keyrings or system trust. Individual `.deb` signature enforcement is not assumed from apt/dpkg. Their normal installation and privilege dialogs remain controlled by the operating system.

The verification script and public key must come from a trusted copy too. The SHA-256 file is useful for transport checks; publisher authenticity comes from verifying a signature against a trusted key.

## Verify after installing

```sh
crx-setup verify-package
crx-local-analyzer
```

The native setup window verifies the signed `package-baseline.json` with `/usr/bin/gpgv` in a fresh temporary home and the build-pinned public key. It then checks all binaries, extension files, fonts and native setup assets against the signed inventory. Missing, changed or unlisted payload files block activation. The staged per-user copy is verified again before registration switches. Existing unsigned development releases remain available for rollback and report-preserving removal; they are identified as unsigned.

The setup window exposes the full fingerprint and the self-signed status. Its local backend uses a fixed set of typed commands. It supplies account setup, Chrome instructions, health checks and a removal confirmation. The package’s root installation never launches a GUI or reads a report database. The Linux package installs its signed CRX through its local-file Chrome policy. Fully restart Chrome after installation; Developer mode and Load unpacked are not required.

## Signing key custody

The private key and its unlock material are stored in a dedicated owner-only directory outside this project, release output and package. The private key is encrypted; the containing directories use mode 0700 and the local unlock file mode 0600. No personal GnuPG keyring is used or altered. Signing containers receive only this dedicated directory, have no network and are removed afterward. Public verification tests receive no signing key.

Keep an encrypted backup of that dedicated keystore outside distributed artifacts. Future builds require the same identity. Key rotation must update the build pin and be reviewed as a release identity change; the builder never generates or trusts a replacement automatically.

The release timestamp is fixed in the versioned baseline. Standard GnuPG signatures and deterministic ar headers allow identical rebuilds of this signed development release. The builder publishes only after both signatures verify, and refuses existing output names.

References: [Debian debsigs](https://manpages.debian.org/trixie/debsigs/debsigs.1p.en.html), [Debian debsig-verify](https://manpages.debian.org/trixie/debsig-verify/debsig-verify.1.en.html), [Debian policy syntax](https://sources.debian.org/src/debsig-verify/0.35/doc/policy-syntax.txt/), and [libadwaita dialogs](https://gnome.pages.gitlab.gnome.org/libadwaita/doc/main/migrating-to-adaptive-dialogs.html).

## Chrome archive signing

The Linux package now includes a dedicated signed CRX3 and the Chrome external-extension registration. Its ID is `iolpdellfmojghkcgmdfanleeoaohefa`; the development ID stays unchanged. The encrypted RSA key and owner-only unlock file live in the dedicated private keystore’s `chrome-crx/` directory, outside the project. The public DER key is pinned in `packaging/debian/keys/chrome-extension.der` and the compiled host. OpenSSL performs standard RSA/SHA-256 signing, and the Rust CRX3 verifier checks the result before packaging. Chrome verifies and installs that local CRX without a network request.

The signed payload inventory includes the CRX, its identity/inventory record and the fixed native launcher. It also records the exact system native-host and external-CRX registration contents. Packaged native startup verifies both registrations, then stages a private matching release before serving requests. This preserves the old development host registration and protects an active worker during dpkg replacement.
