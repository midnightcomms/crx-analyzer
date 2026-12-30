# Contributing

The current supported analysis platform is Linux x86-64. Keep analysis and triage
offline, preserve the user's library, and use the same rules for all extensions.
Source observations, synthetic controls and unconfirmed caller inputs must stay
distinct in reports and scores.

## Source checks

Use Rust/Cargo, a C compiler, Node 18.19+ and Python 3.11+. The beta was built with
Rust 1.100.1. The normal checks run without Chrome, a CRX, a saved report, root
access or a publisher key:

```sh
python3 tools/check_source.py --offline
python3 tools/check_public_tree.py
```

The first command runs Rust tests for all targets, Clippy with warnings denied,
all JavaScript test files, Python syntax checks and version-ordering tests. Its
temporary HOME keeps test databases away from the normal report library while
retaining access to the existing Cargo/Rustup cache. `--offline` prevents Cargo
from resolving dependencies over the network. A first development build may need
an explicit connected dependency download, or the vendored release source bundle.

The public-tree check reads the Git index, including the exact staged file bytes.
Run it after staging and before committing. It rejects reports, captured archives,
private-key formats, common credential formats, personal home-directory paths,
unexpected binary assets and large generated files. It permits the required
public publisher keys and verifies the pinned ExifTool source archive. These
checks supplement review; inspect `git diff --cached` before committing.

## Integration checks

Linux sandbox, Chrome, installer and Polkit checks have their own prerequisites:

- [Security guidance fixtures](tests/SECURITY_GUIDANCE.md)
- [Real Polkit desktop tests](tests/REAL_POLKIT.md)
- [Linux setup](LINUX_SETUP_STATUS.md)
- [Installer release gates](RELEASE_GATES.md)
- [Opt-in live Store intake](LIVE_STORE_TESTING.md)

Use trusted synthetic fixtures or a CRX explicitly supplied for testing. Store
acquisition is a separate connected step. Execute extension code only inside the
existing fail-closed worker or offline Chrome containment. Keep the normal browser
profile and report library out of test workspaces.

Create `benchmarks/` when running a script that writes evidence there. Captured
report tests are explicitly opt-in and require local fixtures; those fixtures are
excluded from Git. Rust fixture helpers under `examples/*.rs` are project source
and remain tracked. Historical phase notes may link to excluded local captures.

## Repository and release files

Commit source, synthetic test inputs, documentation, LICENSE/NOTICE and required
third-party source and notices. Keep reports, CRXs, backups, browser profiles,
screenshots, private keys, password files, tokens and personal machine paths out
of commits. Keep private signing keys outside the checkout.

The source tree includes only public verification keys. Changing a publisher pin
requires its own reviewed build and distribution identity. Do not replace an
installed release's trust pins to bypass a verification failure.

Use the package builders to produce release outputs under `dist/`. Preserve
already signed release files: source-tree preparation after a release does not
change that release's signed source inventory or acceptance record. Publish
installer binaries and their matching source archive as release assets rather
than adding them to Git history. Older APT dependency kits remain local development
artifacts outside the main package's redistribution review.

Keep fixes scoped, describe the behavior and relevant validation, and preserve
report/schema compatibility. Changes that affect containment, migration, package
hooks or removal need the corresponding native Linux checks.
