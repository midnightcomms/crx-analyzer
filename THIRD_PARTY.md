# Components and source availability

Project-owned CRX Local Analyzer code is Copyright 2026 midnightcomms and is
licensed under Apache-2.0. See LICENSE and NOTICE. That license does not replace
third-party licenses.

The Linux package includes a component inventory and original available notices
under `/usr/share/doc/crx-local-analyzer/third-party`. The inventory records the
locked Rust package name, version, declared SPDX expression, authors, origin and
notice paths. Nested notices are retained, including bundled native code and
Unicode data. An upstream crate that omits a standalone license file is recorded
as declaration-only; its published Cargo metadata and complete source are retained
in the source archive. No attribution is invented for an upstream component.

The package also includes a complete offline source archive under
`/usr/share/doc/crx-local-analyzer/source`. It contains project source, the exact
locked vendored Rust dependencies, build scripts, local assets and the unmodified
ExifTool source archive. SOURCE_BUILD.md inside explains offline rebuilding.
Source manifests and checksums identify the inputs used for this package.

ExifTool 13.68 is shipped as a separate, unmodified Perl program with its modules,
upstream README, Artistic and GPL-1 license texts, provenance and complete source.
Its Perl licensing choices remain those declared by upstream. The bundled Ubuntu
and Ubuntu Mono font files retain the Ubuntu Font Licence; js-beautify 2.0.3
retains its MIT license. Their original notices accompany the files.

Google Chrome and system prerequisites such as Perl, Node, GTK, Bubblewrap,
systemd and libc are not bundled in the main .deb. Obtain those through their
normal distribution channels before an offline installation. Earlier dependency
kits remain development artifacts; this release's public artifacts are the main
.deb, its signatures/checksum and the matching source archive. The old kits are
not covered by the main package's component review.

This inventory describes the local release inputs. It is not an advisory feed or
a security endorsement of a dependency. The build and analysis do not contact
license, reputation or package services.
