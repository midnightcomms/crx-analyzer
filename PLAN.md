# Implementation plan

## Product boundary

The Chrome extension offers **Look up by name** and **Scan installed**. A user starts a check with a button; the extension opens the completed report in a new tab. Reports stay on the device and are searchable in the extension UI. Only the acquisition component may contact Chrome's CRX distribution service. Analysis, triage, and any dynamic execution must have no outbound network access and must never contact domains found in the extension.

The browser `management` API supplies installed extension metadata and IDs; it does not expose other extensions' source files. The native host retrieves a CRX by ID. Some installed or enterprise extensions may not be available from the Chrome Web Store, so those items need a clear "archive unavailable" result rather than an invented verdict.

## Phases

| Phase | Deliverable | Exit criteria |
| --- | --- | --- |
| 1. Bridge and acquisition | Stable development ID, native messaging host, per-user installers, local name catalog seed, installed inventory, CRX download to auto-deleting temporary storage, acquisition report in a new tab | Linux browser smoke test; Rust protocol and installer tests; native macOS and Windows smoke tests still required |
| 2. Static analysis | Isolated worker, CRX3 signature and ID verification, bounded extraction, manifest and code inspection, domain/URL/request inventory, permission review, bundled library inventory | Evidence locations for each finding; false-positive fixtures; no worker egress; no archive bytes retained after analysis |
| 3. Reports and scale | SQLite report store, search/filter UI, metadata and timestamps, report schema versioning, retention controls, batch jobs | 1,000-extension benchmark with bounded memory and resumable jobs; clear per-extension failures |
| 4. Dynamic analysis | Separate offline execution environment with monitored browser APIs and local sinks | Demonstrated no egress on Linux, macOS, and Windows; target-domain connection attempts observed without reaching target domains |

The Linux x86-64 Phase 2 static baseline has passed its local exit checks; the evidence and limits are recorded in [PHASE2_STATUS.md](PHASE2_STATUS.md). Static analysis remains evidence-led rather than exhaustive. The cross-platform rollout remains open because macOS and Windows worker containment has not been implemented or natively tested.

The Linux Phase 3 exit criteria are complete; [PHASE3_STATUS.md](PHASE3_STATUS.md) records the evidence. It includes durable SQLite reports and batch history, indexed paged search, legacy import, local ranked-catalog snapshots, and retention. A disposable Chrome UI smoke and a real one-click CRX analysis passed. A release-build runner completed all 1,000 entries of the sourced January 2025 catalog with bounded sampled memory, durable resume, 790 verified reports, and 210 explicit per-item failures. A separate December 2026 snapshot covers 1,000 entries among one provider's tracked listings. Neither dated set establishes the present-day global top 1,000.

The **Linux Phase 4 milestone is complete**: [offline Chrome analysis is integrated into the extension UI and searchable local report store](PHASE4_LINUX_STATUS.md). The native host embeds the runtime assets, acquires and verifies a CRX, and runs the matching archive in a disposable Chrome profile inside Bubblewrap and a constrained user cgroup. Reports have a separate dynamic kind/schema, record exercised actions and unobserved or unresponsive contexts, and keep static evidence linked by archive hash. The Linux UI, signed-archive rejection, namespace, output/deadline, detached-child, and hung-worker acceptance checks are recorded with the milestone. Coverage remains bounded; site-specific, authenticated, and untriggered behavior is explicitly unknown. Cross-platform Phase 4 acceptance remains open for Windows and macOS.

Windows is the next native platform. Its containment requirements, implementation touchpoints, and acceptance tests are staged in [WINDOWS_STAGE.md](WINDOWS_STAGE.md). macOS remains fail closed until its own native sandbox is implemented and tested.

## Static analysis requirements

- Verify CRX signatures and requested extension identity before trusting archive metadata. Bound compressed and expanded sizes, file counts, path lengths, recursion, and read time. Reject unsafe paths and links.
- Inventory every file, executable script, service worker, content script, injected code path, web-accessible resource, and embedded package. Identify library names, versions, evidence, and confidence; treat minified code and source maps cautiously.
- Extract literal and constructed URLs, domains, schemes, HTTP methods, request bodies or parameter names where statically visible, and API sites (`fetch`, XHR, WebSocket, navigation, form submission, `chrome.*` network APIs). Distinguish observed code behavior from potential behavior and unresolved dynamic strings.
- Review permissions and host permissions in context of code paths. Flag broad site access, network interception, cookie or storage access, script injection, native messaging, downloads, clipboard, and similar powers only with an explanation of how the extension uses or could use them.
- Record extension ID, name, publisher/source metadata when available, version, install type, CRX hash, capture time, analysis time, catalog snapshot, rule set version, and tool version. Keep a brief user summary above an expandable SME evidence section.
- Keep `secure.software` enrichment limited to identified libraries. Any use must operate from a locally stored data snapshot; live package queries during triage would violate the local-only rule.

## Isolation model

The acquisition broker has narrowly scoped HTTPS access to Chrome's CRX service and writes to a temporary file with a size cap. The worker receives the file through a local handle, loses network capability, runs under a low-privilege identity or OS sandbox, and has CPU, memory, file, and time limits. The report database and browser profile are outside the worker's writable view. The worker must complete and close its archive handle before the acquisition broker returns so the temporary file can be discarded.

Dynamic analysis needs a stronger boundary than the static parser: an offline browser/VM or equivalent OS-enforced sandbox with no network interface or a deny-all egress rule. Redirecting DNS alone is insufficient because code can use literal IPs, proxy APIs, or alternate protocols. A local fake endpoint can capture attempted requests, but the real destination must be unreachable. If that boundary cannot be demonstrated on a platform, dynamic mode stays disabled there.

## Open decisions

- Find an attributable, maintainable source for name-to-ID mapping and popularity rank. The bundled `catalog.json` is only a manual seed; users can now import a [local ranked snapshot](CATALOG_FORMAT.md). The Chrome Web Store developer API is not assumed to provide a public top-1,000 catalog.
- Obtain an attributable ranking with broad enough coverage for a present-day global top-1,000 claim. The [archival snapshot](CATALOG_FORMAT.md) has already supplied a completed real 1,000-extension acquisition and analysis benchmark, and a second tracked-listings snapshot supports local lookup experiments.
- Define policy for non-store and unavailable installed extensions. Local browser files should not be read by an extension without an explicit, separately reviewed mechanism.
