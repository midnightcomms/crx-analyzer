# Phase 4 complete on Linux

Checkpoint: December 22, 2026. The Linux x86-64 milestone now includes an explicit offline Chrome action in the extension UI and durable, searchable dynamic reports. Windows and macOS remain disabled until their own containment and native acceptance gates pass.

## Delivered workflow

- **Run offline Chrome analysis** appears beside each lookup/installed result and on saved analysis reports. Static and batch actions retain their existing behavior.
- The MV3 background worker holds a native messaging port, lets the popup close, and opens the completed report in a new tab. The latest action state/error is kept locally. A per-user file lock prevents overlapping dynamic runs.
- The Rust host acquires only from the existing allowlisted Google CRX distribution hosts. It verifies and statically analyzes the archive, then passes that same signed archive to the offline runner. Browser callers cannot provide paths, commands, execution flags, or target URLs.
- Runtime Python/Node scripts are compiled into the host and materialized in a private temporary workspace. The installed host was exercised from `/tmp`; it does not need the repository checkout.
- Reports use `kind: dynamic_analysis`, outer report schema 1 and dynamic evidence schema 1. Static verification and browser evidence must agree on extension ID and archive SHA-256. Invalid containment evidence, an external network response, missing versioned evidence, or inconsistent times is rejected before storage.
- Saved reports has a Dynamic analysis filter. Indexed search includes request URLs/methods/errors, script paths, actions, coverage, worker health, and runtime errors. Dynamic reports also open the forensic source viewer, including original-byte file hashes.

## Isolation and bounded execution

The UI preflight actually launches a constrained namespace using the user memory controller. Each real Chrome run repeats isolation checks. Bubblewrap creates user, PID, network, IPC and UTS namespaces, read-only system/input mounts, no host home, and bounded `/work` and `/tmp` filesystems. Chrome retains its own namespace and Seccomp sandbox, verified through `chrome://sandbox`. DevTools uses a private pipe.

The scope requests 2 GiB memory, zero swap and 256 tasks. Per-process limits include 20 CPU seconds, 64 MiB file size, 512 descriptors and no core dumps. The browser runner has a 40-second deadline and 512 KiB output cap. A native supervisor imposes a 180-second runner deadline, kills its process group, stops the entire user scope including detached descendants, and removes its temporary workspace on completion/failure. Only loopback exists inside the namespace. TCP and UDP literal-IP probes fail with ENETUNREACH; a direct external DNS probe fails. Extension targets cannot reach the host's loopback services.

Signed archive verification precedes extraction. Extraction occurs inside the namespace with path/type/duplicate checks, at most 5,000 files, 20 MiB per member and 200 MiB total. The archive and disposable Chrome profile are deleted after the run. A publisher's verified key can be added to the unpacked manifest to preserve its original extension ID; this modification is recorded.

## Exercised behavior and honest coverage

A run loads the extension into a fresh profile, visits two isolated local pages, performs local selection/double-click/Escape input, and opens declared popup/options pages as extension tabs. Reports list completed/skipped/failed actions, declared versus parsed scripts, module workers, runtime errors, and HTTP/WebSocket attempts with recorded outcomes. Worker responsiveness has a 750 ms probe deadline; an unresponsive worker is reported as partial coverage, and any execution termination is recorded.

This is bounded observation, not exhaustive execution or an automatic malware verdict. Parsed scripts establish compilation/coverage evidence, not all branches executing. Content scripts with specific host matches may not run. Login, authenticated flows, actual toolbar handlers, browser-restart startup, every browser API side effect, and arbitrary site sequences remain unexercised. DevTools can miss early events. Evidence lists and strings are bounded and report truncation/limits. No request bodies, cookies or header values are captured by the Chrome runner.

## Acceptance evidence on this Linux machine

- Rust: **47 tests passed**, one existing optional scale benchmark ignored. Clippy with `-D warnings` passed. JavaScript syntax/background checks and Python compilation passed.
- [Real popup-generated dynamic report](benchmarks/phase4-linux-ui-dynamic-report-2026-12-22.json): the popup was left while the action ran; the report opened, remained searchable by kind and observed domain, and opened its forensic viewer with SHA-256/SHA-512 and JSON syntax highlighting. Existing reports, batches, options, retention, legacy import and the 1,000-item catalog smoke also passed.
- [Expanded trusted Chrome fixture](benchmarks/phase4-linux-expanded-chrome-fixture-2026-12-22.json): module import, worker/content scripts, popup/options scripts and blocked target/literal-IP/WebSocket attempts were observed. UDP/DNS checks confirmed isolation.
- [Signed CRX checks](benchmarks/phase4-linux-signed-chrome-2026-12-22.json): Google Dictionary loaded with its original ID; wrong-ID and unsigned archives were rejected before Chrome launch.
- [Adversarial containment checks](benchmarks/phase4-linux-adversarial-containment-2026-12-22.json): output flooding, a detached child and a hung module worker were bounded; scopes stopped and temporary workspaces were removed.
- Isolated extractor regression checks rejected traversal, symlinks and oversized script entries. Native supervisor tests rejected output flooding and terminated a stalled runner. Store tests rejected mismatched hashes/IDs, missing sandbox gates, retained archives and external responses.
- [Installed-host example](examples/google-dictionary-dynamic-2026-12-22/README.md): generated outside the repository and saved in the normal local report library. Only JSON evidence and capture metadata remain.

These are observed acceptance results for this Linux machine, not a certification of resistance to every kernel/browser escape.

## Reproduce

```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo build
python3 tools/linux_chrome_probe.py --check
python3 tools/linux_chrome_probe.py --self-test
python3 tests/phase4_linux_containment.py
python3 tools/phase4_extractor_self_test.py
python3 tools/phase4_signed_crx_smoke.py --chrome-only
python3 tests/chrome_ui_smoke.py --live-dynamic
```

The older [JavaScript-stub probe](tools/linux_dynamic_probe.py) remains a separate diagnostic CLI; the supported UI dynamic action uses real Google Chrome. Windows work stays staged in [WINDOWS_STAGE.md](WINDOWS_STAGE.md).

## Automatic analysis and report wording

December 22 follow-up: every new dynamic report now includes automatic runtime error attribution. Every new static/dynamic report also includes a versioned 0–100 suspicion score with source locations, category caps and coverage information. Both are searchable; saved rows display scores. Runtime failures add zero score points. [Model rules and limits](ASSESSMENT_MODEL.md) are documented.

The [fresh Urban VPN report](examples/urban-vpn-automatic-2026-12-22/README.md) scored 30/100. Four errors formed two packaged null-access groups; both recurred in an independently isolated delayed replay. The generic model identifies the code source with high confidence and leaves the trigger unknown. All investigation and replay stayed offline.

[Acceptance results](benchmarks/automatic-analysis-linux-acceptance-2026-12-22.json): 53 Rust tests passed, one optional benchmark ignored; Clippy, JavaScript syntax/background checks, the offline readiness fixture, containment checks, live Chrome report workflow and saved sample UI passed. The UI checks cover score expansion, search, automatic error analysis, the archive viewer and report overflow. Full-page screenshot capture stalled on a long report; viewport captures with a deadline passed.

Report banners and repeated caveats were removed. Labels and summaries use shorter wording; test coverage, method and scoring limits are available in expandable sections. These changes apply to the shared UI, including saved examples.
