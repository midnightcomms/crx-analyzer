# Phase 2 static-analysis status

Checkpoint: 2026-12-10. The Linux x86-64 static-analysis baseline meets the Phase 2 exit checks. Windows is the next platform pass in [WINDOWS_STAGE.md](WINDOWS_STAGE.md). macOS and Windows analysis remain fail closed until native containment is implemented and tested.

| Exit check | Linux evidence |
| --- | --- |
| Signed identity | CRX3 developer signature, Chrome Web Store proof, and requested extension ID are verified before archive metadata is trusted. Tampered and mismatched inputs were rejected in the browser smoke test. |
| Bounded archive | 100 MiB CRX input, 5,000 ZIP entries, 300 MiB declared expanded size, 10 MiB per scanned text file, safe paths and file types, bounded finding lists, and an 850 kB report budget. |
| Evidence locations | URL interactions, permissions, API calls, site scopes, entry points, libraries, and network rules carry archive file locations. Network rules and source-map/package clues currently use file-level evidence; rule IDs and confidence labels distinguish them. |
| False-positive fixtures | Tests keep unrelated `.open()` calls out of XHR findings, separate nested `headers.method` from the HTTP method, leave dynamic URL construction unresolved, avoid promoting HTML/CSS comments, and require embedded source-map content for package clues. |
| No worker egress | A syscall allow list is installed before the worker reads CRX bytes. The containment self-test confirms denial of TCP, UDP, local sockets, file reads and creation, and child processes. The public CRX still analyzes under this policy. |
| Temporary CRX lifecycle | The broker streams the CRX into an unlinked temporary file and passes bytes through a pipe. The worker receives no path. The broker supervises archive transfer and analysis under one deadline; the temporary handle closes when the request ends. |
| Analyst report | The local report shows a short summary, metadata and timestamps, URLs/hosts/request methods and visible request field names, permission context, packaged network rules, library/package clues, binary components, and explicit limitations. Reports stay in `chrome.storage.local`. |

The static pass is intentionally evidence-led and returns `review_required`, not a malware verdict. Computed values, runtime-created network rules, injected code, nested archives, and binary internals can remain unresolved. No extension code is executed or sent to a cloud analysis service.

Final Linux check: Google Dictionary (`mgijmajocgfcbeboacabfgobmjgjcoja`) version 4.2.6 yielded 23 archive files, 18 URL findings, two library clues, verified signature and Web Store proof, and no URL-list truncation. The end-to-end broker request took about 0.5 seconds on the test machine. These sample-specific values may change after an update.

## Platform gates

- **Linux x86-64:** Phase 2 static baseline verified locally.
- **Windows:** next platform; [implementation and native acceptance tests](WINDOWS_STAGE.md) staged, no sandbox claim yet.
- **macOS:** fail closed; native worker containment and smoke tests remain outstanding after Windows.
