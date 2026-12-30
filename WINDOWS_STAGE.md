# Windows static-analysis stage

Status: queued after the Linux Phase 2 work. The Windows installer and native host path exist, but `worker::analyze` and `worker_sandbox::lock_down` currently fail closed before static analysis. No Windows containment claim has been validated. This file is the handoff for the next platform pass.

## Required boundary

- Start the worker inside an OS-enforced AppContainer with **no network capabilities**. Containment must apply at process creation, before the worker reads CRX bytes.
- Pass the CRX only through a broker-created pipe. The worker must not receive the temporary archive path, browser profile path, report store path, or reusable network handle.
- Grant only the executable and required runtime files. Audit the DACL and inheritance of stdin/stdout handles so they are usable by the AppContainer but no other broker handles are inherited.
- Add a Job Object with memory, CPU, process-count, and wall-time controls. The broker's transfer deadline already covers a worker that stops reading its pipe.
- Keep `analyze_crx` unavailable if any AppContainer, pipe, or job setup fails. A restricted token without AppContainer network isolation is not an acceptable fallback.

Microsoft documents [AppContainer isolation](https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation) and [launching an AppContainer](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer). Its newer [CreateProcessInSandbox API](https://learn.microsoft.com/en-us/windows/win32/secauthz/createprocessinsandbox) is marked experimental and Windows 11 only; do not adopt it without confirming its availability and behavior on the target releases.

## Implementation touchpoints

| File | Windows work |
| --- | --- |
| `src/worker.rs` | Create the contained child with tightly scoped pipe handles and enforce Job Object limits. Replace the current Windows fail-closed gate only after native tests pass. |
| `src/worker_sandbox.rs` | Add a worker-side check that the expected AppContainer identity and absence of network capabilities are in effect before reading stdin. |
| `src/bin/crx-static-worker.rs` | Extend the containment self-test to Windows APIs and avoid Unix-specific probes. |
| `src/install.rs` | Smoke-test per-user native host registration and worker installation in Chrome on Windows. |

## Native acceptance tests

1. The contained worker parses a signed CRX and returns a report through the native host. A tampered archive and an ID mismatch are rejected.
2. TCP to an external IP and loopback, UDP, and named-pipe or local-socket egress attempts fail without contacting the target. Test with a local listener to confirm **no connection is observed**, not only that the worker returns an error.
3. Reads and writes outside the worker's minimal runtime grants fail. Child process creation, registry writes, and access to the browser profile and report store fail.
4. A worker that stops reading stdin is killed by the broker deadline; an oversized report is truncated or rejected without hanging the browser.
5. The temporary CRX is closed and discarded after success, parser failure, sandbox failure, and timeout.
6. Run the native host and unpacked extension in Chrome on a Windows machine or Windows CI runner. Record Windows build, architecture, Chrome version, and test results here before marking Windows supported.

## Current Linux reference

Linux x86-64 applies a syscall allow list in `src/worker_sandbox.rs` before reading stdin. Its self-test checks TCP, UDP, local socket, file read/create, and child-process denial. The broker enforces a deadline across archive transfer and analysis. This is a behavior reference for Windows tests, not a Windows implementation.
