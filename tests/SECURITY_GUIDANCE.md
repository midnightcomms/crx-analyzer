# Security guidance checks

The four formerly missing OWASP checks are exercised by `cargo build --example owasp_fixture_plan --offline`, `node tests/owasp_dataflow.test.js`, and `python3 tests/owasp_dataflow_linux.py`. The helper parses trusted fixture text without execution. The native test requires the existing authorized Linux namespace and Chrome dependencies. It checks source-bound canary recipes for all four topics, rejected unknown transforms, source-hash/range failures, storage key cleanup, and page-world denial controls. A primitive result must never become a confirmed extension issue or an authorization decision.

Run `cargo test --offline` for catalog completeness, scoring deduplication, coverage gaps, manifest patterns, and CSP positive/negative controls. Run `node tests/guidance_policy.test.js` for matching trusted-controller CSP parsing behavior.

`python3 tests/security_validators_linux.py` exercises real Chrome with local fixtures inside the existing network namespace. It verifies wildcard external IDs, an HTTP update declaration without an update request, an absent permissive CSP rejected by the validator, wrong-file checks, source-hash rejection, and the existing HTML, code-generation, resource and proxy controls. These tests do not disable Chrome CSP or forge extension configuration to make a target path run.

`tests/chrome_ui_smoke.py` accepts a new-model sample report and checks the 26-topic view, the 13-topic OWASP filter, visible coverage gaps, safe reference links, score navigation, and both report modes. It uses a disposable report store and browser profile.
