# Finding validation and scoring

Updated December 24, 2026. `finding-validation-v2` governs confirmed findings; `extension-guidance-v3` scores review priority, including explicitly stated assumptions. A detected construct or permission can warrant review without establishing a defect. Older `extension-guidance-v1` and `evidence-concerns-v1` captures keep their original model and score.

## Input evidence and score adjustments

Version 3 applies the strongest supported result once per rule family:

| Result | Score effect | Scope |
| --- | --- | --- |
| A fresh page marker reaches an original HTML or code-construction sink through a verified ordinary caller stack | HTML 4 → 8; code construction 5 → 10 | Establishes page input at the sink, not an exploit or missing authorization |
| A source-bound privacy projection retains a synthetic canary with native positive and negative controls | Add 2 to that privacy family's base weight | Tests the projection and primitive; original execution, real contents and consent remain open |
| Every recorded code-construction site rejects all supported original-function test cases under its own Chrome policy | Code construction 5 → 2 | Reduces priority for the tested context; does not close the caller question |
| Page input reaches code construction and all recorded constructor sites are blocked by policy | Code construction 5 + 5 − 3 = 7 | Retains both the observed input path and the tested policy restriction |
| An input is verified as a closed packaged literal | Zero for that observation | Other observations in its family remain scored |
| A reproduced decoder boundary failure or blocked remote plaintext attempt | Existing confirmed-family weights replace the assumptions | Confirmation keeps the validator's exact scope |

Incomplete trace counts, registered callbacks, source-function entries, false guards and inventory-only library matches add no separate points. A blocked or unavailable single path cannot clear other callers. Native canary tests never become confirmed leaks or authorization failures. Category caps and family deduplication still apply. Each contributor records its base weight, signed evidence adjustment, test references and remaining assumption. `input_review` records source-trace and authorization coverage independently of the numeric score.

## Guidance and coverage

The report view shows reference cards only when a topic has a positive recorded pattern, confirmed-finding or matched-source-path count. Scanned files, unresolved inputs and inventory-only status are not matches. Complete catalog coverage remains in saved JSON, and incomplete inputs remain accessible in the input trace ledger. This display filter does not change scores or saved evidence.

The bundled [guidance catalog](resources/security-guidance.json) maps score families to the [OWASP browser-extension cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/Browser_Extension_Vulnerabilities_Cheat_Sheet.html), Google's [security](https://developer.chrome.com/docs/extensions/develop/security-privacy/stay-secure), [privacy](https://developer.chrome.com/docs/extensions/develop/security-privacy/user-privacy) and [CSP](https://developer.chrome.com/docs/extensions/reference/manifest/content-security-policy) documentation, and Mozilla's [extension security guidance](https://extensionworkshop.com/documentation/develop/build-a-secure-extension/). CWE-79, CWE-94, CWE-319 and CWE-862 supply related weakness definitions. A reference is not a confirmed diagnosis: an HTTP attempt does not prove sensitive data was transmitted, and a message listener does not prove missing authorization.

Every new assessment records the catalog version, SHA-256, reference review date, source URLs, per-topic scope and local test counts. All 13 OWASP topics are listed. Unsupported storage, secret-flow, DOM/prototype interception, consent and publisher-account checks remain explicit gaps. Recognizable dependency versions remain inventory; without a verified advisory and affected-code test they add no points. A no-match result means no supported pattern was found, never that a topic passed. Legacy captures without a security-rule version cannot claim a new pattern scan ran.

Weights belong to this project, not the referenced organizations. Overlapping OWASP, Google and Mozilla references never multiply points. Base family weights remain unchanged; the new parsed HTTP update declaration contributes 4 transport points. The report links each contribution to its local results and references. No guidance, advisory or reputation service is called during analysis. Reference links open only on a user's click.

`extension-security-rules-v2` also checks wildcard external extension IDs and HTTP update URLs. CSP checks parse effective script directives, ignore later duplicate directives, honor `script-src` over `default-src`, and keep style and sandbox-page policies separate. Chrome's omitted MV3 policy and `wasm-unsafe-eval` do not receive permissive-script points. A declared prohibited MV3 policy can fail installation; declaration evidence does not prove Chrome accepted it. Hash-bound offline manifest validators verify the new declarations without making update requests or invoking external handlers.

`extension-security-rules-v3` and `owasp-data-flow-v1` implement the previously missing OWASP source checks for request data, browser storage, page DOM exposure and page object interception. The catalog's four topics now describe bounded implementations rather than missing checks. Each file has input counts, unresolved traces, retained matches, parse-error and limit flags. A no-match result with unresolved inputs is labeled **Input traces remain open**, never a passed topic. A refreshed legacy report without these source records shows **No check coverage saved**.

Supported sources include cookie strings, DOM value reads, location values and documented cookie, token, tab and history API return shapes. Literal values and setting names alone do not establish private data. Supported dependencies include lexical aliases, object/array fields, concatenation, JSON/URI transforms, pure local return expressions, documented callbacks and bounded direct-call arguments. Mutation, opaque returns, multiple caller choices, unsupported spreads and unproved projections stay open. A native API-shaped reference is not proof of its runtime identity or availability.

Page cookie, location and input values alone do not count as a new page-DOM or page-object privilege leak, because the page can already read them. MAIN-world function arguments are linked to the same `executeScript` options and extension-side providers. Duplicate/spread options, source APIs in the page world, overwritten object fields and unrelated projections do not establish a private input.

The replay recipe is a bounded data IR. The controller checks the original source hash, node ranges, operations and gaps; it never compiles or evaluates the archive expression. Native canaries test request serialization without sending it, storage write/read/removal under fresh nonce keys, page readability from an isolated world, and page prototype/callable interception in a dedicated blank fixture. Positive and negative controls are required. A bounded disk probe can find the synthetic canary in the disposable profile; not finding it does not prove encryption. Original storage keys, private configuration and original page prototypes are not changed by these tests.

These are source dependency and primitive tests. They do not establish original execution, real private contents, consent, a data leak or a vulnerability. They cannot promote a new confirmed finding, close caller authorization, or lower the score for an unrelated path. The source scan has 12,000 trace steps per file, 128 per input, depth 16, 256 sink inputs per rule/file and four retained paths per rule/file. Counts and limits remain in the report. Whole-program calls, IndexedDB data flow, arbitrary encoders and unsupported injected-code constructions are not complete. The four rules apply by source syntax and browser context across extensions, with no extension or library name exceptions.

## What enters findings

The host separates `analysis.code_observations` from `analysis.security_findings`. Observations record literal manifest declarations and AST constructs without inferring intent or exploitation. Only a completed validator can emit a security finding. Its record includes a test ID, method, expected and actual result, archive identity, evidence, and scope.

The first runtime validator confirms an **attempted unencrypted remote request** only when:

- The static result, acquired CRX, and offline Chrome result agree on archive SHA-256 and extension ID, with verified developer and Web Store proofs.
- The existing Chrome containment validation passes, including isolated networking, no external responses, private storage, Chrome sandbox, memory limit, and timestamps.
- Chrome's request target ID maps to a target URL under the verified extension's origin. Requests attributed only to the fixture page are excluded.
- The event records HTTP or WS to a non-loopback host and an offline failure, with no response. IPv4 loopback, IPv6 loopback and `.localhost` names are excluded.

The conclusion is limited to an attempted insecure transport path. No request body was delivered. It does not establish exfiltration, malicious purpose, or that every network path uses plaintext.

## Source validation

The worker inspects each detected code-generation call's argument AST inside its existing seccomp sandbox. It records the expression, location, analyzed-text SHA-256, method and result. Literal argument lists receive `resolved_input`; a parsed constructor body containing only `return this` receives the more specific `constant_return_this` disposition. Escaped, computed or nonliteral arguments, parse errors and unresolved bindings remain unverified. All calls are considered within the report's existing limits, rather than retaining only the first code-generation call in each file.

Resolving literal inputs does not prove reachability or execution. Nonliteral inputs now receive the bounded universal tests documented in [VALIDATORS.md](VALIDATORS.md): exact decoder replay, AST producer links, native constructor policy with positive control, effective grants, content-script coverage, resource access with a denial control, and private-profile proxy readback/restoration. Source hashes and archive identity bind each proof to its candidate. Raw and attribute decoder branches are checked together.

A completed control test leaves caller trust and unexercised paths unresolved. Original-function follow-up now captures hash- and location-matched functions, invokes eligible ones with explicit synthetic inputs, and records actual input values, source frames, returns and CSP errors. Source traces record local assignments and DOM input branches. Whole-program reachability and caller authorization are not inferred from forced calls. The report separates answered execution questions from unresolved real caller trust. Only a concrete validated security consequence enters findings.

Caller input origin is now assessed separately using a lexical caller index and ordinary private-page DOM/message probes. Only closed literal callers or a source-bound nonce flow can establish an origin. Exports, copies and callback registrations retain their exact blocking references; no observed hit leaves the path unresolved. Forced calls do not count as real callers. These origin facts do not add security findings. Version 3 uses a verified ordinary page value at the original sink to adjust its existing family weight, as described above. The [caller checks](VALIDATORS.md#real-caller-input-origin) document the proof gates and limits.

Source routes now extend across supported module exports/imports, merged options, enumerated copies and callback dispatch. Reports distinguish a traced caller from an original function transfer actually observed in Chrome. Neither closes authorization or input ownership. The [module-route checks](VALIDATORS.md#module-options-and-callback-routes) and [Urban VPN capture](examples/urban-vpn-module-routes-2026-12-22/README.md) document those facts and remaining boundaries. Source routes alone do not change weights; version 3 adjusts the existing family only when its evidence gates pass.

The latest [Urban VPN caller follow-up](examples/urban-vpn-caller-trust-2026-12-22/README.md) records these attempts. The earlier [original-function follow-up](examples/urban-vpn-original-paths-2026-12-22/README.md), [score](examples/urban-vpn-scored-2026-12-22/README.md), [universal-validator capture](examples/urban-vpn-universal-validators-2026-12-22/README.md) and [validation-gated capture](examples/urban-vpn-validated-2026-12-22/README.md) remain available for comparison.

## Score rules

The suspicion score includes source observations with an explicit risk assumption, whether the test confirmed a configuration, tested a scoped control, remained inconclusive, or could not run. This does not promote them to confirmed findings. Each contributor lists the tested and untestable checks, their locations and reasons, and links to the completed test records. A test that only measures CSP or a helper boundary does not establish original call reachability or caller trust.

| Category (cap) | Rule weights |
| --- | --- |
| Access and exposure (20) | All-site hosts 6; all-site content scripts 4; broad resources 2; page-world execution 3; sensitive source to page-readable data 6 |
| Code security (50) | Computed code construction 5; unresolved HTML parsing input 4; traffic configuration 5; debugger attachment 8; permissive script policy 8; sensitive source to requests 6, storage 4, page-controlled objects 6 |
| Message boundaries (15) | External listener 6; page-to-extension messaging 6; broad external declaration 3 |
| Transport security (15) | Plaintext request expression 4; HTTP update declaration 4; confirmed remote plaintext attempt 14 |

Each rule family counts once across files and sites. Manifest and source MAIN-world declarations share a family. A confirmed decoder attribute-boundary failure contributes 8 instead of the HTML assumption's 4; a confirmed plaintext attempt contributes 14 instead of the expression's 4. Resolved literal-input checks add zero. Crashes, bundled library presence, destination reputation, unknown rules and unproven combinations of unrelated sites add zero.

Numeric scores remain available with incomplete testing. Coverage records distinguish **tested**, **partly tested**, and **unable to test**. An unsupported recipe, source mismatch, deadline or failed replay without measurements is untestable, with its reason retained. Successful scoped controls can still leave a security outcome unresolved. Truncation is disclosed rather than interpreted as complete coverage. These weights are review policy, not malware probabilities or a calibrated detection model.

Older raw reports remain unchanged. The local `reassess_report` native operation accepts an existing `id` and a new `report_id`, rechecks saved proof identity and containment, and saves a new assessment using only that evidence. Capture and runtime timestamps remain unchanged; `assessment_revision` records when and from which report the score was refreshed. It performs no acquisition or Chrome execution. Observations, coverage labels and model names are searchable locally.

## Runtime errors

`runtime-attribution-v2` records source origin, hashed source excerpts, bounded receiver field states, timestamps, and fresh offline replay counts. An error in extension source is labeled an exception recorded there, rather than a proven implementation defect. A blocked request near an exception is a temporal observation; it does not establish the trigger. Error text mentioning network or policy restrictions does not establish an environment cause. Trigger attribution stays unresolved without a causal validation test. Runtime errors add no security points.

Execution and validation remain local. Only acquisition obtains a CRX from the existing allowlisted Google hosts. No target-domain connection or cloud analysis is used to validate a concern.

Backward input dependencies and scoped caller-guard observations now supplement route evidence. A false required guard clause describes only the inspected object and phase. Exported parser arguments, component properties and page DOM dependencies identify possible controllers without establishing authorization. They do not add separate points or clear open caller questions. See the [input-control checks](VALIDATORS.md#caller-input-control-and-guard-tests).

Native guard measurements now distinguish a falsy property clause from the complete conjunction and include supported inherited or absent properties. A true guard does not establish sink execution. Completing the supported decoder walk leaves exported APIs, unknown producers and unresolved ownership open; these changes do not lower the suspicion score.

Export input records now connect each argument to its supported providers and terminal dependencies. A measured false lexical condition can explain a skipped call in the inspected activation. These are provenance and execution facts, so they do not clear other callers or alter score weights. See [export-input and branch checks](VALIDATORS.md#exported-api-input-providers).

Namespace use audits and property-owner equality records add source and runtime provenance. A native identity match does not prove an assignment executed or close other caller paths. Missing owner matches, computed selection and bounded traversal remain unresolved and do not create confirmed findings or change score weights.

Property-specific producer summaries, computed-key candidates and callback routes extend the source provenance. A recursive heap frontier or opaque return stays unknown, even when the supported walk finishes. Passive selection snapshots describe native data-property state at a pause; they do not establish callback invocation or authorization. Failed Linux isolation preflight produces no new runtime evidence and cannot clear or confirm a concern. Shared namespace-audit references preserve the complete audit without changing score weights.

Hash-verified `html-input-language-v1` constructions contribute no unresolved-HTML points at the proven site. These are counted as value-constrained inputs, separately from caller authorization. A different unresolved sink in the same rule family retains its existing family weight. Fixed markup is not declared harmless by this rule, and arithmetic coercion effects are outside its scope. Invalid or stale proofs cannot retain the derived resolved classification.

Returned-object writes, tuple-selected callbacks and source-verified guard functions add provenance. They add no separate points and do not clear unobserved callers. Native marker-flow and source-identity gates still determine caller-control adjustments. Urban VPN's ownership follow-up remains 23/100 with thirteen unknown caller authorizations; its newly identified packaged render functions explain the observed skipped calls without lowering that score.
