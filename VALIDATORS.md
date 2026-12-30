# Offline security validators

Implemented December 22, 2026. The same validators run for every verified CRX in dynamic analysis, regardless of extension ID, publisher, filename, library name, or minified variable names. Static analysis prepares AST-bound recipes; Chrome executes applicable tests inside the existing offline namespace.

| Check | What is tested | Result boundary |
| --- | --- | --- |
| Required host access | Compare declared hosts with Chrome's effective permission origins in the disposable profile | Confirms configuration; does not establish necessity or misuse |
| Content-script scope | Correlate declared scripts with Chrome's original script compilation events on local fixture origins; sourceURL overrides excluded | Compilation and fixture coverage only |
| Web-accessible resources | Fetch an original exported file from a web-origin world and test denial of a private file | Confirms access on the fixture origin when both controls succeed |
| HTML decoder | Replay the exact bounded helper with synthetic text in both attribute and raw-HTML branches; extract expected tag/attribute from its AST | Records attribute boundary results and raw markup creation; original caller trust remains separate |
| DOM text-to-HTML | Test the native transformation and, when a verified original function can be captured, invoke it with a local synthetic document and observe the actual assignment | Real caller trust stays separate from the measured original path |
| Dynamic constructor | Trace the local producer and assignments, test native policy, and invoke eligible original enclosing functions with string, DOM-element and selector inputs | A constructor is marked blocked at its original site only when all three errors identify that exact source location |
| Proxy setting | Parse literal direct-mode configuration, apply it only in the private Chrome profile, read it back, restore the prior setting and read that back | Confirms this configuration's behavior; original call reachability is not inferred |

The constructor test includes an ordinary-page positive control. The decoder test requires a valid plain-text baseline before reporting an attribute-boundary counterexample. A reproduced boundary failure can become a narrowly scoped finding; caller reachability and script execution are not inferred. Changed source hashes, duplicate or mismatched proof records, failed controls, unsupported source shapes and deadlines cannot clear a concern.

The controller adds a trusted empty probe page to the temporary unpacked copy. The signed archive stays unchanged. Each helper is bound to the isolated worker's source hash and is replayed only inside Chrome's sandbox. The page is removed afterward; Chrome processes and the private workspace are stopped and discarded by the existing supervisor. Validation requests are recorded separately from baseline extension requests and cannot inflate observed-network findings.

Every result records its test, source, measured values and scope. `validated_fact` means configuration was measured. `validated_control` means the named control held in its test. `inconclusive` preserves the unresolved outcome. A completed control test cannot establish trusted callers or universal safety. Confirmed findings require a concrete counterexample or an attributable observed network attempt.

The report separately records `test_status`: `tested` for a completed static input check or source-bound runtime measurement, and `unable_to_test` with a reason otherwise. Inconclusive measurements are tested but unresolved; unsupported shapes, source mismatches, deadlines and failed replay without measurements are untestable. The score can include either kind as an explicit assumption and links directly to these records. See [score weights and coverage](ASSESSMENT_MODEL.md).

General whole-program reachability, arbitrary cross-module taint tracking and custom sanitizer equivalence remain outside these bounded validators. Unsupported proxy modes or helper shapes return inconclusive results. Windows and macOS analysis remain disabled until their native isolation gates pass.

## Original functions and input paths

`local-input-trace-v1` records local assignments, DOM-shaped operations, parameter names, source ranges and the containing function. It is a syntactic trace, not a trust inference. A per-file byte/UTF-16 position index maps minified and Unicode source to Chrome breakpoints without repeatedly rescanning large files.

`original-callsite-v1` installs breakpoints before extension startup. The file SHA-256, Chrome script hash, absence of sourceURL overrides, exact AST range and the captured object's internal `[[FunctionLocation]]` must agree. Relocated breakpoints and replaced function objects are rejected. Values are inspected with `throwOnSideEffect`; getters that could change state are refused. Pauses, samples, scripts and replay time are bounded.

Eligible named functions, object decoder functions and static methods can be captured after their source binding initializes. Receiver-dependent or unsupported shapes are not forced. Captured references are private temporary instrumentation. The original function and closure are then called inside their existing Chrome context using local synthetic inputs; each call is labeled `synthetic_original_function`. These are separate from baseline events and network scoring. The evaluator disables DevTools' unsafe-eval bypass. A hanging call is terminated, and the entire Chrome scope is stopped at run end.

`input-execution-followup-v1` records completed original-function cases and requires original source frames before calling a constructor blocked at its actual site. Original function execution can now be answered for the tested inputs. **Authorization and trust of real callers remain separate questions.** Forced invocation, a passing decoder test, or a blocked constructor does not prove every real call safe. The [Urban VPN follow-up](examples/urban-vpn-original-paths-2026-12-22/README.md) records both results and remaining uncertainty.

## Real caller input origin

`caller-trust-v1` builds a bounded lexical index inside the static worker. It follows immutable function and object aliases, supported callback parameters and incoming argument expressions, while checking shadowing, reassignment, exports and owner escapes. A complete strict private scope with nonempty closed callers and only literal origins can establish **packaged literal input**. An exported callback, copied options object, producer return, getter, indirect lexical access, unsupported shape or exhausted limit keeps coverage open. An export alone does not establish web exposure. This model establishes input origin, not a safe HTML or code-generation operation.

`ordinary-caller-probes-v1` supplies fresh nonces through the private page's DOM and actual `window.postMessage` events. Message shapes come from parsed listener fields and comparisons, or packets already visible to ordinary page JavaScript. Public packets are replayed with one field changed, preserving their routing fields. Native origin and source checks remain in effect. These probes do not invoke the target helper. They are separate from the original-function synthetic tests and baseline request scoring.

The observer samples the **exact AST input expression** with side-effect checks. Raw primitive strings are bounded and hashed in the trusted controller; extension-provided preview methods cannot manufacture evidence. A marker in an unused parameter does not establish flow into the sink. `caller-trust-validation-v1` accepts page-controlled input only with matching archive/source proof, containment, a unique delivered ordinary-page probe, exact input expression, in-range source location, full value hash and verified original extension frames. It does not turn that origin fact into a vulnerability finding.

Each report records completed events, verified scripts, observed source sites, lexical caller references and specific blockers. No hit is an unresolved result, not a trusted-input result. Message derivation is bounded to 20 templates and probes to 20 messages, one DOM navigation and up to six declared resource iframes within roughly 4.8 seconds. The controller selects packaged HTML from its script references and manifest resource patterns. Chrome enforces resource access and native message origin/source checks. Separate renderer targets are monitored recursively, and frame ownership is checked through native Chrome metadata before messages target an iframe. Arbitrary protocols, site-specific and authenticated flows can remain untested.

The [Urban VPN caller follow-up](examples/urban-vpn-caller-trust-2026-12-22/README.md) records the attempted real routes and remaining open questions. Offline fixture tests demonstrate page-to-sink flow, native-origin rejection, forged-preview rejection and unused-parameter rejection with different helper names and files.

## Module, options and callback routes

`caller-routes-v2` follows additional source carriers across structurally matched module factories. An escaped identifier spelling keeps caller coverage open until normalization is supported. The reference index is keyed by lexical binding, so unrelated minified names do not consume a route's reference budget. A loader must dispatch a table entry with its module record, exports and the same loader; matching names or numeric module IDs alone are insufficient. The trace follows direct exports, source-verified getter-definition helpers, supported compact value exports, import calls, native `Object.assign` aliases, ordered option copies, object spreads, key-preserving enumeration copies, callback parameters, callback slots and arrays of callbacks. Scope identity separates unrelated bindings and module tables. Conditional transfers, later overrides and computed operations remain open boundaries.

The graph records source locations, input arguments, transfer types and candidate callers. A bounded dependency trace for the first caller argument follows initializers, possible assignments and simple returns; it does not infer ownership or a branch outcome. It is a bounded source route, not a closed whole-program proof. Native cross-file ES-module resolution, arbitrary loaders/getters, dynamic keys, alias mutations and general producer-return semantics remain outside the supported subset. Each trace has limits of 512 carriers, 16,000 reference inspections, 30,000 value-resolution steps, 900 ms and four runtime transfer monitor sites. The report groups up to 96 displayed edge excerpts with up to 1,024 additional source locations per excerpt. Traversal limits and evidence-recording limits have separate flags; a completed supported traversal does not close dynamic or unsupported boundaries. Existing worker memory/CPU/output limits remain in force.

`caller-route-observation-v1` monitors those prepared sites during normal startup and ordinary private-page events. A transferred value must be a function whose internal Chrome source location falls inside the original candidate function, in a hash-matched script. The host rechecks source identity, the planned expression/site, phase and both location ranges. CDP script IDs are scoped by renderer session. These are function-value observations at the transfer statement. They do not establish that the assignment completed, what later replaced it, authorization, or the origin of later arguments. Route breakpoints are removed before synthetic helper tests.

The [Urban VPN module-route capture](examples/urban-vpn-module-routes-2026-12-22/README.md) includes the resulting paths and independently observed transfers. Supplemental errors from page probes are recorded separately with unverified causes. They do not enter baseline error attribution or scoring. Renamed fixtures cover exports, merged/overridden options, stored and array callbacks, native frame ownership, private-resource exclusion, message guards and rejection of different function locations.

## Caller input control and guard tests

`caller-input-control-v1` walks the first argument at all supported recorded callers. It follows lexical bindings, reaching assignments, object properties, merges, computed selections, returned values and formal arguments. Equivalent call contexts are reused; selected producer properties use symbolic summaries that preserve exported API hops. Immutable binding reads share value dependencies after position-sensitive writes are inspected. Reassigned parameters retain their possible earlier writes. Property aliases and destructuring preserve their owner projection.

The walk retains unknown producers, inherited values, native-method overrides and uncertain heap effects. An opaque method result is an unknown value, rather than its receiver's value. Supported string/slice operations retain both their possible receiver dependency and the unresolved native-method assumption. A source cycle that grows a property path is represented as a recursive heap dependency requiring a runtime witness; it cannot establish a closed input origin. Async producer results remain promise boundaries.

The existing allowance is 512 value states and 1,024 propagation steps. Parameter routing has a separate 1,024-entry memo, and producer summaries share 512 work steps. All run under the same 180 ms deadline, 30,000 value resolutions, eight property components, 64 call contexts and worker containment limits. Up to 24 full upstream carrier queries are issued; cached queries and private functions whose pre-indexed references are all direct calls reuse their adjacency without a carrier search. Source and API display caps have separate flags from traversal limits. A completed supported walk still retains unsupported or runtime boundaries. None of these facts grants authorization or reduces the score.

`caller-guard-v1` derives a narrow branch test from syntax: a traced call must be in a strict function's `if` consequence, under a pure conjunction of private lexical identifiers (optionally negated) and one negated direct property read. Both enclosing guards are retained when supported. Conditions over 200 bytes, calls, other property reads and unsupported operators do not produce recipes.

`caller-guard-observation-v2` measures native descriptors during startup or ordinary page probes. It distinguishes own data, inherited data, null/primitive values and absent properties. Prototype traversal is capped at four objects; a proxy or accessor at any inspected level is refused. Missing `[[Prototype]]` metadata is not treated as a null prototype: the native inherited-descriptor query must also finish without the property, exceptions or a newly exposed prototype. The exact prepared condition is then evaluated with side-effect checks. Reports separate the property's required falsy clause from the full conjunction. A true guard can still lead to another condition; it is not proof that the compiler or sink executed.

The host recomputes value truthiness, checks clause/condition consistency, and validates archive/source identity, exact recipe and condition, guard location and normal phase. Old own-function `caller-guard-observation-v1` reports remain readable. Unsupported or refused measurements remain diagnostics. Guard hooks are removed before synthetic helper invocation. Each site has at most two recipes and four measurements under the shared pause/run limits.

The runner emits keyed `original-site-reference-v1` records for its canonical site proof; the host requires a unique matching key/hash before expansion. Validated guard records use `caller-guard-reference-v1` indexes into that proof so accepted measurements are not copied a third time. The viewer checks the reference key, index and source hash before displaying it. No guard observation authorizes other objects, later calls or inputs.

The [Urban VPN input-control capture](examples/urban-vpn-input-control-2026-12-22/README.md) records input dependencies, guard observations and remaining authorization questions. Renamed fixture tests verify a false own-function guard, a counterfactual page-input path when that property is absent, preserved message guards and that the monitor does not invoke an accessor getter.

The [decoder and nested-guard capture](examples/urban-vpn-decoder-guards-2026-12-22/README.md) records the completed supported decoder walks and VPN guard measurements. Fixtures verify long forwarding chains, nested negated flags, inherited data, absent properties, a refused inherited getter and counterfactual page input.

## Exported API input providers

`export-input-trace-v1` records each supported exported function argument visited on the input path. It lists source call sites, supplied expressions and caller function locations. Each entry links to terminal dependency records by index. API labels propagate through substitutions and returned values; repeated states are revisited when a new API label arrives. Call contexts are reused by call site, callee and parent context. Separate exports keep separate controller sets, while a shared source can feed both. A zero-call result means no supported packaged caller was found; it does not establish an unused or inaccessible API.

The current walk permits 512 states and 1,024 propagation steps within the existing 180 ms, 30,000 value-resolution and worker limits. It records at most eight API arguments and four displayed callers per argument, and discloses evidence limits separately. Source ownership remains a possible dependency unless the independent caller validators establish a narrower fact.

`export-reference-audit-v1` records namespace property reads and unmodeled argument transfers reached by each exported function's caller query. Literal namespace uses are inspected before irrelevant properties are excluded from the carrier worklist. An import with computed reads, mutation or another unsupported use retains the general traversal. Read counts include omitted samples; read and call-site samples are capped at four. This avoids spending the carrier budget on hundreds of imports that only read other properties. It does not prove that an export with no supported caller is inaccessible.

Literal namespace reads are preindexed by lexical binding and selected property. Every read still counts against the existing reference allowance. Matching carriers reuse that index instead of repeating a full namespace scan for each exported argument. Unused built-in identity-return candidates do not create extra return carriers; their calls and argument uses remain in the source graph. Audit stop reasons distinguish an exhausted walk from a completed supported walk with open runtime boundaries.

Backward input tracing also follows immediately invoked functions, destructured property values, assignment-expression results and structurally verified module exports. Ternary value ownership follows both result branches without confusing the selector with the resulting value. Unknown computed property selection becomes an explicit unresolved owner/key boundary. Supported literal writes through immutable aliases supplement property dependencies; they retain conditional execution, later writes and owner mutations as open boundaries.

## Caller branch stop measurements

`caller-predicate-v1` prepares a local identifier or its negation in a strict function, where the condition's true branch contains the reviewed call. It records the source initializer without evaluating it. `caller-predicate-observation-v1` reads that lexical binding and the exact condition with side-effect checks at the original hash-matched location, during startup or ordinary probes. The host recomputes truthiness, requires the exact recipe/ranges and a normal phase, and rejects inconsistent or forced measurements. Up to two recipes and two samples per site share the existing pause/run budgets. A false condition explains the skipped call in that inspected activation, while other calls and authorization remain open.

Declared resource probes now wait for Chrome's native document-load event keyed by session, frame and loader ID, within the existing probe deadline. Navigation alone does not establish that startup scripts finished. The delayed-resource fixture checks this distinction. Breakpoint resolution diagnostics record whether the prepared condition has an in-range executable location.

Saved reports store original-site proof once when its complete content matches a unique canonical record. `original-site-reference-v1` resolves it by key and source hash; the viewer checks both before rendering. Native branch records use `caller-predicate-reference-v1` indexes into that proof. Canonical evidence is included in the report search index. Ambiguous references retain their inline proof instead of discarding evidence.

The [API input and VPN stop capture](examples/urban-vpn-export-inputs-2026-12-23/README.md) records the known providers and the empty-string template that stopped the VPN compiler in the offline activation. Renamed fixtures cover distinct exports, shared sources, producer returns, false/true branches and rejected proof mismatches.

## Property assignment owners

`property-write-monitor-v1` selects up to two candidate assignments from property names on the traced input paths. An identifier owner must be a private binding in strict code. The source range includes at most 400 bytes of its containing statement, allowing a source-verified snapshot when V8 has no executable breakpoint inside a compact conditional assignment. The exact assignment range remains separate. A snapshot does not prove that the assignment executed or completed.

The offline controller records native data-property descriptors while refusing proxies and accessors. It can describe an RHS owner's native DOM node without evaluating its property getter. At a prepared caller guard, `property-owner-match-v1` compares the captured owner with the guard owner using strict reference equality and side-effect checks. Up to two attempts and two matches share the existing pause/run limits. Temporary debugger object groups are released before synthetic calls, including failed inspections.

The host requires a source-matched recipe, original source position, normal phase, a matching debugger session, an independently accepted guard record, consistent descriptor snapshots and native owner equality. Accepted `property-owner-reference-v1` records point to canonical proof. Equality connects the inspected objects; it does not authorize other instances, demonstrate assignment execution or clear a broader caller question. The report separates unmatched candidate statement snapshots from accepted owner matches.

The [component-owner capture](examples/urban-vpn-component-owners-2026-12-23/README.md) records the remaining questions, namespace audit and measured component relations. Universal fixtures cover an unrelated-object negative control, a counting getter that must remain unread, module imports, destructuring, immediate calls and 600 imports that read other namespace properties.

## Computed selections and callback inputs

`computed-input-selection-v1` resolves bounded finite source keys from immutable aliases, supplied formal arguments, string concatenation and conditional choices. An unknown key follows declared object or array candidates while retaining unknown prototype, heap and runtime selection. Array element projections preserve holes and unknown-length spreads. Candidate native map, flatMap, filter and forEach routes record callback registrations, receiver inputs and unresolved method replacement effects. Callback targets can follow stored object/array slots, supplied callback parameters, returned closures and instance fields initialized through constructor options. These routes do not authorize a callback.

`computed-selection-monitor-v1` prepares at most two passive source-bound snapshots per site. During ordinary execution, the trusted controller reads identifier-only owner and key expressions with side-effect checks, then inspects native data-property descriptors. Proxies, accessors, object-key coercion and unsupported keys are refused. `computed-selection-observation-v1` records the original source hash, paused range, phase, key and property type. A snapshot does not prove that the read or callback executed. It cannot clear an authorization question. The hooks are removed before forced calls; object groups are released after every attempted snapshot. Existing pause, deadline and output caps remain unchanged.

Repeated namespace audits are stored once under `analysis.reference_audits` and linked by `export-reference-audit-reference-v1`. The content hash covers the full canonical audit JSON. The viewer supports inline older audits and references, and local search indexes the shared audit pool. The round-trip test checks lossless reconstruction and idempotence.

The [computed/callback capture](examples/urban-vpn-computed-callbacks-2026-12-23/README.md) distinguishes completed static walks from the fresh Chrome tests blocked at Linux preflight. The counted-getter, proxy, object-key and nonce fixture is staged in `tests/computed_selections_linux.py`; it must pass on native Linux before its behavior can be reported as verified.

## Local archive execution

```sh
crx-local-host --analyze-local-crx /path/to/extension.crx EXTENSION_ID
crx-local-host --analyze-static-local-crx /path/to/extension.crx EXTENSION_ID
```

The first command includes Chrome execution; the second runs the locked-down static worker only and can be used while Chrome isolation is unavailable. Both CLI paths copy a bounded regular local file, verifies it through the isolated worker and runs analysis without constructing an HTTP client or calling acquisition. Native messaging cannot supply arbitrary archive paths. Local-report source viewing refuses to silently reacquire an archive after its temporary copy is discarded.

For this Urban VPN rerun, a single Google-only download was authorized to obtain the discarded CRX. The subsequent engine runs used that same pinned local archive. No package service, target domain or cloud analysis was contacted.

## Tests

```sh
cargo test
cargo clippy --all-targets -- -D warnings
python3 tests/security_validators_linux.py
python3 tests/original_callsites_linux.py
python3 tests/caller_trust_linux.py
python3 tests/input_control_linux.py
python3 tests/caller_predicates_linux.py
python3 tests/property_ownership_linux.py
python3 tests/computed_selections_linux.py
python3 tests/producer_values_linux.py
python3 tests/query_inputs_linux.py
python3 tests/runtime_plan_test.py
python3 tests/preflight_failure_test.py
node tests/computed_selection_observer.test.js
python3 tests/phase4_linux_containment.py
```

The Chrome fixture uses different helper bindings, tags, attributes and filenames from Urban VPN. It covers passing and broken attribute boundaries, both decoder branches, CSP allow/deny controls, exported/private resource access, proxy restoration readback, changed-source rejection and disabled networking. Rust tests cover recipe extraction, producer links, proof identity/control checks, duplicate records, failed baselines and score deduplication.

## Selected values and diagnostic storage

Computed-selection recipes now include the requested property path. The monitor follows native data descriptors only, under the same pause/run limits, and records a partial path when it encounters an accessor, proxy, primitive, unknown key or budget. Function-valued selections can be matched to original native function locations. The host validates source/recipe/range identity, key consistency, descriptor truthiness and path prefixes before accepting `computed-selection-reference-v1` records. These are scoped provenance measurements, not caller authorization. The native fixture covers later-path getter refusal and counted coercion controls.

Repeated caller-input diagnostic fragments use `source-evidence-ref-v1` and `analysis.source_evidence_pool`. Restoration checks content hashes and bounded depth/work before committing. Rust and the browser share a Unicode/numeric-key fixture; unsafe floating or oversized integer fragments are not interned. Corrupt diagnostic references cannot establish packaged caller trust. Canonical caller-source summaries are linked within their own observation. The renderer preserves the original stored representation for JSON download. Native proof and source observations are never trimmed by report fitting; shortened display inventories have explicit flags. See the [native selection capture](examples/urban-vpn-selection-validation-2026-12-23/README.md).

## Indirect callers, producer locals and query inputs

Backward tracing preserves argument positions and receivers for candidate `call`, `apply` and `Reflect.apply` invocations. Array-like arguments retain their index projections, holes and spreads. Returned callbacks are re-entered with their invocation context; lexical arrow receivers stay attached to the enclosing function. Replaced methods remain an explicit boundary. Nested callback stores and `Object.keys(namespace).forEach(...)` copies retain their concrete property names. Recursive carrier path growth is detected on the current ancestry and retained as an unknown heap region rather than expanded until the work budget expires.

`producer-value-monitor-v1` prepares a breakpoint at an executable statement after a direct local initializer. `producer-value-observation-v1` records the already-assigned local and its native data-property path. The monitor never evaluates the producer call. Source hash, local expression, original function header, prepared positions, normal phase, value truthiness and descriptor path must match before the host accepts `producer-value-reference-v1`. Getters, proxies, primitive paths and incomplete measurements are recorded explicitly. A measured cache value does not close other callers or later cache writes.

`page-query-input-v1` identifies literal keys read from the current page's search string through an unshadowed `URLSearchParams` constructor. The private page opens Chrome-permitted web-accessible resource iframes with fresh marker-bearing JSON object inputs in those keys. Candidate fields are test data, not an inferred schema. A query witness requires verified page delivery, the exact extension URL, a source-named key and source hash, and the existing original-site marker/stack checks. The iframe helper does not call an extension function. The renamed fixture verifies that ordinary URL input reaches its original sink.

The Chrome plan contains execution recipes and source identities only; full caller diagnostics remain in the saved report. Its 512,000-byte cap is unchanged. Repeated attachment cannot duplicate a logical monitor. Exhausted route monitors are retired under the existing 200-pause, per-page-probe, memory and execution limits. The combined-result size fitter cannot discard confirmed findings.

Ordinary-page diagnostics sample at most eight inspected pauses per source file within the existing 60-pause probe allowance. Original-sink and first function-capture breakpoints remain eligible after that file's diagnostic sample is exhausted. Reports disclose each sampled file, its inspected-pause count and whether the file limit was reached. An unhit original sink or an unmeasured producer is never interpreted as trusted input.

Large caller-route fragments can use `source-evidence-gzip-v1` inside the source pool. Their reference hash covers the complete canonical JSON after decompression. Rust and Chrome enforce a maximum of 850,000 bytes per fragment and 8 MiB of restored diagnostic strings/keys, alongside the existing node and nesting bounds. Changed hashes, invalid streams, length mismatches, unsupported numbers and excessive expansion are refused atomically. Legacy uncompressed fragments still load. Native Chrome evidence is never compressed or moved into this source pool. Local search indexes the verified restored diagnostics; saved reports and JSON downloads retain their canonical stored representation.

The [producer and caller capture](examples/urban-vpn-producer-caller-validation-2026-12-23/README.md) records the completed supported walks, passive measurements, test attempts and remaining authorization boundaries from the Linux rerun.

## Real caller entries and native input

`caller-entry-monitor-v1` prepares the first executable statement of the reviewed function and up to three distinct supported caller functions. Hoisted function declarations, empty statements and string directives do not serve as executable entry points. `caller-entry-observation-v1` requires a hash-matched script, a pause inside that prepared range, and native function metadata inside the original function header. The host rechecks the complete recipe, phase and both locations before accepting a `caller-entry-reference-v1`. Synthetic function invocation is excluded. Source-caller entry is separate from execution of its later call or the reviewed sink.

`caller-path-execution-v1` reports accepted function-entry counts, measured guards, false guards and ordinary-phase sink observations. Its status describes those measurements. A false guard excludes a consequence in the inspected activation; it does not prove that every caller is blocked. An unobserved entry stays open. No entry or branch count lowers the suspicion score or grants authorization.

Query probes distinguish source reads of text from supported `JSON.parse` consumers. Candidate JSON fields come from same-file member/destructuring reads and matched `provide`/`inject` keys. A field passed as the delay argument of an unshadowed timer receives a numeric test value, preventing a missing field from immediately closing the UI. These are input candidates, not a proven schema or library identity. Replaced built-ins, other consumers and later state remain open. The host requires the matching source recipe for the recorded input control.

Ordinary UI probes inspect native DOM metadata in the local page, permitted resource iframes, and declared popup/options pages. They select at most three controls among the first sixteen candidates per page and attempt at most twelve native input/click actions within the existing 4.8-second caller phase. Password and other unsupported input types are excluded. Text input and subsequent clicks share one fresh marker and probe record, so submit-only handlers can be exercised through their actual event path. Native scrolling brings a selected control into view; its current box and viewport are checked before dispatch. No extension handler is called directly, no native Chrome message is forged, no extension storage is seeded, and no guard or CSP is changed.

Each resource iframe has its own disposable private-origin holder page. Its native owner metadata and holder origin are verified independently. Resource pages run sequentially: two source-derived message candidates and the selected native UI sequence are attempted before the holder is closed, including on failed setup. At most one resource holder is retained. A notification that navigates or closes its holder cannot destroy the next resource probe or the main fixture. Messages are sent from the corresponding holder session, preserving native parent/source relationships. This adds no network interface or privileged input channel; all pages remain inside the existing Chrome namespace and cgroup.

`page_ui` records use the ordinary private-page provenance checks. `extension_ui` records have mode `ordinary_extension_event`; even an exact original-sink marker witness from this mode cannot establish web-page-controlled input. The report records each native action's result, pages with no selected controls, and the selection/time limits. UI dispatch alone does not prove that an extension handler ran; caller-entry or original-sink evidence records that separately.

The renamed [native-input fixture](tests/native_caller_inputs_linux.py) requires a trusted event, reads input on the subsequent click, places a button offscreen, and exercises a source-named JSON object with a numeric timer field. It verifies original caller and sink execution, distinct page/UI provenance, empty-page coverage and network containment. The [real caller-path capture](examples/urban-vpn-real-caller-paths-2026-12-23/README.md) records Urban VPN's measured caller entries, compiler guards and remaining open paths.

## Cross-extension regression set (Linux, December 23, 2026)

The [category corpus](examples/chrome-store-category-corpus-2026-12-23/index.html) contains nine captures from three live Store category pages. Selection uses each page's first three distinct extension links in its default **Most relevant** order, with `hl=en-US&gl=US`. This is not a verified install-count ranking. Listing URLs, category positions, capture times, archive hashes and per-report coverage are retained in `summary.json`. Downloads finish before analysis; no reputation or package lookup is made during a run.

Object literal methods now retain their object carrier when tracing callbacks passed through constructors and instance fields. They are not treated as class methods. A renamed regression exercises an inline callback object saved by an anonymous constructor. Getters and unresolved computed names cannot establish a callable method through this rule.

A separate upstream graph supplies function-entry checkpoints. It records possible call edges, open boundaries and explicit stop reasons, under a 90 ms / 30,000-resolution budget, 24 functions, eight levels, twelve queries and eight sampled parents per function. These diagnostic queries preserve the original input and export audits. Four entry monitors remain the maximum per reviewed site. Each monitor reserves one observation for startup and one for ordinary input; two startup calls cannot consume the input-phase sample. The host checks the recorded depth along with the recipe, source hash and native function header. Entry observations never grant input authorization.

An extension declaring `all_frames` receives a real HTTP child frame from the private loopback fixture. Native frame-tree and load events record whether it loaded. The child cannot recursively create another child. The ordinary DOM probe waits for a bounded native document-load event. This uses neither a target helper nor fabricated extension state. `tests/content_frames_linux.py` requires a child-only caller to deliver the fresh page marker to its original sink.

The production Chrome plan includes all fourteen current rule types, including MAIN-world and messaging observations. Unsupported operations receive a source-bound attempted/unavailable result instead of disappearing from the plan. The MAIN-world manifest validator rehashes and parses the original manifest; it verifies the declaration, not safe input handling or code execution. Known parsed scripts follow manifest checks in the validator schedule. Verified source reads and HTML-page searches are reused, and a capturable absent function gets one shared capture wait per file. A function with no prepared capture target returns an unavailable replay result immediately. The fourteen-second validation allowance and native pause limits are unchanged. Scheduling counts and deadline status are saved with the Chrome results.

For oversized archives, `--analyze-bounded-static-local-crx PATH ID` is an explicit diagnostic option. It verifies the Store signature, signed ID, paths, file types and entry count through the same locked-down worker. It extracts and executes nothing. Code files are inspected before other text; each text read is limited to its declared size and 10 MiB, and total reads stay below 400 MiB, reserving the manifest, icon attempts and over-limit sentinel bytes. Binary prefixes are not read. The ordinary analysis, source extraction and Chrome paths now enforce the user-requested 400 MiB expanded-archive limit. The initial corpus used a 300 MiB admission limit; its limited Adblock Plus capture is retained as history. Saved results carry `analysis_profile: bounded_static`; the UI identifies the limited scan and absent browser run. Adblock Plus exercised this mode before the limit increase; its later capture runs the full Chrome path.

`tools/review_extension_corpus.py` audits local results, restores hash-checked source diagnostics, writes previews and can import them into the normal searchable report store. It verifies archive identity, containment, test accounting, confirmed-finding status, output limits and reserved entry sampling. Coverage gaps and shortened inventories remain separate from these invariants. A passing corpus audit does not mean every function or behavior was tested.

Additional checks:

```sh
python3 tests/corpus_review_test.py
python3 tests/runtime_plan_test.py
node tests/capture_wait_observer.test.js
python3 tests/content_frames_linux.py
```

The archive limit is 419,430,400 bytes (400 MiB). The Rust analyzer and source viewer share one constant; both Python extractors share the same value. `tests/archive_limits_test.py` admits exactly the limit, refuses one byte over, and checks that per-member, unsafe-path, duplicate and file-type guards still apply. The 20 MiB Chrome member limit, 10 MiB static text limit, 100 MiB CRX download cap, 2 GiB Chrome cgroup cap, deadlines and network isolation remain unchanged.

Chrome uses a 768 MiB temporary workspace so the 400 MiB package and generated rule indexes can coexist. The prior 512 MiB workspace filled during Adblock Plus loading; its native failure capture records zero free bytes. The driver records the mounted workspace size, and the runner checks it against the configured cap. This filesystem remains inside the same 2 GiB cgroup memory allowance.
# OWASP source-to-sink checks

The four `owasp-data-flow-v1` rules examine request arguments, storage writes, page DOM/messages and MAIN-world operations for dependencies on supported private sources. Lexical binding identity keeps unrelated same-named variables separate. These checks run for each supported JavaScript file, without extension IDs, library names or minified symbol names in their rules. File summaries remain available even when no sensitive source can be established.

The native test consumes a source-hash-bound data recipe and synthetic values. It executes trusted browser primitives, not code compiled from the archive. Request tests construct a `Request` and inspect serialization; they do not call `fetch`. Storage tests use fresh keys, read values back, remove them and verify removal. The optional raw-canary check reads only bounded regular files under the disposable `/work/profile`; a missing marker is inconclusive about encryption. DOM tests write a canary in an isolated world and read it from the page world, while a separate private-world value is the denial control. Prototype/callable interposition affects only a dedicated blank page and is restored after every case.

Hash mismatch, invalid ranges, unsupported operations, mutations, unproved source shapes and open transformations prevent replay. Completed primitive controls remain separate from original caller execution and authorization. No synthetic data-flow result becomes a confirmed extension vulnerability. Unknown source operands are counted explicitly rather than treated as safe or hidden behind an empty findings list.

`tests/owasp_dataflow_linux.py` generates renamed source recipes with the public Rust index and exercises all four controls inside the existing Linux sandbox. It includes an opaque encoder, tampered hash/span, storage cleanup, cross-world denial controls and inert expression data. `tests/owasp_dataflow.test.js` checks recipe bounds and rejects unsupported instructions. Rust tests cover aliases, callbacks, source shapes, shadowed globals, detached nodes, ignored request fields, MAIN-world ownership, mutation and traversal limits.



## Input tracing and scoring, December 24

The shared source walker now retains a ledger for each supported sink input: stable source-bound trace ID, source SHA-256, byte ranges, remaining value-model gaps, and a separate bounded ownership walk. Computed keys, single-assignment bindings, template substitutions, conditional alternatives, supported scalar operations, and closed compiler enum initializers are recognized without extension IDs or library-specific exceptions. Writes, escaping objects, mapped arguments and unknown callers remain explicit gaps. Native projection tests enumerate all supported branch combinations (at most 16), rather than selecting one branch. These tests do not execute archive expressions.

Caller routes now distinguish callback binding/registration from invocation, including parenthesized callbacks. Returned API objects and functions can be followed through supported packaged producer calls. Caller caches keep semantic boundaries separate from algorithmic truncation. The upstream walk deduplicates functions across repeated call sites; it remains bounded at 128 functions, 64 queries, 24 levels, 512 saved edges, 30,000 value resolutions and 180 milliseconds. Native monitors retain their four-entry and existing Chrome pause allowances. Full archive scans use a 90-second soft CPU limit, a 91-second hard limit and a 120-second wall deadline. Source-viewer and limited-static requests retain 19/20-second CPU limits and a 30-second deadline. The 768 MiB memory ceiling and filesystem/network restrictions apply to both profiles. Chrome comparisons retain only a job-local, hash-bound verification cache; a changed archive, extension ID or worker requires a new verification.

Whole-object ownership checks inspect keys and values, and class-field candidates stay tied to their defining class. Candidate writes retain receiver, instance, activation, branch and override boundaries. A constructor's supplied arguments can be traced without claiming that the constructor or later receiver executed.

Worker and saved-report diagnostics use lossless content-addressed gzip when needed. The host, execution-plan reader and report viewer verify hashes and expansion limits before use. Input ledgers remain searchable after compression. A failed reference check commits no partial expansion. Required diagnostics and native proofs are retained; output overflow fails instead of dropping security checks.

The input ledger is separate from a finding. An incomplete trace or known callback registration does not prove a malicious operation. Source and native results feed the version 3 score according to [the scoring policy](ASSESSMENT_MODEL.md#input-evidence-and-score-adjustments); confirmed findings retain the existing validation gates.

## Fixed HTML values and cross-file callers

The `html-input-language-v1` source proof accepts fixed packaged text combined with numeric formatting. Conditional expressions must have bounded value branches; their conditions do not contribute HTML. Private single-initializer bindings require a complete lexical index, no reassignment, no parameter/projection, and no eval/with or escaped identifiers. Arithmetic can produce only numeric text or throw; the proof does not execute it. A hash-bound proof is revalidated when saving or reassessing. A changed or malformed proof loses its derived classification. It constrains the value at that specific sink; it does not authorize a caller, rule out coercion side effects, or declare fixed markup harmless. The report counts constrained values separately from resolved caller authorization.

Ordinary page selection can open up to four additional packaged HTML entry pages whose direct script links match source-verified checks. Replays reuse existing verified page contexts where possible. The CDP controller retains one session owner per target, attaches document descendants without repeatedly attaching service workers, and closes idle validation pages. The existing 256-task, 2 GiB, browser deadline and fourteen-second validator allowance remain unchanged.

Supporting scripts without a finding may verify a caller stack through the archive file hash inventory. This is bounded to 100 files, 64 MiB total and 10 MiB per file. Source-URL overrides, unknown hashes and mismatched native script hashes are rejected. Supporting-file identity does not confer authorization. The renamed three-file native test requires an unpredictable correlation value already published to the fixture page, preserves it in a source-matched message, and verifies the original sink and every caller frame; its wrong-discriminator control must not reach that sink. No extension storage or privileged sender is fabricated.

Caller reports separate startup sink hits from ordinary input-probe hits. Measured false conditions explain only the observed activation. Callback writes and key enumeration are recorded separately from invocation, while replacement, inherited-property and receiver uncertainty remain explicit. These methods use source structure and native evidence, without extension IDs or vendor-specific symbols.

## Returned-object effects and callback ownership

Property summaries now include writes made by a packaged helper before it returns a parameter or local alias. The read and write must share a source owner; the right-hand side is traced in that helper's actual call context. Nested properties and conditional writes are included as candidates. Unrelated helper scopes and later writes do not become reaching writes. Branches, activation, setters and overwrite ordering remain separate questions.

Computed copies such as `for (const [key, value] of entries) target[key] = value` retain their supplied iterable. Direct literal tuples keep each key associated with its value; a callback under a different key is not attributed to the selected property. Reassigned loop variables, aliased arrays, spreads, unknown keys and unsupported iterables retain aggregate candidates and explicit gaps. Iterator identity is not inferred from syntax. Returned callback candidates use the same context and property summaries. An async producer remains a promise; its returned object's methods are not treated as methods of that promise.

The [production-plan native fixture](tests/ownership_callers_linux.py) uses the real Rust scanner, a tuple-selected callback, a returned template override and an unpredictable public correlation value. A normal web-page message must reach the original sink with verified source frames; the wrong-discriminator control must be denied. No extension helper is called by that ordinary probe. Separate unit controls cover unrelated owners, changed tuple keys and async results.

A truthy function measured in a caller guard can now include a native function location. The monitor reads CDP's function metadata without invoking the function or getters. Proxies, bound-function wrappers without an original location, source-URL overrides and unverified scripts provide no source identity. The host rechecks the extension ID, relative file, source hash and location before exposing that fact in the report. This identifies the packaged function observed at the guard; it does not prove input authorization, an object's allocation origin or all possible future property values.

The private fixture reuses Chrome's single harness-created blank startup tab when that same native target remains blank after installation. Otherwise it creates a fresh fixture tab. The choice is recorded in the navigation stimulus. This removes one idle renderer while retaining the existing namespace, cgroup, time and diagnostic limits.

## Native execution-world and authentication controls

The shared validator recognizes literal `MAIN` execution-world calls to `chrome`/`browser.scripting.executeScript`, and `webRequest.onAuthRequired.addListener` registrations. Recipes bind to the exact analyzed UTF-8 source range and SHA-256. Dynamic filters and callback values remain unknown rather than being evaluated during a control test.

In offline Chrome, the MAIN-world test injects trusted markers into an owned loopback tab, verifies separation from ISOLATED-world values, rejects an invalid tab target, removes markers and closes the tab. The authentication test registers/removes native listeners, checks invalid filter/option types, and attempts synthetic credentials and cancellation against a private loopback HTTP 401 fixture. Neither test runs the original callback or establishes caller authorization. No provider domain is contacted.

The host checks source, archive, extension origin, fixture URL/port and cleanup before accepting evidence. These controls cannot produce a confirmed malicious finding. Failed controls remain unclear; invalid evidence cannot count as a completed test. Actual granted/denied permission fixtures and altered-hash cases are in `tests/native_api_validators_linux.py`; host proof refusals are covered by Rust tests.

The [Grammarly and Honey reruns](examples/native-api-validation-2026-12-28/index.html) each record 66/66 checks tested. Grammarly's marker controls completed. Honey's native listener registration/option/cleanup tests ran, while the credential-response attempt remained unclear under its current grants. Its original callback and computed options were not evaluated. The 29 and 25 unresolved caller-input questions remain separate.
