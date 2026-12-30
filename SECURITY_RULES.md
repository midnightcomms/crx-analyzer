# Chrome extension security review rules

The analyzer treats each verified CRX as untrusted input and parses bounded packaged code inside the isolated worker. The rules below detect **source observations**, not validated security findings. The host must validate a security consequence before a candidate enters findings or scoring. The implemented checks, proof records and remaining validator gaps are documented in [ASSESSMENT_MODEL.md](ASSESSMENT_MODEL.md).

## Browser trust boundaries

Extension pages and service workers may use privileged APIs when permitted. Content scripts run alongside web pages and can send messages to privileged extension contexts. Chrome normally isolates a content script's JavaScript world from the page, but page DOM and explicit `window` messages remain ways to exchange data. A `MAIN` world script shares the page's JavaScript environment. [Content scripts](https://developer.chrome.com/docs/extensions/develop/concepts/content-scripts) and [message passing](https://developer.chrome.com/docs/extensions/develop/concepts/messaging) define these boundaries.

Manifest permissions describe *possible* access. Code call sites and rule files record packaged syntax and configuration. Neither alone proves the code ran. Network destinations are classified separately from literal references; a URL string alone is not a request. Chrome's [security guidance](https://developer.chrome.com/docs/extensions/develop/security-privacy/stay-secure) calls for minimal permissions, validated messages, and safe treatment of untrusted HTML.

## Source detectors

| Detector | Trigger in packaged source | Validation question | Current gap |
| --- | --- | --- | --- |
| `external_message` | API-shaped `runtime.onMessageExternal` or `onConnectExternal` listener | External senders may reach privileged handlers | API aliases and sender validation in helpers are not resolved |
| `page_message_bridge` | Manifest content script callback for `window` `message` containing a direct runtime message or connection call | Page-originated data may cross into a privileged handler | Same-callback syntax is not data-flow proof; registered scripts only |
| `html_sink` | Nonliteral assignment to `innerHTML`/`outerHTML`, or nonliteral `insertAdjacentHTML`/`document.write` argument | Untrusted input can become active markup | Input taint and sanitization are not resolved |
| `dynamic_code` | Direct `eval`, `Function`, or string timer | Runtime-generated script may execute in some contexts | Manifest V3 CSP may block it in extension pages; execution world is not inferred |
| `main_world` / `manifest_main_world` | Literal `world: "MAIN"` in a `scripting.executeScript` call or content-script declaration | Code shares the page JavaScript world | The declaration or call may never execute |
| `traffic_control` | API-shaped proxy setting, auth listener, or dynamic/session rule update | Code can affect browser traffic when permission allows | API aliases, actual permissions, rule contents, and outcomes need review |
| `debugger_attach` | Direct `debugger.attach` call | Debugging protocol can inspect and control a tab | The call may fail or never run; target and commands need review |
| `plaintext_request` | Direct `fetch`, `WebSocket`, `EventSource`, or `sendBeacon` call with a literal remote HTTP or WS URL | Unencrypted transport can expose or alter traffic | Computed URLs, wrapped clients, and actual execution are not resolved; loopback is excluded |
| `broad_required_hosts` | Required `<all_urls>` or all-host match pattern in Manifest V3 `host_permissions` or Manifest V2 `permissions` | Broad requested site access can widen the impact of a compromise | Chrome site-access settings may restrict grants; actual use must be checked |
| `broad_content_scripts` | Content script declared for all sites or all HTTP/HTTPS sites | More pages supply page-controlled DOM to extension code | Exclusions and runtime behavior must be inspected |
| `broad_web_resources` | Manifest V3 web-accessible resources matched to all sites or all HTTP/HTTPS sites, or any Manifest V2 listed resource | Sites can request listed files; stable URLs can aid fingerprinting | The rule does not prove any page requested a resource; Manifest V2 exposes listed resources broadly by default |
| `broad_external_connectable` | External messaging allowed from all sites or all HTTP/HTTPS sites | Many web pages can reach external message handlers | Handler validation may adequately constrain messages |
| `relaxed_extension_csp` | Extension page CSP declares `unsafe-eval` or `unsafe-inline` | Unsafe script directives weaken a code execution boundary or may be rejected | Browser acceptance and execution are not inferred |

Manifest rules inspect the parsed manifest for every analyzed CRX. Code rules inspect each bounded JavaScript file and recognized inline script; they do not depend on the current example extension. Code-generation calls retain each detected site; other detectors retain one instance per file. Up to 150 candidates are retained before broker validation; truncation is explicit. Aliased APIs, computed property names, imported helper behavior, control flow, data flow, and obfuscated code may escape these rules. These limits are shown in the report. Absence of findings is **not** a clean bill of health.

## Source basis

- Chrome [Stay secure](https://developer.chrome.com/docs/extensions/develop/security-privacy/stay-secure): permissions, messages, and HTML handling.
- Chrome [Message passing](https://developer.chrome.com/docs/extensions/develop/concepts/messaging): content-script and external sender interfaces.
- Chrome [Content scripts](https://developer.chrome.com/docs/extensions/develop/concepts/content-scripts) and [Scripting API](https://developer.chrome.com/docs/extensions/reference/api/scripting): isolated versus MAIN world execution.
- Chrome [externally connectable](https://developer.chrome.com/docs/extensions/reference/manifest/externally-connectable) and [web-accessible resources](https://developer.chrome.com/docs/extensions/reference/manifest/web-accessible-resources): external messaging and web resource exposure.
- Chrome [Proxy API](https://developer.chrome.com/docs/extensions/reference/api/proxy), [webRequest API](https://developer.chrome.com/docs/extensions/reference/api/webRequest), and [declarativeNetRequest API](https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest): traffic control capabilities.
- Chrome [Debugger API](https://developer.chrome.com/docs/extensions/reference/api/debugger): tab protocol access and required permission.
- Chrome [remote hosted code migration guidance](https://developer.chrome.com/docs/extensions/develop/migrate/remote-hosted-code): Manifest V3 code execution restrictions.

All source links are explanatory references. The analyzer never fetches them during a scan. It does not query package reputation services or extension domains. Only the acquisition host downloads the CRX from allowed Google hosts; the worker has no network access.
