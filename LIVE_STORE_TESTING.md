# Live Store and archive intake checks

Live metadata lookup and archive acquisition are separate from offline analysis.
The latest installer record links to the dated live acceptance and its exact
package hash. These tests require explicit Google network authorization; ordinary
local tests do not make Store requests.

```sh
python3 tests/store_acquisition_live_linux.py --allow-google-network \
  --host /path/to/crx-local-host --output /new/evidence/directory
python3 tests/store_icon_ui_linux.py --allow-google-network \
  --host /path/to/crx-local-host --output /new/ui/evidence/directory
```

The suite checks public Store searches by name, ID, uppercase ID and current/legacy
Store links. A conflicting private local catalog verifies that Store errors and
results never silently fall back to local search. A nonexistent ID is required to
fail closed when Google returns a generic page without a verifiable listing;
that response is not presented as a named extension or a successful local match.
Store relevance determines name-search order; it does not guarantee that a listing
available by ID appears in search results.

CRX intake allows only HTTPS on port 443 at clients2.google.com and
clients2.googleusercontent.com, without URL credentials. Redirects are bounded and
checked before they are followed. Acquisition metadata records the ordered host
route without retaining signed query strings. The receiving process verifies
route, byte count and SHA-256 before signature/source analysis.

The live check found a transport bug: header inspection advanced the temporary
archive's cursor, and the helper then streamed from that position. The helper now
rewinds before writing the complete CRX3 frame. An offline regression test starts
with an advanced cursor and checks the full header, body, byte count and hash.

Downloaded bytes are signature-checked and scanned in containers with networking
disabled. Separate normal static and dynamic native requests exercise supervised
acquisition and saved reports. Static code runs only in the locked worker; Chrome
executes only inside its private namespace/scope with external traffic blocked.
The checks use private homes and dispose of their temporary archives and libraries.
Existing reports, saved CRXs and the normal browser profile are not modified.

The popup checks also verify the local project icon, favicon, live Store search
and the separate Local search control. Only metadata terms/IDs and normal CRX
acquisition parameters are sent to Google. Reports and source-analysis results
are never uploaded.
