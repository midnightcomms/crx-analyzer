# Local catalog snapshot

The **Options → Local catalog snapshot** control imports a JSON file. The native host validates and replaces the active catalog in one SQLite transaction. Name lookup and **Analyze catalog snapshot** then use that local copy. Importing does not contact the declared source URL.

```json
{
  "source_url": "https://example.org/chrome-extension-ranking/2026-12-10",
  "captured_at": "2026-12-10T00:00:00Z",
  "items": [
    {
      "rank": 1,
      "id": "mgijmajocgfcbeboacabfgobmjgjcoja",
      "name": "Google Dictionary (by Google)",
      "users": 6000000,
      "publisher": "Google"
    }
  ]
}
```

The example is a format illustration, not a verified ranking. `source_url` must be HTTPS and is stored as **declared provenance**; the host does not fetch or validate its contents. `captured_at` is the snapshot's observation time, separate from each CRX capture and analysis time. Each entry needs a contiguous rank from 1 to N, a unique 32-character Chrome extension ID, and a nonempty name. `users` and `publisher` are optional. The import accepts 1–1,000 entries and a JSON file up to 800 KB. Invalid imports leave the previous snapshot active.

An optional [archival 1,000-entry snapshot](catalog-snapshots/top-1000-2025-01-05.json) is derived from the [public Mini extension stats CSV](https://github.com/LikoHD/chrome-extentions-list/blob/6adc8037be29397103772f5ae69618beecc448fa/data/Mini%20extension%20stats-20250105.csv). It is ranked by the CSV's reported user count, then extension ID for ties. The source CSV SHA-256 is `0d4703f196a34bdeb82842d2b5f04a273aa39cb9bec8c53cf85eb8c1aee5cd74`; [the conversion script](tools/build_2025_catalog.py) checks that hash. The derived JSON SHA-256 is `a19fc0a84022a679a170cc87d0512de910e93068f63f8c1495bb973ad55851bd`. The CSV filename gives a **day**, not an exact observation time, so its `captured_at` uses midnight UTC as a normalized placeholder. This set is useful for reproducible real-CRX experiments, but is not a current top-1,000 ranking. Import it through **Options → Local catalog snapshot** if desired.

An optional [December 2026 tracked-ranking snapshot](catalog-snapshots/pluginstats-tracked-top-1000-2026-12-10.json) was captured from [PluginStats' public ranking](https://www.pluginstats.com/marketplaces/chrome/most-installed) between 18:35 and 18:46 UTC on December 10. It contains 1,000 distinct Web Store IDs and is 367 KB, within the UI import limit. [The capture script](tools/build_pluginstats_catalog.py) records each ranking page hash and the hash of the bounded detail-page prefix used to resolve its ID. One broken provider detail route required a [reviewed official Web Store URL](catalog-snapshots/pluginstats-overrides-2026-12-10.json). The JSON SHA-256 is `2009fcb3253ad61866446c3252dc376eada88fcb650dce228ed5d2cb363ac17b`. Per [the provider's methodology](https://www.pluginstats.com/methodology), ranks are among listings it tracks and displayed user counts are rounded. This is **not** a verified global top-1,000 Chrome Web Store ranking. The snapshot passed local native-host import, rank-1,000 name lookup, and 1,000-item batch creation. It is never fetched during a user analysis.

The catalog source, capture time, rank, displayed user count, and publisher are copied into reports made from the snapshot. User counts may be rounded or bucketed by a data source; the rank should reflect that source's ordering. Installed-extension scans remain available without a catalog.
