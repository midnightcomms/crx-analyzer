const preferencesStatus = document.querySelector("#preferences-status");
const catalogStatus = document.querySelector("#catalog-status");
const dataStatus = document.querySelector("#data-status");
const reportView = document.querySelector("#report-view");
const dateFormat = document.querySelector("#date-format");
const preferenceKey = "ui_preferences";
let saveQueue = Promise.resolve();

function validPreferences(value) {
  return {
    reportView: value?.reportView === "technical" ? "technical" : "overview",
    dateFormat: value?.dateFormat === "utc" ? "utc" : "local"
  };
}

async function loadPreferences() {
  try {
    const saved = await chrome.storage.local.get(preferenceKey);
    const value = validPreferences(saved[preferenceKey]);
    reportView.value = value.reportView;
    dateFormat.value = value.dateFormat;
    preferencesStatus.textContent = "Preferences are stored locally in Chrome.";
  } catch (error) { preferencesStatus.textContent = error.message; }
}

function savePreferences() {
  const value = validPreferences({
      reportView: reportView.value, dateFormat: dateFormat.value
    });
  saveQueue = saveQueue.catch(() => {}).then(async () => {
    try {
      await chrome.storage.local.set({ [preferenceKey]: value });
      preferencesStatus.textContent = "Report display preferences saved.";
    } catch (error) { preferencesStatus.textContent = error.message; }
  });
}

reportView.addEventListener("change", savePreferences);
dateFormat.addEventListener("change", savePreferences);

async function refreshCatalog() {
  try {
    const catalog = await hostMessage("catalog_status");
    catalogStatus.textContent = catalog.imported
      ? `${catalog.count} ranked extensions. Captured ${new Date(catalog.captured_at_ms).toLocaleString()}. Declared source: ${catalog.source_url}`
      : "Only the bundled one-entry seed is available. Import a snapshot to look up more names.";
  } catch (error) { catalogStatus.textContent = error.message; }
}

document.querySelector("#import-catalog").addEventListener("click", async event => {
  const file = document.querySelector("#catalog-file").files?.[0];
  if (!file) { catalogStatus.textContent = "Choose a JSON snapshot first."; return; }
  if (file.size > 800_000) { catalogStatus.textContent = "Catalog JSON exceeds the 800 KB import limit."; return; }
  event.currentTarget.disabled = true;
  try {
    const snapshot = JSON.parse(await file.text());
    const capturedAtMs = Date.parse(snapshot.captured_at);
    if (!Number.isFinite(capturedAtMs)) throw new Error("Catalog capture time must be ISO 8601.");
    const result = await hostMessage("import_catalog", { data: {
      source_url: snapshot.source_url, captured_at_ms: capturedAtMs, items: snapshot.items
    } });
    catalogStatus.textContent = `Imported ${result.count} ranked extensions from ${result.source_url}.`;
  } catch (error) { catalogStatus.textContent = error.message; }
  finally { event.currentTarget.disabled = false; }
});

document.querySelector("#prune").addEventListener("click", async () => {
  const keepNewest = Number(document.querySelector("#keep").value);
  if (!Number.isInteger(keepNewest) || keepNewest < 0 || keepNewest > 100000) {
    dataStatus.textContent = "Choose a retention limit from 0 to 100,000."; return;
  }
  if (!confirm(`Keep the newest ${keepNewest} reports and delete older reports?`)) return;
  try {
    const result = await hostMessage("prune_reports", { data: { keep_newest: keepNewest } });
    dataStatus.textContent = `Deleted ${result.deleted} older reports.`;
  } catch (error) { dataStatus.textContent = error.message; }
});

document.querySelector("#import").addEventListener("click", async event => {
  event.currentTarget.disabled = true;
  try {
    const keys = await chrome.storage.local.getKeys();
    const legacy = keys.filter(id => /^[0-9a-f-]{36}$/.test(id));
    let imported = 0;
    for (const id of legacy) {
      const report = (await chrome.storage.local.get(id))[id];
      if (!["static_analysis", "acquisition_check"].includes(report?.kind)) continue;
      const captured = Date.parse(report.captured_at);
      const completed = Date.parse(report.completed_at);
      if (!Number.isFinite(captured) || !Number.isFinite(completed)) continue;
      const migrated = { ...report, report_schema_version: 1,
        captured_at_ms: captured, completed_at_ms: completed };
      await hostMessage("import_report", { data: { id, report: migrated } });
      await chrome.storage.local.remove(id);
      imported++;
      dataStatus.textContent = `Imported ${imported} of ${legacy.length} older reports…`;
    }
    dataStatus.textContent = `Imported ${imported} older reports.`;
  } catch (error) { dataStatus.textContent = error.message; }
  finally { event.currentTarget.disabled = false; }
});

loadPreferences();
refreshCatalog();
