const search = document.querySelector("#search");
const kind = document.querySelector("#kind");
const list = document.querySelector("#reports");
const status = document.querySelector("#status");
const previewHelp = document.querySelector("#preview-help");
const more = document.querySelector("#more");
const batchStatus = document.querySelector("#batch-status");
const resume = document.querySelector("#resume");
const pause = document.querySelector("#pause");
const failures = document.querySelector("#failures");
const moreFailures = document.querySelector("#more-failures");
const batches = document.querySelector("#batches");
const moreBatches = document.querySelector("#more-batches");
const batchProgress = document.querySelector("#batch-progress");
let offset = 0;
let batchOffset = 0;
let generation = 0;
let failureOffset = 0;
let currentBatch = new URLSearchParams(location.search).get("batch");
let batchRunning = false;
let pauseRequested = false;
let lastBatchDone = false;
let dateFormat = "local";

function showError(error) { status.textContent = error.message || String(error); }
function date(ms) {
  const value = new Date(ms);
  if (Number.isNaN(value.getTime())) return "Unknown time";
  return dateFormat === "utc" ? value.toISOString() : value.toLocaleString();
}

async function loadBatches(reset = false) {
  if (reset) { batchOffset = 0; batches.replaceChildren(); }
  moreBatches.disabled = true;
  try {
    const page = await hostMessage("list_batches", { data: { limit: 20, offset: batchOffset } });
    for (const batch of page.items) {
      const li = document.createElement("li");
      const link = document.createElement("a");
      link.href = `reports.html?batch=${encodeURIComponent(batch.id)}`;
      link.target = "_blank";
      link.rel = "noopener";
      link.textContent = `${date(batch.created_at_ms)} — ${batch.complete}/${batch.total} complete, ${batch.failed} failed, ${batch.pending + batch.running} remaining`;
      li.append(link);
      batches.append(li);
    }
    if (!batches.childElementCount) batches.textContent = "No saved batches.";
    batchOffset = page.next_offset;
    moreBatches.hidden = !page.has_more;
  } catch (error) { batches.textContent = error.message; }
  finally { moreBatches.disabled = false; }
}

moreBatches.addEventListener("click", () => loadBatches());

async function loadReports(reset = false) {
  const ownGeneration = reset ? ++generation : generation;
  if (reset) { offset = 0; list.replaceChildren(); }
  more.disabled = true;
  try {
    const page = await hostMessage("list_reports", {
      query: search.value.trim(), data: { kind: kind.value, limit: 25, offset }
    });
    if (ownGeneration !== generation) return;
    for (const report of page.items) {
      const li = document.createElement("li");
      li.className = "report-row";
      const title = document.createElement("div");
      title.className = "report-row-main";
      const link = document.createElement("a");
      link.href = `report.html?id=${encodeURIComponent(report.id)}`;
      link.className = "report-title";
      link.textContent = report.name;
      const line = document.createElement("div");
      line.className = "report-row-meta";
      const tag = document.createElement("span");
      tag.className = "kind-tag";
      tag.textContent = report.kind === "dynamic_analysis" ? "Dynamic analysis" : report.kind === "static_analysis" ? "Static analysis" : "Acquisition check";
      const time = document.createElement("time");
      if (date(report.completed_at_ms) !== "Unknown time") {
        time.dateTime = new Date(report.completed_at_ms).toISOString();
      }
      time.textContent = date(report.completed_at_ms);
      const meta = document.createElement("small");
      meta.className = "mono";
      meta.textContent = report.extension_id;
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "danger-outline";
      remove.textContent = "Delete";
      remove.setAttribute("aria-label", `Delete report for ${report.name}`);
      remove.addEventListener("click", async () => {
        if (!confirm(`Delete the saved report for ${report.name}?`)) return;
        try { await hostMessage("delete_report", { data: { id: report.id } }); await loadReports(true); }
        catch (error) { showError(error); }
      });
      line.append(tag, time, meta);
      if (Number.isInteger(report.assessment_score)) {
        const assessment = document.createElement("span");
        assessment.className = "kind-tag";
        assessment.textContent = `${report.assessment_score}/100 · ${report.assessment_band}`;
        line.append(assessment);
      }
      title.append(link, line);
      li.append(title, remove);
      list.append(li);
    }
    offset = page.next_offset;
    more.hidden = !page.has_more;
    status.textContent = page.items.length ? "Showing locally saved reports." : (offset ? "End of reports." : "No saved reports match.");
  } catch (error) { showError(error); }
  finally { more.disabled = false; }
}

let searchTimer;
search.addEventListener("input", () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => loadReports(true), 200);
});
kind.addEventListener("change", () => loadReports(true));
more.addEventListener("click", () => loadReports());

function showBatch(batch) {
  currentBatch = batch.id;
  lastBatchDone = batch.done;
  batchStatus.textContent = `${batch.complete}/${batch.total} complete, ${batch.failed} failed, ${batch.pending + batch.running} remaining. Started ${date(batch.created_at_ms)}.`;
  batchProgress.hidden = false;
  batchProgress.max = Math.max(batch.total, 1);
  batchProgress.value = batch.complete + batch.failed;
  resume.hidden = batch.done || batchRunning;
  pause.hidden = !batchRunning;
  failures.replaceChildren();
  for (const failure of batch.failures) {
    const li = document.createElement("li");
    li.textContent = `${failure.item?.name || failure.item?.id}: ${failure.error}`;
    failures.append(li);
  }
  failureOffset = batch.failures.length;
  moreFailures.hidden = batch.failed <= failureOffset;
}

moreFailures.addEventListener("click", async () => {
  try {
    const page = await hostMessage("batch_failures", { data: { id: currentBatch, offset: failureOffset } });
    for (const failure of page.items) {
      const li = document.createElement("li");
      li.textContent = `${failure.item?.name || failure.item?.id}: ${failure.error}`;
      failures.append(li);
    }
    failureOffset = page.next_offset;
    moreFailures.hidden = !page.has_more;
  } catch (error) { batchStatus.textContent = error.message; }
});

async function refreshBatch() {
  try {
    const batch = currentBatch
      ? await hostMessage("batch_status", { data: { id: currentBatch } })
      : await hostMessage("latest_batch");
    if (batch) showBatch(batch);
  } catch (error) { batchStatus.textContent = error.message; }
}

async function runBatch() {
  if (batchRunning || !currentBatch) return;
  batchRunning = true;
  pauseRequested = false;
  resume.disabled = true;
  resume.hidden = true;
  pause.hidden = false;
  pause.disabled = false;
  try {
    while (!pauseRequested) {
      const batch = await hostMessage("run_batch_step", { data: { id: currentBatch,
        browser_version: navigator.userAgent.match(/Chrome\/([\d.]+)/)?.[1] || "120.0.0.0" } });
      showBatch(batch);
      if(batch.last_item?.cancelled){pauseRequested=true;break;}
      if (batch.last_item && !batch.last_item.error && (batch.complete % 10 === 0 || batch.done)) await loadReports(true);
      if (batch.busy) { batchStatus.textContent += " Another step is active; resume after it completes or after 90 seconds if it stopped."; break; }
      if (batch.done) break;
    }
    if (pauseRequested) batchStatus.textContent += " Paused by user.";
  } catch (error) { batchStatus.textContent = `Paused: ${error.message}`; }
  finally { batchRunning = false; resume.disabled = false; pause.hidden = true; resume.hidden = lastBatchDone; loadBatches(true); }
}

resume.addEventListener("click", runBatch);
pause.addEventListener("click", () => { pauseRequested = true; pause.disabled = true; });
async function initialize() {
  if (location.protocol !== "chrome-extension:" ||
      typeof chrome === "undefined" || !chrome.runtime?.sendNativeMessage) {
    status.textContent = "This preview cannot read the saved report database. Open Saved reports from the installed extension in Google Chrome.";
    previewHelp.hidden = false;
    document.querySelector(".page-header h1").textContent = "Report previews";
    document.querySelector(".header-note").textContent = "Exported analysis reports from local captures.";
    document.querySelector(".page-nav").hidden = true;
    document.querySelector("#reports-heading").textContent = "Exported example reports";
    document.querySelector(".section-link").hidden = true;
    document.querySelector("#batch-section").hidden = true;
    document.querySelector(".search-row").hidden = true;
    search.disabled = true;
    kind.disabled = true;
    return;
  }
  try {
    const saved = await chrome.storage.local.get("ui_preferences");
    dateFormat = saved.ui_preferences?.dateFormat === "utc" ? "utc" : "local";
  } catch { /* Use local time if preferences are unavailable. */ }
  loadReports(true);
  loadBatches(true);
  await refreshBatch();
  if (new URLSearchParams(location.search).get("run") === "1") runBatch();
}
initialize();
