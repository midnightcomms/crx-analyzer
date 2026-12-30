// Diagnostic text is rendered as text, including paths and process errors.
const healthStatus = document.querySelector("#health-status");
const healthState = document.querySelector("#health-state");
const healthFeatures = document.querySelector("#health-features");
const healthChecks = document.querySelector("#health-checks");
const healthQuick = document.querySelector("#health-quick");
const healthDeep = document.querySelector("#health-deep");
const healthExport = document.querySelector("#health-export");
let healthResult = null;
let healthRepair = null;
const healthLabels = {report_library:"Report library",static_analysis:"Static analysis",offline_chrome:"Offline Chrome",source_viewer:"Archive viewer",image_metadata:"Image metadata"};

function showHealth(result) {
  healthResult = result;
  healthState.textContent = result.overall.replaceAll("_", " ");
  healthState.dataset.state = result.overall;
  healthStatus.textContent = `${result.summary} · ${new Date(result.checked_at_ms).toLocaleString()} · ${result.duration_ms} ms`;
  healthFeatures.replaceChildren();
  for (const [feature, state] of Object.entries(result.features || {})) {
    const item = document.createElement("div");
    const title = document.createElement("span"); title.textContent = healthLabels[feature] || feature;
    const status = document.createElement("strong"); status.textContent = state; status.dataset.state = state;
    item.append(title, status); healthFeatures.append(item);
  }
  healthChecks.replaceChildren();
  for (const check of result.checks || []) {
    const item = document.createElement("li");
    const status = document.createElement("span"); status.className = "health-check-state"; status.dataset.state = check.status; status.textContent = check.status.replaceAll("_", " ");
    const copy = document.createElement("div");
    const title = document.createElement("strong"); title.textContent = check.id.replaceAll("_", " ");
    const message = document.createElement("p"); message.textContent = check.message;
    const detail = document.createElement("details");
    const summary = document.createElement("summary"); summary.textContent = `Details · ${check.duration_ms} ms`;
    const value = document.createElement("pre"); value.textContent = JSON.stringify(check.detail, null, 2);
    detail.append(summary, value); copy.append(title, message, detail); item.append(status, copy); healthChecks.append(item);
  }
  healthExport.disabled = false;
}
function healthProgress(job) {
  if (!job) return;
  const running = job.state === "running" && Date.now() - job.updated_at_ms < 120000;
  healthQuick.disabled = healthDeep.disabled = running;
  if (running) {
    healthState.textContent = "Checking";
    healthStatus.textContent = job.mode === "deep" ? "Running trusted offline diagnostics…" : "Checking local setup…";
  } else if (job.state === "complete" && job.result) showHealth(job.result);
  else if (job.state === "failed") {healthState.textContent = "Check failed";healthStatus.textContent = job.error;}
  else if (job.state === "running") {healthState.textContent = "Interrupted";healthStatus.textContent = "The previous check did not finish. Run it again.";}
}
async function runHealthCheck(mode) {
  healthQuick.disabled = healthDeep.disabled = true;
  healthStatus.textContent = mode === "deep" ? "Running trusted offline diagnostics…" : "Checking local setup…";
  try {
    const response = await chrome.runtime.sendMessage({type:"run_health_check",mode});
    if (!response?.ok) throw new Error(response?.error || "Health check failed");
    showHealth(response.result);
  } catch (error) {healthStatus.textContent = error.message;healthState.textContent = "Check failed";}
  finally {healthQuick.disabled = healthDeep.disabled = false;}
}
healthQuick.addEventListener("click",()=>runHealthCheck("quick"));
healthDeep.addEventListener("click",()=>runHealthCheck("deep"));
healthExport.addEventListener("click",()=>{
  if (!healthResult) return;
  const url = URL.createObjectURL(new Blob([JSON.stringify(healthResult,null,2)+"\n"],{type:"application/json"}));
  const link = document.createElement("a");link.href=url;link.download=`crx-health-${healthResult.checked_at_ms}.json`;link.click();URL.revokeObjectURL(url);
});
document.querySelector("#health-repair-preview").addEventListener("click",async()=>{
  const apply = document.querySelector("#health-repair-apply");apply.hidden=true;healthRepair=null;
  try {
    healthRepair = await hostMessage("repair_registration",{data:{action:"native-registration",dry_run:true}});
    document.querySelector("#health-repair-plan").textContent = JSON.stringify(healthRepair,null,2);apply.hidden=false;
  } catch(error) {document.querySelector("#health-repair-plan").textContent = error.message;}
});
document.querySelector("#health-repair-apply").addEventListener("click",async event=>{
  if (!healthRepair?.dry_run) return;
  event.currentTarget.disabled = true;
  try {
    await hostMessage("repair_registration",{data:{action:"native-registration",dry_run:false}});
    document.querySelector("#health-repair-plan").textContent = "Native registration restored.";
    event.currentTarget.hidden = true; healthRepair = null; await runHealthCheck("quick");
  } catch(error) {document.querySelector("#health-repair-plan").textContent = error.message;}
  finally {event.currentTarget.disabled=false;}
});
if (typeof chrome !== "undefined" && chrome.storage?.local && chrome.runtime?.sendMessage) {
  chrome.storage.onChanged.addListener((changes,area)=>{if(area==="local" && changes.last_health_check) healthProgress(changes.last_health_check.newValue);});
  chrome.storage.local.get("last_health_check").then(({last_health_check:job})=>{if(job && job.extension_version===chrome.runtime.getManifest().version) healthProgress(job);else runHealthCheck("quick");});
} else {
  healthStatus.textContent = "Open System health from the installed extension to check this device.";
  healthQuick.disabled = healthDeep.disabled = true;
}
