const status = document.querySelector("#status");
const items = document.querySelector("#items");
const simpleStatus=document.querySelector("#simple-status");
let popupMode="standard";
let currentItems=[];
let hostConnected=null;
let interacted=false;
let lookupSequence=0;
let catalogLoaded=false;
const lookupSource=document.querySelector('#lookup-source');
lookupSource.addEventListener('change',()=>{
  interacted=true;++lookupSequence;showItems([]);
  const local=lookupSource.value==='local';
  document.querySelector('#local-lookup-tools').hidden=!local;
  document.querySelector('#lookup-scope').textContent=local?'Searches installed extensions, saved reports and local catalogs. No Store request is made.':'Searches the live Chrome Web Store. Your search term is sent to Google.';
  setStatus(local?'Local search selected.':'Chrome Web Store search selected.');
  if(local&&!catalogLoaded)loadCatalogStatus();
});
function setStatus(message,simple=message){status.textContent=message;simpleStatus.textContent=simple;}
function setPopupMode(value,persist=false){
  popupMode=value==="advanced"?"advanced":"standard";document.body.dataset.popupMode=popupMode;
  document.querySelectorAll("[data-popup-view]").forEach(button=>button.setAttribute("aria-pressed",String(button.dataset.popupView===popupMode)));
  if(currentItems.length)showItems(currentItems);
  if(persist)chrome.storage.local.get("ui_preferences").then(saved=>chrome.storage.local.set({ui_preferences:{...saved.ui_preferences,reportView:popupMode==="advanced"?"technical":"overview"}})).catch(()=>{});
}
document.querySelectorAll("[data-popup-view]").forEach(button=>button.addEventListener("click",()=>setPopupMode(button.dataset.popupView,true)));
chrome.storage.local.get("ui_preferences").then(saved=>setPopupMode(saved.ui_preferences?.reportView==="technical"?"advanced":"standard")).catch(()=>{});
let dynamicRuntime = { available: false, reason: "Checking the Chrome sandbox…" };
chrome.storage.local.get("last_analysis").then(({last_analysis: job}) => {
  if (!job) return;
  const state = job.state === "running" ? (Date.now() - job.updated_at_ms > 180000 ? "Interrupted or no longer connected" : "Running") : job.state === "complete" ? "Saved" : job.state === "cancelled" ? "Cancelled" : "Failed";
  document.querySelector("#last-analysis").textContent = `${state}: ${job.name}${job.error ? ` — ${job.error}` : ""}`;
});
chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local" || !changes.last_analysis) return;
  const job = changes.last_analysis.newValue;
  document.querySelector("#last-analysis").textContent = `${job.state}: ${job.name}${job.error ? ` — ${job.error}` : ""}`;
});

async function checkAnalysis(item, mode = "static") {
  setStatus(mode === "dynamic" ? `Running ${item.name} in offline Chrome… The completed report will open in a new tab.` : `Analyzing ${item.name} locally…`, `Checking ${item.name}… Your report will open when it is ready.`);
  try {
    const response = await chrome.runtime.sendMessage({
      type: "analyze_item", item, mode, keep_archive: document.querySelector("#keep-archive").checked,
      browser_version: navigator.userAgent.match(/Chrome\/([\d.]+)/)?.[1] || "120.0.0.0"
    });
    if (!response?.ok) throw new Error(response?.error || "Analysis failed");
    setStatus(mode === "dynamic" ? "Dynamic report saved locally." : "Static analysis complete.","Report saved on this device.");
  } catch (error) {
    setStatus(error.message);
  }
}

function showItems(list) {
  currentItems=list;
  items.replaceChildren();
  if (list.length === 0) {
    const empty = document.createElement("li");
    empty.textContent = "No matching extensions.";
    items.append(empty);
    return;
  }
  for (const item of list) {
    const li = document.createElement("li");
    const label = document.createElement("span");
    label.className="popup-item-name";label.textContent=item.name;
    const metadata=document.createElement("small");metadata.className="advanced-only popup-item-id";
    metadata.textContent=`${item.rank ? `#${item.rank} · ` : ""}${item.id}${item.version ? ` · ${item.version}` : ""}`;
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = popupMode==="standard"?"Generate report":"Check code only";
    button.addEventListener("click", () => checkAnalysis(item,popupMode==="standard"&&dynamicRuntime.available?"dynamic":"static"));
    const dynamic = document.createElement("button");
    dynamic.type = "button";
    dynamic.className = "secondary dynamic-action advanced-only";
    dynamic.textContent = "Run offline Chrome test";
    dynamic.disabled = !dynamicRuntime.available;
    dynamic.title = dynamicRuntime.reason;
    dynamic.addEventListener("click", () => checkAnalysis(item, "dynamic"));
    const source=document.createElement("small");source.className="note";
    source.textContent=({chrome_web_store:"Chrome Web Store",installed:"Installed in this Chrome profile",saved_report:"Found in saved reports",local_catalog:"Found in the local catalog",entered_id:"ID supplied; its name is unavailable offline."})[item.source_type]||"";
    li.append(label, source, metadata, button, dynamic);
    items.append(li);
  }
}

document.querySelector("#lookup-form").addEventListener("submit", async event => {
  event.preventDefault();
  interacted=true;
  const sequence=++lookupSequence;
  const query=extensionLookup.query(document.querySelector("#query").value);
  const localMode=lookupSource.value==='local';
  setStatus(localMode?"Searching this profile and local records…":"Searching Chrome Web Store…");
  try {
    if(!localMode){
      const found=await hostMessage('search_store',{query});
      if(sequence!==lookupSequence)return;
      showItems(found);
      setStatus(found.length?`${found.length} Chrome Web Store ${found.length===1?'result':'results'}.`:'No matching Chrome Web Store listings.');
      return;
    }
    const [installed,local]=await Promise.allSettled([chrome.management.getAll(),hostMessage("lookup_name",{query})]);
    if(sequence!==lookupSequence)return;
    const live=installed.status==="fulfilled"?extensionLookup.installed(installed.value,query,chrome.runtime.id):[];
    if(local.status==="rejected"&&!live.length&&!extensionLookup.identifier(query))throw local.reason;
    const found=extensionLookup.combine(live,local.status==="fulfilled"?local.value:[]);
    if(!found.length&&extensionLookup.identifier(query))found.push(extensionLookup.identifier(query));
    showItems(found);
    const failure=local.status==="rejected"?" The local host is unavailable. Open System health before scanning.":"";
    setStatus(found.length?(found.every(item=>item.source_type==="entered_id")?`ID accepted; no local name is recorded.${failure}`:`${found.length} local ${found.length===1?"match":"matches"}.${failure}`):"No local matches. Try an installed extension, a saved report name, or a 32-character ID.");
  } catch (error) {
    if(sequence!==lookupSequence)return;
    showItems([]);
    setStatus(!localMode&&error.message==='Unknown operation'?'Update the local analyzer to use Chrome Web Store lookup.':error.message);
  }
});

hostMessage("dynamic_status").then(result => {
  dynamicRuntime = result;
  if(!interacted&&hostConnected!==false)simpleStatus.textContent=result.available?"Ready for code and browser checks.":"Code checks are ready. See System health to enable browser checks.";
  document.querySelector("#dynamic-status").textContent = result.available
    ? "Chrome sandbox ready: fresh profile, no external connections. Batches check code only."
    : `Offline Chrome analysis unavailable: ${result.reason}`;
  for (const button of document.querySelectorAll(".dynamic-action")) {
    button.disabled = !result.available;
    button.title = result.reason;
  }
}).catch(error => { document.querySelector("#dynamic-status").textContent = `Offline Chrome analysis unavailable: ${error.message}`;if(!interacted)simpleStatus.textContent="Browser check unavailable. Open System health for details."; });

document.querySelector("#batch").addEventListener("click", async () => {
  try {
    const all = await chrome.management.getAll();
    const batch = all.filter(item => item.type === "extension" && item.id !== chrome.runtime.id)
      .map(item => ({ id: item.id, name: item.name, version: item.version,
        enabled: item.enabled, install_type: item.installType }));
    if (batch.length === 0) { status.textContent = "No installed extensions to analyze."; return; }
    const id = crypto.randomUUID();
    const keepArchive=document.querySelector("#keep-archive").checked;
    const created=await hostMessage("start_batch", { data: { id, items: batch, keep_archive:keepArchive } });
    if(keepArchive&&created.keep_archive!==true)throw new Error("The host did not confirm archive storage. Update the analyzer before starting the batch.");
    await chrome.tabs.create({ url: chrome.runtime.getURL(`reports.html?batch=${id}&run=1`) });
    status.textContent = `Started a batch of ${batch.length} extensions.`;
  } catch (error) { status.textContent = error.message; }
});

document.querySelector("#catalog-batch").addEventListener("click", async () => {
  try {
    const id = crypto.randomUUID();
    const keepArchive=document.querySelector("#keep-archive").checked;
    const created=await hostMessage("start_catalog_batch", { data: { id, keep_archive:keepArchive } });
    if(keepArchive&&created.keep_archive!==true)throw new Error("The host did not confirm archive storage. Update the analyzer before starting the batch.");
    await chrome.tabs.create({ url: chrome.runtime.getURL(`reports.html?batch=${id}&run=1`) });
    status.textContent = "Started a local catalog batch.";
  } catch (error) { status.textContent = error.message; }
});

document.querySelector("#installed").addEventListener("click", async () => {
  interacted=true;++lookupSequence;
  try {
    const all = await chrome.management.getAll();
    showItems(all.filter(item => item.type === "extension" && item.id !== chrome.runtime.id)
      .map(item => ({ id: item.id, name: item.name, version: item.version,
        enabled: item.enabled, install_type: item.installType })));
    setStatus("Installed extensions loaded.","Choose an installed extension to check.");
  } catch (error) {
    setStatus(error.message);
  }
});

hostMessage("ping").then(result => {
  hostConnected=result.protocol_version>=2;
  const archiveReady=result.capabilities?.includes("retain_crx_archive");
  document.querySelector("#keep-archive").disabled=!archiveReady;
  if(!archiveReady)document.querySelector("#archive-choice-help").textContent="Update the local analyzer to keep CRX archives.";
  if(!interacted)setStatus(result.protocol_version >= 2
    ? `Local host ${result.host_version} connected.`
    : "Local host update required. Rebuild and reinstall the native host.",result.protocol_version>=2?"Local analyzer connected.":"The local analyzer needs an update. Open System health.");
}).catch(error => {
  hostConnected=false;
  if(!interacted)setStatus(`Local host unavailable: ${error.message}`,"The local analyzer is unavailable. Open System health for setup details.");
});

function loadCatalogStatus(){
catalogLoaded=true;
hostMessage("catalog_status").then(result => {
  const button = document.querySelector("#catalog-batch");
  button.disabled = !result.imported;
  document.querySelector("#catalog-status").textContent = result.imported
    ? `Local catalog: ${result.count} extensions, captured ${new Date(result.captured_at_ms).toLocaleString()}.`
    : "No imported catalog. Names can still match installed extensions, saved reports, and the bundled Dictionary entry. Import a catalog from Options for more names.";
}).catch(error => { document.querySelector("#catalog-status").textContent = error.message; });
}
