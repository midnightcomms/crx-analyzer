const HOST = "org.crx_local_analyzer.host";
importScripts('upgrade.js');
let healthPending = false;

async function checkInstallationUpgrade(openPage = false) {
  if (chrome.runtime.id !== extensionUpgrade.packagedId) return;
  try {
    const state = await extensionUpgrade.inspect();
    const pending = state.eligible && state.old.enabled;
    await chrome.action.setBadgeText({text: pending ? '1' : ''});
    if (pending) {
      await chrome.action.setBadgeBackgroundColor({color: '#ad452d'});
      if (openPage) await chrome.tabs.create({url: chrome.runtime.getURL('options.html#finish-update')});
    }
  } catch { /* The popup also checks and shows any management error. */ }
}
chrome.runtime.onInstalled.addListener(() => checkInstallationUpgrade(true));
chrome.runtime.onStartup.addListener(() => checkInstallationUpgrade());
chrome.management.onEnabled.addListener(() => checkInstallationUpgrade());
chrome.management.onDisabled.addListener(() => checkInstallationUpgrade());

function runHealth(message, sendResponse) {
  if (!["quick", "deep"].includes(message.mode) || healthPending) {
    sendResponse({ok:false,error:healthPending ? "A health check is already running." : "Invalid health mode"});
    return false;
  }
  healthPending = true;
  const id = crypto.randomUUID();
  const save = state => {
    if (chrome.storage?.local) chrome.storage.local.set({last_health_check:{id,mode:message.mode,extension_version:chrome.runtime.getManifest().version,updated_at_ms:Date.now(),...state}}).catch(()=>{});
  };
  save({state:"running"});
  let port;
  let settled = false;
  const finish = response => {
    if (settled) return;
    settled = true;
    healthPending = false;
    save(response?.ok ? {state:"complete",result:response.result} : {state:"failed",error:response?.error || "Health check failed"});
    try { sendResponse(response); } catch { /* The options tab may have closed. */ }
    try { port?.disconnect(); } catch { /* Already disconnected. */ }
  };
  try {
    port = chrome.runtime.connectNative(HOST);
    port.onMessage.addListener(finish);
    port.onDisconnect.addListener(()=>finish({ok:false,error:chrome.runtime.lastError?.message || "Health host disconnected"}));
    port.postMessage({request_id:id,operation:"health_check",data:{mode:message.mode}});
  } catch (error) { finish({ok:false,error:error.message}); }
  return true;
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === "run_health_check") return runHealth(message, sendResponse);
  const savedArchive=message?.type === "analyze_saved_archive";
  if (message?.type !== "analyze_item" && !savedArchive) return false;
  if(savedArchive && (typeof message.source_report_id!=="string" || !/^(?:[a-f0-9]{32}|[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12})$/i.test(message.source_report_id) || !["static","dynamic"].includes(message.mode))) {
    sendResponse({ok:false,error:"Invalid saved archive request"});return false;
  }
  const item = savedArchive ? {id:"",name:typeof message.name==="string"?message.name.slice(0,200):"Saved CRX archive"} : message.item;
  if (message.keep_archive !== undefined && typeof message.keep_archive !== "boolean") {
    sendResponse({ok:false,error:"Invalid archive storage choice"});return false;
  }
  if (message.mode != null && !["static", "dynamic"].includes(message.mode)) {
    sendResponse({ ok: false, error: "Invalid analysis mode" });
    return false;
  }
  if (!item || typeof item.id !== "string" || typeof item.name !== "string") {
    sendResponse({ ok: false, error: "Invalid extension item" });
    return false;
  }
  const reportId = crypto.randomUUID();
  const progress = value => {
    if (chrome.storage?.local) chrome.storage.local.set({last_analysis:{id:reportId,name:item.name,
      mode:message.mode || "static",source:savedArchive?"saved_archive":"store",updated_at_ms:Date.now(),...value}}).catch(() => {});
  };
  progress({state:"running"});
  let port;
  try { port = chrome.runtime.connectNative(HOST); }
  catch (error) { progress({state:"failed",error:error.message}); sendResponse({ ok: false, error: error.message }); return false; }
  let settled = false;
  const finish = async response => {
    if (settled) return;
    settled = true;
    try {
      if(response?.ok && savedArchive && (response.result?.archive_source!=="saved_archive" || response.result?.new_archive_download!==false || response.result?.source_report_id!==message.source_report_id || response.result?.id!==reportId)) {
        response={ok:false,error:"The host did not confirm an offline rerun from the saved archive."};
      }
      if (response?.ok && message.keep_archive === true && response.result?.archive_retained !== true) {
        response={ok:false,error:"The local host did not confirm archive storage. Update the analyzer and try again."};
      }
      if (response?.ok) {
        progress({state:"complete"});
        await chrome.tabs.create({ url: chrome.runtime.getURL(`report.html?id=${reportId}`) });
        sendResponse({ ok: true, id: reportId });
      } else {
        progress({state:response?.error==="Analysis cancelled"?"cancelled":"failed",error:response?.error || "Analysis failed"});
        sendResponse({ ok: false, error: response?.error || "Analysis failed" });
      }
    } catch (error) {
      try { sendResponse({ ok: false, error: error.message }); } catch { /* popup may have closed */ }
    } finally {
      try { port.disconnect(); } catch { /* host already closed */ }
    }
  };
  port.onMessage.addListener(finish);
  port.onDisconnect.addListener(() => {
    if (!settled) finish({ ok: false, error: chrome.runtime.lastError?.message || "Native host disconnected" });
  });
  try { port.postMessage(savedArchive ? {
    request_id:reportId,operation:"analyze_saved_crx_and_save",
    data:{source_report_id:message.source_report_id,report_id:reportId,mode:message.mode}
  } : {
    request_id: reportId,
    operation: message.mode === "dynamic" ? "dynamic_analyze_and_save" : "analyze_and_save",
    extension_id: item.id,
    browser_version: message.browser_version,
    data: { report_id: reportId, item, captured_at_ms: Date.now(), keep_archive: message.keep_archive === true }
  }); } catch (error) { finish({ ok: false, error: error.message }); }
  return true;
});
