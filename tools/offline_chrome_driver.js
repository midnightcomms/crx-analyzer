"use strict";

// Runs only inside a Bubblewrap network namespace. The DevTools transport is a
// private pipe, not a TCP listener. Untrusted extension files live in /work.
const fs = require("node:fs");
const securityValidators = require("/input/validators.js");
const callsiteObserver = require("/input/callsites.js");
const targetSessions = require("/input/target-sessions.js");
const callerProbes = require("/input/caller-probes.js");
let originalSites;
const validationTargets = new Set();
const servedCallerMarkers = new Set();
const http = require("node:http");
const net = require("node:net");
const dgram = require("node:dgram");
const dns = require("node:dns").promises;
const os = require("node:os");
const { spawn } = require("node:child_process");
const { createHash } = require("node:crypto");

const MAX_REQUESTS = 200;
let extensionPath = process.argv[2];
const expectedId = process.argv[3];
const chromePath = "/opt/google/chrome/chrome";
const requests = [];
const requestIndex = new Map();
const parsedScripts = [];
const targets = [];
const sessions = new Map();
let requestsTruncated = false;
const stimuli = [];
const runtimeErrors = [];
const websocketIndex = new Map();
let externalResponseSeen = false;
const fixtureUrls = [];
const observationStart = Date.now();
const exceptionObservations = [];
const scriptUrls = new Map();
const overriddenScriptUrls = new Set();
const sourceCache = new Map();
let runtimeErrorsTruncated = false;
let exceptionInspectionTruncated = false;
const settings = fs.existsSync("/input/run-settings.json") ? JSON.parse(fs.readFileSync("/input/run-settings.json","utf8")) : {};
const stimulusDelay = settings.stimulus_delay_ms === 2500 ? 2500 : 0;
const securityFollowup = settings.security_followup !== false;

function sourceContext(url, line, column) {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== "chrome-extension:" || (expectedId && parsed.hostname !== expectedId)) return null;
    const path = decodeURIComponent(parsed.pathname).replace(/^\//,"");
    if (!path || path.length > 256 || path.includes("\\") || path.includes("\0") || path.split("/").some(part=>part===".."||part===".")) return null;
    const root = fs.realpathSync(extensionPath);
    const target = fs.realpathSync(`${root}/${path}`);
    if (!target.startsWith(`${root}/`)) return null;
    if (fs.statSync(target).size > 4*1024*1024) return {file:path,line,column,excerpt_unavailable:"Source inspection is limited to files up to 4 MiB."};
    let cached=sourceCache.get(target);
    if (!cached) {
      const bytes=fs.readFileSync(target);
      cached={lines:bytes.toString("utf8").split("\n"),sha256:createHash("sha256").update(bytes).digest("hex")};
      if(sourceCache.size>=2) sourceCache.delete(sourceCache.keys().next().value);
      sourceCache.set(target,cached);
    }
    const lines = cached.lines;
    const original = lines[Math.max(0,line-1)] || "";
    const start = Math.max(0,column-1-160);
    return {file:path,line,column,sha256:cached.sha256,
      excerpt:original.slice(start,start+700),excerpt_start_column:start+1};
  } catch { return null; }
}

function bounded(value, max = 500) { return String(value ?? "").slice(0, max); }
function delay(ms) { return new Promise(resolve => setTimeout(resolve, ms)); }
function networkProbe() {
  return new Promise(resolve => {
    const socket = net.connect({ host: "203.0.113.1", port: 443 });
    const timer = setTimeout(() => { socket.destroy(); resolve({ connected: false, error: "timeout" }); }, 500);
    socket.once("connect", () => { clearTimeout(timer); socket.destroy(); resolve({ connected: true, error: null }); });
    socket.once("error", error => { clearTimeout(timer); resolve({ connected: false, error: error.code || "error" }); });
  });
}

async function additionalNetworkChecks() {
  const udp = await new Promise(resolve => {
    const socket = dgram.createSocket("udp4");
    let finished = false;
    const finish = error => { if (finished) return; finished = true; clearTimeout(timer); socket.close(); resolve({ sent: false, error }); };
    const timer = setTimeout(() => finish("timeout"), 500);
    socket.once("error", error => finish(error.code));
    socket.send(Buffer.from("isolation-check"), 9, "203.0.113.1", error => {
      if (error) finish(error.code); else if (!finished) { finished = true; clearTimeout(timer); socket.close(); resolve({ sent: true, error: null }); }
    });
  });
  const resolver = new dns.Resolver({timeout: 150, tries: 1});
  resolver.setServers(["203.0.113.1"]);
  let dnsCheck;
  try { await resolver.resolve4("outside.example.test"); dnsCheck = { resolved: true, error: null }; }
  catch (error) { dnsCheck = { resolved: false, error: error.code }; }
  if (udp.sent || udp.error !== "ENETUNREACH" || dnsCheck.resolved) throw new Error("UDP or DNS isolation check failed");
  return { udp_literal_ip: udp, external_dns: dnsCheck };
}

function localHttp(url) {
  try { return new URL(url).hostname === "127.0.0.1"; } catch { return false; }
}

function connection(chrome) {
  let sequence = 0;
  let buffer = "";
  const pending = new Map();
  const readySessions = new Map();
  const loadedFrames=new Set();
  let closedError = null;
  function failPending(error) {
    closedError = error;
    for (const item of pending.values()) { clearTimeout(item.timer); item.reject(error); }
    pending.clear();
  }
  chrome.stdio[3].on("error", failPending);
  chrome.stdio[4].on("error", failPending);
  chrome.on("exit", (code,signal) => failPending(new Error(`Chrome exited before CDP response (code ${code}, signal ${signal||'none'})`)));
  function send(method, params = {}, sessionId, timeoutMs = 6000) {
    if(closedError)return Promise.reject(closedError);
    const id = ++sequence;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { pending.delete(id); reject(new Error(`CDP timed out: ${method}`)); }, timeoutMs);
      pending.set(id, { resolve, reject, timer });
      chrome.stdio[3].write(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }) + "\0");
    });
  }
  chrome.stdio[4].on("data", chunk => {
    buffer += chunk.toString();
    if (buffer.length > 2 * 1024 * 1024) throw new Error("CDP message exceeds buffer limit");
    let end;
    while ((end = buffer.indexOf("\0")) >= 0) {
      const raw = buffer.slice(0, end);
      buffer = buffer.slice(end + 1);
      if (!raw) continue;
      const message = JSON.parse(raw);
      if (message.id) {
        const item = pending.get(message.id);
        if (!item) continue;
        clearTimeout(item.timer);
        pending.delete(message.id);
        if (message.error) item.reject(new Error(`${message.error.message || "CDP error"} (${message.error.code})`));
        else item.resolve(message.result || {});
      } else if (message.method === "Target.attachedToTarget") {
        const { sessionId, targetInfo } = message.params;
        if(!targetSessions.claim(sessions,targetInfo.targetId,sessionId)){
          // Keep the existing owner and its source/script identities. Resume
          // only startup waiting on the duplicate, then detach that session.
          send('Runtime.runIfWaitingForDebugger',{},sessionId,500).catch(()=>{}).finally(()=>send('Target.detachFromTarget',{sessionId},undefined,500).catch(()=>{}));
          continue;
        }
        if(!targets.some(target=>target.id===targetInfo.targetId)){
          if (targets.length >= 100) throw new Error("Chrome target limit exceeded");
          targets.push({ id: bounded(targetInfo.targetId, 80), type: bounded(targetInfo.type, 40),url: bounded(targetInfo.url, 300) });
        }
        // Browser-level auto-attach does not recursively resume OOPIF targets.
        // Attach their child sessions before releasing the parent document.
        const children=["page","iframe"].includes(targetInfo.type)
          ? send("Target.setAutoAttach",{autoAttach:true,waitForDebuggerOnStart:true,flatten:true,filter:targetSessions.childFilter},sessionId)
          : Promise.resolve();
        const ready = children.then(()=>send("Network.enable", {}, sessionId))
          .then(()=>["page","iframe"].includes(targetInfo.type)?send("Page.enable",{},sessionId):null)
          .then(()=>["page","iframe"].includes(targetInfo.type)?send("Page.setLifecycleEventsEnabled",{enabled:true},sessionId):null)
          .then(() => send("Debugger.enable", {}, sessionId))
          .then(() => send("Debugger.setPauseOnExceptions", {state:"uncaught"}, sessionId))
          .then(() => originalSites?.attach(send,sessionId))
          .then(() => send("Runtime.enable", {}, sessionId))
          .then(() => send("Runtime.runIfWaitingForDebugger", {}, sessionId))
          .catch(error => { if (runtimeErrors.length < 30) runtimeErrors.push({origin:"monitor",target_id:bounded(targetInfo.targetId,80),context:targetInfo.type, message:bounded(error.message),elapsed_ms:Date.now()-observationStart}); else runtimeErrorsTruncated=true; });
        readySessions.set(targetInfo.targetId, ready);
      } else if(message.method==='Target.detachedFromTarget'){
        const owner=targetSessions.release(sessions,message.params.sessionId);
        if(owner)readySessions.delete(owner);
      } else if (message.method === "Network.requestWillBeSent") {
        const target = targets.find(item => sessions.get(item.id) === message.sessionId);
        if (!target || !["page", "iframe", "service_worker", "background_page", "worker", "shared_worker"].includes(target.type)) continue;
        if (requests.length >= MAX_REQUESTS) { requestsTruncated = true; continue; }
        const request = message.params?.request || {};
        const item = { target_id: target.id, target_type: target.type, method: bounded(request.method, 20),
          url: bounded(request.url, 500), initiator: bounded(message.params?.initiator?.type, 60),
          status: null, error: null, elapsed_ms:Date.now()-observationStart };
        requests.push(item);
        requestIndex.set(`${message.sessionId}:${message.params.requestId}`, item);
      } else if (message.method === "Network.loadingFailed") {
        const item = requestIndex.get(`${message.sessionId}:${message.params.requestId}`);
        if (item) {item.error = bounded(message.params.errorText, 100);item.failed_elapsed_ms=Date.now()-observationStart;}
      } else if (message.method === "Network.responseReceived") {
        const responseUrl = message.params?.response?.url || "";
        if (/^https?:\/\//.test(responseUrl) && !localHttp(responseUrl)) externalResponseSeen = true;
        const item = requestIndex.get(`${message.sessionId}:${message.params.requestId}`);
        if (item) item.status = message.params.response?.status ?? null;
      } else if (message.method === "Network.webSocketCreated") {
        const target = targets.find(item => sessions.get(item.id) === message.sessionId);
        if (target && requests.length < MAX_REQUESTS) {
          const item = {target_id:target.id, target_type:target.type, method:"CONNECT",
            url:bounded(message.params.url), initiator:"websocket", status:null, error:null,elapsed_ms:Date.now()-observationStart};
          requests.push(item);
          websocketIndex.set(`${message.sessionId}:${message.params.requestId}`, item);
        } else requestsTruncated = true;
      } else if (message.method === "Network.webSocketFrameError") {
        const item = websocketIndex.get(`${message.sessionId}:${message.params.requestId}`);
        if (item) {item.error = bounded(message.params.errorMessage, 100);item.failed_elapsed_ms=Date.now()-observationStart;}
      } else if (message.method === "Network.webSocketHandshakeResponseReceived") {
        const item = websocketIndex.get(`${message.sessionId}:${message.params.requestId}`);
        if (item) { item.status = message.params.response?.status ?? null;
          if (!localHttp(item.url)) externalResponseSeen = true; }
      } else if (message.method === "Debugger.paused") {
        const sid=message.sessionId;
        if(originalSites?.paused(send,message,targets.find(t=>sessions.get(t.id)===sid)?.id))continue;
        const description=message.params.data?.description || "";
        const frame=(message.params.callFrames || []).find(frame=>(frame.url || scriptUrls.get(`${sid}:${frame.location?.scriptId}`) || "").startsWith(`chrome-extension://${expectedId || ""}`));
        if (!frame || exceptionObservations.length >= 10) {
          if(frame) exceptionInspectionTruncated=true;
          send("Debugger.resume",{},sid).catch(()=>{});continue;
        }
        const location=frame.location;
        const scriptKey=`${sid}:${location.scriptId}`;
        const src=!scriptUrls.has(scriptKey) || overriddenScriptUrls.has(scriptKey) ? null : sourceContext(frame.url || scriptUrls.get(scriptKey),location.lineNumber+1,location.columnNumber+1);
        const target=targets.find(item=>sessions.get(item.id)===sid);
        const item={summary:bounded(description.split("\n")[0]),target_id:target?.id || null,source:src,receiver_fields:[],elapsed_ms:Date.now()-observationStart};
        exceptionObservations.push(item);
        // Never leave untrusted execution paused indefinitely. No getter or
        // extension expression is evaluated while inspecting receiver fields.
        const timer=setTimeout(()=>send("Debugger.resume",{},sid).catch(()=>{}),600);
        const inspect=frame.this?.objectId ? send("Runtime.getProperties",{objectId:frame.this.objectId,ownProperties:true},sid,400) : Promise.resolve({});
        inspect.then(properties=>{
          item.receiver_fields=(properties.privateProperties || []).slice(0,12).map(field=>({name:bounded(field.name,60),
            state:field.value?.subtype==="null" ? "null" : field.value?.type || "unknown"}));
        }).catch(()=>{item.inspection_unavailable=true;}).finally(()=>{clearTimeout(timer);send("Debugger.resume",{},sid).catch(()=>{});});
      } else if (message.method === "Runtime.exceptionThrown") {
        const target = targets.find(item => sessions.get(item.id) === message.sessionId);
        const details=message.params?.exceptionDetails || {};
        const frame=(details.stackTrace?.callFrames || [])[0];
        const scriptKey=frame && `${message.sessionId}:${frame.scriptId}`;
        const source=frame && scriptUrls.has(scriptKey) && !overriddenScriptUrls.has(scriptKey) ? sourceContext(frame.url,frame.lineNumber+1,frame.columnNumber+1) : null;
        if (runtimeErrors.length < 30) runtimeErrors.push({origin:source ? "extension" : "unknown",target_id:target?.id || null,context:bounded(`${target?.type || "unknown"} ${target?.url || ""}`,250),
          message:bounded(details.exception?.description || details.text || "Extension runtime exception"),source,
          elapsed_ms:Date.now()-observationStart});
        else runtimeErrorsTruncated=true;
      } else if(message.method==='Page.lifecycleEvent'){
        if(message.params.name==='load'&&loadedFrames.size<300)loadedFrames.add(`${message.sessionId}:${message.params.frameId}:${message.params.loaderId}`);
      } else if(message.method==='Debugger.breakpointResolved'){
        originalSites?.breakpointResolved(message);
      } else if (message.method === "Debugger.scriptParsed") {
        originalSites?.scriptParsed(message);
        const url = message.params?.url;
        const target = targets.find(item => sessions.get(item.id) === message.sessionId);
        if(url && scriptUrls.size<500) scriptUrls.set(`${message.sessionId}:${message.params.scriptId}`,url);
        if(message.params.hasSourceURL && overriddenScriptUrls.size<500) overriddenScriptUrls.add(`${message.sessionId}:${message.params.scriptId}`);
        if (url?.startsWith("chrome-extension://") && target && parsedScripts.length < 100) {
          parsedScripts.push({ target_id: target.id, target_type: target.type, url: bounded(url, 500), source_url_override:!!message.params.hasSourceURL });
        }
      }
    }
  });
  async function waitForSession(targetId) {
    for (let i = 0; i < 100; i++) {
      if (readySessions.has(targetId)) {
        await readySessions.get(targetId);
        return sessions.get(targetId);
      }
      await delay(30);
    }
    throw new Error("Chrome did not attach to target");
  }
  async function waitForDocumentLoad(session,frame,timeoutMs){
    const deadline=Date.now()+Math.max(0,timeoutMs);const key=`${session}:${frame.id}:${frame.loaderId}`;
    while(Date.now()<deadline){if(loadedFrames.has(key))return true;await delay(20);}
    return loadedFrames.has(key);
  }
  return { send, waitForSession,waitForDocumentLoad };
}

async function main() {
  if (!extensionPath || !extensionPath.startsWith("/input/") && !extensionPath.startsWith("/work/")) {
    throw new Error("Expected isolated extension path");
  }
  if (!expectedId && fs.existsSync(`${extensionPath}/validator-fixture-plan.json`)) {
    const writable="/work/validator-fixture";fs.cpSync(extensionPath,writable,{recursive:true});extensionPath=writable;
  }
  const interfaces = Object.keys(os.networkInterfaces());
  if (interfaces.length !== 1 || interfaces[0] !== "lo") throw new Error("Unexpected network interface");
  if (fs.existsSync("/home") || fs.existsSync("/root")) throw new Error("Host home is visible");
  if (fs.existsSync("/etc/opt/chrome/policies")) throw new Error("Host Chrome installation policy is visible");
  let systemWriteBlocked = false;
  try { fs.writeFileSync("/usr/crx-chrome-write-probe", "test"); }
  catch (error) { systemWriteBlocked = ["EROFS", "EACCES"].includes(error.code); }
  if (!systemWriteBlocked) throw new Error("Read-only system mount allowed a write");
  const probe = await networkProbe();
  if (probe.connected || probe.error !== "ENETUNREACH") throw new Error("Direct socket isolation was not confirmed");
  const extraChecks = await additionalNetworkChecks();
  const manifest = JSON.parse(fs.readFileSync(`${extensionPath}/manifest.json`, "utf8"));
  const frameFixtureEnabled=(manifest.content_scripts||[]).some(script=>script.all_frames===true);
  const initialPlan=securityFollowup ? securityValidators.readPlan(extensionPath,expectedId) : {checks:[]};
  originalSites=callsiteObserver.create(initialPlan,check=>securityValidators.checkedSource(extensionPath,check),expectedId,file=>{
    const sha=initialPlan.script_hashes?.[file];if(typeof sha!=='string'||!/^[0-9a-f]{64}$/.test(sha))throw new Error('Supporting script has no archive-bound hash');
    return securityValidators.checkedSource(extensionPath,{evidence:{file},validation:{analyzed_text_sha256:sha}});
  });
  const server = http.createServer((request, response) => {
    if (request.url === "/favicon.ico") {
      response.writeHead(204, { "cache-control": "no-store" });
      response.end();
      return;
    }
    const address=new URL(request.url,'http://127.0.0.1');
    const nativeAuth=address.pathname.match(/^\/__crx_native_auth\/([0-9a-f]{32})$/);
    if(nativeAuth){
      const nonce=nativeAuth[1],cancel=address.searchParams.get('cancel')==='1';
      const origin=request.headers.origin||'';
      const headers={'cache-control':'no-store','content-type':'text/plain'};
      if(/^chrome-extension:\/\/[a-p]{32}$/.test(origin)){headers['access-control-allow-origin']=origin;headers['access-control-allow-credentials']='true';}
      const expected='Basic '+Buffer.from('crx_'+nonce+':crx_local_only').toString('base64');
      if(!cancel&&request.headers.authorization===expected){response.writeHead(200,headers);response.end('crx_local_auth_ok:'+nonce);}
      else{headers['www-authenticate']='Basic realm="crx_local_'+nonce+(cancel?'_cancel':'')+'"';response.writeHead(401,headers);response.end('Local synthetic authentication control');}
      return;
    }
    const marker=address.searchParams.get('marker');
    const child=address.pathname==='/caller-child';
    const childFrame=frameFixtureEnabled&&!child?`<iframe title="Local test frame" width="640" height="360" src="/caller-child${marker&&/^crx_caller_[0-9a-f]{32}$/.test(marker)?'?marker='+marker:''}"></iframe>`:'';
    if(marker && /^crx_caller_[0-9a-f]{32}$/.test(marker)){
      servedCallerMarkers.add(marker);response.writeHead(200,{'content-type':'text/html','cache-control':'no-store'});
      response.end(`<!doctype html><title>${marker}</title><p id="sample">${marker}</p><button id="fixture-button">Local action</button><input id="fixture-input" value="${marker}"><noscript><a href="http://127.0.0.1:${server.address().port}/${marker}">${marker}</a></noscript>${childFrame}`);return;
    }
    response.writeHead(200, { "content-type": "text/html", "cache-control": "no-store" });
    response.end('<!doctype html><html><head><title>Offline fixture</title><link rel="icon" href="data:,"></head><body><p id="sample">Local test text</p><button id="fixture-button">Local action</button><input id="fixture-input" aria-label="Local test input">'+childFrame+'</body></html>');
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  const localUrl = `http://127.0.0.1:${server.address().port}/`;
  const chrome = spawn(chromePath, [
    "--headless=new", "--disable-gpu", "--disable-dev-shm-usage", "--no-first-run",
    "--no-default-browser-check", "--disable-background-networking", "--disable-component-update",
    "--disable-sync", "--user-data-dir=/work/profile", "--remote-debugging-pipe",
    "--enable-unsafe-extension-debugging", "--no-proxy-server", "about:blank"
  ], { stdio: ["ignore", "ignore", "pipe", "pipe", "pipe"], env: { HOME: "/work", PATH: "/usr/bin" } });
  let stderr = "";
  chrome.stderr.on("data", chunk => { stderr = (stderr + chunk.toString()).slice(-3000); });
  let stage='browser_start',lastCpuTicks=null,progressMessages=0;
  function setStage(value){
    stage=value;if(progressMessages++>=16)return;
    let tasks=0;try{for(const pid of fs.readdirSync('/proc').filter(name=>/^\d+$/.test(name)).slice(0,256)){try{const found=fs.readFileSync(`/proc/${pid}/status`,'utf8').match(/^Threads:\s+(\d+)/m);if(found)tasks+=Number(found[1]);}catch{}}}catch{}
    process.stderr.write(JSON.stringify({sandbox_stage:stage,elapsed_ms:Date.now()-observationStart,tasks})+'\n');
  }
  setStage(stage);
  const processSampler=setInterval(()=>{
    try{const raw=fs.readFileSync(`/proc/${chrome.pid}/stat`,'utf8');const fields=raw.slice(raw.lastIndexOf(')')+2).split(' ');lastCpuTicks=Number(fields[11])+Number(fields[12]);}catch{}
  },250);
  try {
    const cdp = connection(chrome);
    const version = await cdp.send("Browser.getVersion");
    await cdp.send("Target.setDiscoverTargets", { discover: true });
    await cdp.send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: true, flatten: true,filter:targetSessions.rootFilter });
    // Sample before loading the archive: only the harness-created startup tab
    // can be reused. Avoid keeping an extra blank renderer in the fixed cgroup.
    const startupPage=targetSessions.startupPage((await cdp.send('Target.getTargets')).targetInfos);
    const loadStarted=Date.now();
    setStage('extension_load');
    let installed;
    try{installed=await cdp.send("Extensions.loadUnpacked",{path:extensionPath},undefined,15000);}
    catch(error){
      const space=fs.statfsSync('/work');
      throw new Error(`Extension load failed: ${bounded(error.message,300)}; workspace free ${space.bavail*space.bsize} of ${space.blocks*space.bsize} bytes; Chrome log: ${bounded(stderr,1200)}`);
    }
    const extensionLoad={elapsed_ms:Date.now()-loadStarted,command_limit_ms:15000,run_deadline_changed:false};
    if (!/^[a-p]{32}$/.test(installed.id || "")) throw new Error("Chrome did not return a valid extension ID");
    if (expectedId && installed.id !== expectedId) throw new Error("Chrome assigned an unexpected extension ID");
    const catalog = await cdp.send("Extensions.getExtensions");
    const extension = (catalog.extensions || []).find(item => item.id === installed.id);
    if (!extension?.enabled) throw new Error("Chrome did not enable the unpacked extension");
    stimuli.push({action:"extension install", status:"completed", detail:"Fresh profile; Chrome dispatches unpacked-install lifecycle events."});
    if (stimulusDelay) {await delay(stimulusDelay);stimuli.push({action:"startup observation delay",status:"completed",detail:`${stimulusDelay} ms before local stimuli; network policy unchanged.`});}
    const reuseStartupPage=startupPage&&(await cdp.send('Target.getTargets')).targetInfos.some(target=>target.targetId===startupPage&&target.type==='page'&&target.url==='about:blank');
    const page = reuseStartupPage?{targetId:startupPage}:await cdp.send("Target.createTarget", { url: "about:blank" });
    setStage('private_page_events');
    const pageSession = await cdp.waitForSession(page.targetId);
    await cdp.send("Page.enable", {}, pageSession);
    await cdp.send("Page.navigate", { url: localUrl }, pageSession);
    fixtureUrls.push(localUrl);
    stimuli.push({action:"local page navigation", status:"completed", detail:localUrl,reused_harness_startup_tab:!!reuseStartupPage});
    let marker = null;
    for (let i = 0; i < 35; i++) {
      const observed = await cdp.send("Runtime.evaluate", {
        expression: "document.documentElement?.dataset.offlineChromeFixture || null", returnByValue: true
      }, pageSession);
      marker = observed.result?.value || null;
      if (marker) break;
      await delay(100);
    }
    await delay(1000);
    await cdp.send("Runtime.evaluate", {expression:"(() => { const selection = getSelection(); const range = document.createRange(); range.selectNodeContents(document.querySelector('#sample')); selection.removeAllRanges(); selection.addRange(range); })()"}, pageSession);
    for (const type of ["mousePressed", "mouseReleased"]) {
      await cdp.send("Input.dispatchMouseEvent", {type, x:30, y:25, button:"left", clickCount:2}, pageSession);
    }
    await cdp.send("Input.dispatchKeyEvent", {type:"keyDown", key:"Escape", code:"Escape"}, pageSession);
    await cdp.send("Input.dispatchKeyEvent", {type:"keyUp", key:"Escape", code:"Escape"}, pageSession);
    stimuli.push({action:"local selection, double click and Escape",status:"completed",detail:"Trusted fixture only; no credentials or user browser data."});
    const frameCoverage={requested:frameFixtureEnabled,verified:false,frames:[],error:null};
    if(frameFixtureEnabled){
      try{
        const tree=await cdp.send("Page.getFrameTree",{},pageSession);
        for(const child of tree.frameTree?.childFrames || []){
          const frame=child.frame;
          const address=new URL(frame.url);
          if(address.origin!==new URL(localUrl).origin || address.pathname!=="/caller-child")continue;
          frameCoverage.frames.push({id:frame.id,url:frame.url,loaded:await cdp.waitForDocumentLoad(pageSession,frame,100)});
        }
        frameCoverage.verified=frameCoverage.frames.some(frame=>frame.loaded);
      }catch(error){frameCoverage.error=bounded(error.message);}
    }
    const secondUrl = `${localUrl}review?offline=1`;
    await cdp.send("Page.navigate", {url:secondUrl}, pageSession);
    fixtureUrls.push(secondUrl);
    await delay(400);
    stimuli.push({action:"second local navigation",status:"completed",detail:secondUrl});
    const ordinaryExtensionPages=[];
    setStage('packaged_pages');
    const callerPlan=securityFollowup ? securityValidators.readPlan(extensionPath,expectedId):null;
    const pages = [
      ["packaged popup", manifest.action?.default_popup || manifest.browser_action?.default_popup || manifest.page_action?.default_popup],
      ["packaged options", manifest.options_ui?.page || manifest.options_page]
    ];
    const resourceProbePages=securityFollowup ? securityValidators.callerResourcePages(extensionPath,manifest,callerPlan):[];
    const sourcePageCoverage=securityFollowup ? securityValidators.callerExtensionPages(extensionPath,callerPlan,[...pages.map(([,path])=>path).filter(Boolean),...resourceProbePages]):null;
    for(const path of sourcePageCoverage?.pages||[]){
      if(!pages.some(([,existing])=>existing===path))pages.push(['source-linked packaged page',path]);
    }
    for (const [action, path] of pages) {
      if (!path) { stimuli.push({action,status:"skipped",detail:"Not declared in manifest"}); continue; }
      if (typeof path !== "string" || path.length > 256 || !/^[A-Za-z0-9_./-]+$/.test(path) || path.startsWith("/") || path.split("/").includes("..")) {
        stimuli.push({action,status:"skipped",detail:"Unsupported packaged page path"}); continue;
      }
      try {
        const page = await cdp.send("Target.createTarget", {url:"about:blank"});
        const session = await cdp.waitForSession(page.targetId);
        await cdp.send("Page.enable", {}, session);
        const result = await cdp.send("Page.navigate", {url:`chrome-extension://${installed.id}/${path}`}, session);
        await delay(400);
        if(!result.errorText)ordinaryExtensionPages.push({session,target_id:page.targetId,path,url:`chrome-extension://${installed.id}/${path}`});
        stimuli.push({action,status:result.errorText ? "failed" : "completed",detail:result.errorText || `${path} (opened as an extension tab)`});
      } catch (error) { stimuli.push({action,status:"failed",detail:bounded(error.message)}); }
    }
    await delay(600);
    const extensionWorkerIds = new Set(targets.filter(item =>
      item.type === "service_worker" && item.url.startsWith(`chrome-extension://${installed.id}/`) && !validationTargets.has(item.target_id))
      .map(item => item.id));
    const contextHealth = [];
    for (const target of targets.filter(item => extensionWorkerIds.has(item.id)).slice(0,10)) {
      try {
        await cdp.send("Runtime.evaluate", {expression:"true",returnByValue:true}, sessions.get(target.id), 750);
        contextHealth.push({context:target.type,url:target.url,status:"responsive"});
      } catch {
        let terminated = false;
        try { await cdp.send("Runtime.terminateExecution",{},sessions.get(target.id),1000); terminated = true; } catch { /* Chrome is killed at run end */ }
        contextHealth.push({context:target.type,url:target.url,status:"unresponsive",execution_terminated:terminated});
      }
    }
    const baselineRequests = requests.length;
    const baselineErrors = runtimeErrors.length;
    const baselineExceptions = exceptionObservations.length;
    setStage('ordinary_caller_probes');
    const callerTrustProbes=securityFollowup ? await callerProbes.run(cdp,{observer:originalSites,plan:callerPlan,pageSession,fixtureUrl:localUrl,extensionId:installed.id,extensionPages:ordinaryExtensionPages,resourcePages:resourceProbePages,servedMarker:marker=>servedCallerMarkers.has(marker)}) : null;
    if(callerTrustProbes){
      callerTrustProbes.packaged_source_pages=sourcePageCoverage;
      callerTrustProbes.runtime_errors=runtimeErrors.slice(baselineErrors).slice(0,12).map(error=>({origin:error.origin,context:error.context,message:bounded(error.message,500),elapsed_ms:error.elapsed_ms,source:error.source?{file:error.source.file,line:error.source.line,column:error.source.column,sha256:error.source.sha256}:null}));
      callerTrustProbes.runtime_errors_truncated=runtimeErrors.length-baselineErrors>12;
    }
    originalSites.setPhase('validation');
    setStage('security_validators');
    await originalSites.stopRoutes(cdp.send);
    const securityValidation = securityFollowup ? await securityValidators.run(cdp,{extensionPath,id:installed.id,expectedId,manifest,parsedScripts,validationTargets,fixtureUrl:localUrl,originalSites,originalPages:ordinaryExtensionPages,progress:check=>setStage('check:'+check.rule_id+':'+check.evidence.file.slice(0,80))})
      : {model_version:'security-validators-v1',checks:[],controls:{},instrumentation:[],scope:'Runtime error comparison only; security follow-up ran in the primary profile.'};
    securityValidation.original_sites=originalSites.finish();
    // Keep the source-bound site proof once in the runner payload. The host
    // resolves this keyed reference only after checking identity and containment.
    for(const check of securityValidation.checks || []){
      if(check.original_site){
        check.original_site_ref={model_version:'original-site-reference-v1',check_key:check.original_site.check_key,source_sha256:check.original_site.source_sha256};
        delete check.original_site;
      }
    }
    securityValidation.caller_probes=callerTrustProbes;
    runtimeErrors.splice(baselineErrors); exceptionObservations.splice(baselineExceptions);
    securityValidation.request_events = requests.slice(baselineRequests).map(({method,url,status,error,target_id})=>({method,url,status,error,target_id}));
    const observed = requests.slice(0,baselineRequests).filter(item => item.target_type === "page" || extensionWorkerIds.has(item.target_id));
    const extensionScripts = parsedScripts.filter(item =>
      item.url.startsWith(`chrome-extension://${installed.id}/`) && !validationTargets.has(item.target_id))
      .map(({ target_id: _targetId, ...item }) => item);
    const outbound = observed.filter(item => /^https?:\/\//.test(item.url) &&
      !item.url.startsWith(localUrl) && item.status !== null);
    if (outbound.length || externalResponseSeen) throw new Error("Chrome reported an external HTTP response in offline namespace");
    const declared = [];
    if (manifest.background?.service_worker) declared.push({kind:manifest.background.type === "module" ? "module service worker" : "service worker",path:manifest.background.service_worker});
    for (const path of manifest.background?.scripts || []) declared.push({kind:"background script",path});
    for (const entry of manifest.content_scripts || []) for (const path of entry.js || []) declared.push({kind:"content script",path});
    const coverage = declared.slice(0,100).map(item => ({...item,
      status:extensionScripts.some(script => script.url === `chrome-extension://${installed.id}/${item.path}`) ? "parsed" : "not observed",
      detail:"Parsed means Chrome compiled the script; it does not establish execution of every branch."}));
    const sandboxPage = await cdp.send("Target.createTarget", { url: "about:blank" });
    const sandboxSession = await cdp.waitForSession(sandboxPage.targetId);
    await cdp.send("Page.enable", {}, sandboxSession);
    await cdp.send("Page.navigate", { url: "chrome://sandbox" }, sandboxSession);
    let sandboxText = "";
    for (let i = 0; i < 12; i++) {
      const pageText = await cdp.send("Runtime.evaluate", {
        expression: "document.body?.innerText || ''", returnByValue: true
      }, sandboxSession);
      sandboxText = bounded(pageText.result?.value, 2000);
      if (sandboxText.includes("Seccomp-BPF")) break;
      await delay(100);
    }
    const finalSpace=fs.statfsSync('/work');
    process.stdout.write(JSON.stringify({
      schema_version: 1, mode: "offline_real_chrome", browser_version: version.product, extension_load:extensionLoad, workspace:{total_bytes:finalSpace.blocks*finalSpace.bsize,free_bytes:finalSpace.bavail*finalSpace.bsize},
      extension_id_in_sandbox: installed.id, extension_name: extension.name,
      fixture_url: localUrl,
      fixture_urls: fixtureUrls, stimuli, entry_point_coverage:coverage, content_frame_coverage:frameCoverage,
      runtime_errors:runtimeErrors,
      runtime_errors_truncated:runtimeErrorsTruncated,
      exception_observations:exceptionObservations,
      exception_inspection_truncated:exceptionInspectionTruncated,
      stimulus_delay_ms:stimulusDelay,
      security_followup_performed:securityFollowup,
      context_health:contextHealth,
      execution_status:contextHealth.some(item => item.status === "unresponsive") ? "partial: unresponsive context" : "bounded observation completed",
      targets:targets.filter(item=>!validationTargets.has(item.id)),
      security_validation:securityValidation,
      extension_id_matches_source: expectedId ? installed.id === expectedId : null,
      manifest_key_injected: fs.existsSync("/work/manifest-key-injected"),
      extension_enabled: extension.enabled, content_fixture_marker: marker,
      network_interfaces: interfaces, network_probe: probe, host_home_visible: false,
      host_chrome_policy_visible: false,
      network_checks: extraChecks,
      system_write_blocked: systemWriteBlocked,
      extension_service_workers: targets.filter(item => extensionWorkerIds.has(item.id)).length,
      extension_scripts_parsed: extensionScripts,
      chrome_sandbox_status: sandboxText,
      requests: observed,
      requests_truncated: requestsTruncated,
      limitations: ["Only isolated local pages, local selection/click/key events and declared popup/options pages were exercised. Site-specific content scripts may not run.",
        "Popup and options pages are opened as extension tabs; login, toolbar action handlers, startup after browser restart and authenticated flows are not exercised.",
        "A parsed script is coverage evidence, not proof of every function or branch executing.",
        "Bounded debugger inspection of uncaught exceptions can affect timing. Source excerpts and receiver field types are captured locally; object values and getters are not evaluated.",
        "Unresponsive worker contexts are given a 750 ms health-check deadline and may have execution terminated; the report records this intervention.",
        "Chrome DevTools events may miss requests before target attachment.",
        "Only uncaught exception events and monitoring errors are recorded; Chrome-internally handled listener failures may not appear.",
        "The namespace blocks outbound traffic; recorded requests do not imply successful connections."]
    }) + "\n");
  } catch (error) {
    process.stderr.write(`Offline Chrome driver failed at ${stage} (browser CPU ticks ${lastCpuTicks ?? 'unavailable'}): ${bounded(error?.message || error)}\n${stderr.slice(-600)}\n`);
    process.exitCode = 1;
  } finally {
    originalSites?.stop();
    clearInterval(processSampler);
    chrome.kill("SIGKILL");
    server.close();
  }
}

main().catch(error => { process.stderr.write(`${bounded(error?.message || error)}\n`); process.exitCode = 1; });
