const output = document.querySelector("#report");
const localPreview = location.protocol === "file:" ||
  (location.protocol === "http:" && ["127.0.0.1", "localhost"].includes(location.hostname));
const previewReport = localPreview ? window.__CRX_LOCAL_PREVIEW_REPORT : null;
const id = new URLSearchParams(location.search).get("id") ||
  (previewReport ? window.__CRX_LOCAL_PREVIEW_ID : null);
let expandTechnical = false;
let dateFormat = "local";
let reportMode = "standard";
const canonicalReports = new WeakMap();
async function expandSourceEvidence(result) {
  const analysis=result?.analysis;
  const observations=analysis?.code_observations;
  if(!Array.isArray(observations))return;
  const pool=analysis.source_evidence_pool ?? {};
  if(!pool || typeof pool!=="object" || Array.isArray(pool))throw new Error("Malformed source evidence pool.");
  let remaining=200000;
  let bytesRemaining=8*1024*1024;
  const encoder=new TextEncoder();
  const hashes=new Map();
  const isReference=value=>value && typeof value==="object" && value.model_version==="source-evidence-ref-v1";
  function orderedKeys(value){
    const encoded=Object.keys(value).map(key=>({key,bytes:encoder.encode(key)}));
    encoded.sort((a,b)=>{for(let i=0;i<Math.min(a.bytes.length,b.bytes.length);i++){if(a.bytes[i]!==b.bytes[i])return a.bytes[i]-b.bytes[i];}return a.bytes.length-b.bytes.length;});
    return encoded.map(item=>item.key);
  }
  function canonical(value,depth=0,budget={remaining:200000}){
    if(depth>64 || --budget.remaining<0)throw new Error("Source evidence exceeds its nesting or work limit.");
    if(Array.isArray(value))return "["+value.map(item=>canonical(item,depth+1,budget)).join(",")+"]";
    if(value && typeof value==="object")return "{"+orderedKeys(value).map(key=>JSON.stringify(key)+":"+canonical(value[key],depth+1,budget)).join(",")+"}";
    if(typeof value==="number"&&!Number.isSafeInteger(value))throw new Error("Unsupported number in source evidence fragment.");
    return JSON.stringify(value);
  }
  async function restore(value,depth,active){
    if(depth>64 || --remaining<0)throw new Error("Source evidence exceeds its nesting or work limit.");
    bytesRemaining-=typeof value==="string" ? encoder.encode(value).length : value&&typeof value==="object"&&!Array.isArray(value) ? Object.keys(value).reduce((sum,key)=>sum+encoder.encode(key).length,0) : 1;
    if(bytesRemaining<0)throw new Error("Source evidence exceeds its byte limit.");
    if(isReference(value)){
      const key=value.sha256;
      if(Object.keys(value).length!==2 || typeof key!=="string" || !/^[0-9a-f]{64}$/.test(key))throw new Error("Malformed source evidence reference.");
      if(active.has(key))throw new Error("Cyclic source evidence reference.");
      if(!Object.hasOwn(pool,key))throw new Error("Missing source evidence fragment.");
      if(!hashes.has(key))hashes.set(key,(async()=>{
        let fragment=pool[key];
        if(fragment?.model_version==="source-evidence-gzip-v1"){
          if(Object.keys(fragment).length!==3||!Number.isSafeInteger(fragment.uncompressed_bytes)||fragment.uncompressed_bytes<0||fragment.uncompressed_bytes>850000||typeof fragment.data!=="string"||fragment.data.length>1700000)throw new Error("Malformed compressed source evidence.");
          let binary;try{binary=atob(fragment.data);if(btoa(binary)!==fragment.data)throw new Error();}catch{throw new Error("Invalid compressed source evidence encoding.");}
          const compressed=Uint8Array.from(binary,char=>char.charCodeAt(0));
          const reader=new Blob([compressed]).stream().pipeThrough(new DecompressionStream("gzip")).getReader();
          const chunks=[];let length=0;
          try{while(true){const item=await reader.read();if(item.done)break;length+=item.value.length;if(length>fragment.uncompressed_bytes){await reader.cancel();throw new Error("Compressed source evidence length exceeds limit.");}chunks.push(item.value);}}catch{throw new Error("Invalid compressed source evidence stream.");}
          if(length!==fragment.uncompressed_bytes)throw new Error("Compressed source evidence length mismatch.");
          const raw=new Uint8Array(length);let offset=0;for(const chunk of chunks){raw.set(chunk,offset);offset+=chunk.length;}
          let source;try{source=new TextDecoder("utf-8",{fatal:true}).decode(raw);fragment=JSON.parse(source);}catch{throw new Error("Invalid compressed source evidence JSON.");}
          if(canonical(fragment)!==source)throw new Error("Noncanonical compressed source evidence.");
        }
        const digest=await crypto.subtle.digest("SHA-256",encoder.encode(canonical(fragment)));
        const actual=Array.from(new Uint8Array(digest),byte=>byte.toString(16).padStart(2,"0")).join("");
        if(actual!==key)throw new Error("Changed source evidence fragment.");
        return fragment;
      })());
      const fragment=await hashes.get(key);
      const next=new Set(active);next.add(key);return restore(fragment,depth+1,next);
    }
    if(Array.isArray(value)){const entries=[];for(const item of value)entries.push(await restore(item,depth+1,active));return entries;}
    if(value && typeof value==="object"){const entries=[];for(const [key,item] of Object.entries(value))entries.push([key,await restore(item,depth+1,active)]);return Object.fromEntries(entries);}
    return value;
  }
  const replacements=[];
  for(const observation of observations){
    const caller=observation.validation?.caller_trust;
    if(caller && Object.hasOwn(caller,"routes"))replacements.push([caller,'routes',await restore(caller.routes,0,new Set())]);
  }
  for(const file of analysis.owasp_data_flow||[])if(Object.hasOwn(file,'inputs'))replacements.push([file,'inputs',await restore(file.inputs,0,new Set())]);
  for(const [key,value]of Object.entries(analysis.reference_audits||{}))replacements.push([analysis.reference_audits,key,await restore(value,0,new Set())]);
  for(const [object,key,value]of replacements)Object.defineProperty(object,key,{value,writable:true,configurable:true,enumerable:true});
  delete analysis.source_evidence_pool;
}

function originalSiteFor(item,result){
  const runtime=item.validation?.runtime_test;
  if(runtime?.original_site)return runtime.original_site;
  const ref=runtime?.original_site_ref;if(ref?.model_version!=="original-site-reference-v1"||ref.check_key!==runtime.check_key||ref.source_sha256!==runtime.source_sha256||ref.source_sha256!==item.validation?.analyzed_text_sha256)return null;
  const matches=(result?.chrome_probe?.security_validation?.original_sites?.checks || []).filter(site=>site.check_key===ref.check_key&&site.source_sha256===ref.source_sha256);
  return matches.length===1 ? matches[0] : null;
}

function reportElement(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text != null) element.textContent = text;
  return element;
}

function displayDate(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "Unknown" :
    (dateFormat === "utc" ? date.toISOString() : date.toLocaleString());
}

function addFields(parent, fields) {
  const dl = document.createElement("dl");
  dl.className = "facts-grid";
  for (const [label, value] of fields) {
    const dt = document.createElement("dt");
    const dd = document.createElement("dd");
    dt.textContent = label;
    dd.textContent = String(value ?? "Unknown");
    dl.append(dt, dd);
  }
  parent.append(dl);
}

function addTable(parent, headers, rows) {
  if (!rows.length) {
    const empty = document.createElement("p");
    empty.textContent = "None found.";
    parent.append(empty);
    return null;
  }
  const table = document.createElement("table");
  table.className = "evidence-table";
  const head = document.createElement("thead");
  const headerRow = document.createElement("tr");
  for (const header of headers) {
    const cell = document.createElement("th");
    cell.scope = "col";
    cell.textContent = header;
    headerRow.append(cell);
  }
  head.append(headerRow);
  table.append(head);
  const body = document.createElement("tbody");
  for (const row of rows) {
    const tr = document.createElement("tr");
    for (const [index, value] of row.entries()) {
      const cell = document.createElement("td");
      cell.dataset.label = headers[index] || "Detail";
      const body = document.createElement("span");
      body.className = "evidence-cell-body";
      const styleText = (element, text) => {
        const technical = /(?:[a-z-]+:\/\/|\bnet::|\.(?:m?js|json|wasm|html)(?::\d+|$)|^[0-9a-f]{32,}$)/i.test(text);
        if (technical) element.classList.add("evidence-technical");
        else if (text.length <= 24 && !text.includes("\n")) element.classList.add("evidence-compact");
      };
      if (value && typeof value === "object" && "primary" in value) {
        for (const [key, className] of [
          ["primary", "evidence-cell-primary"],
          ["secondary", "evidence-cell-secondary"],
          ["tertiary", "evidence-cell-tertiary"]
        ]) {
          if (value[key] == null || value[key] === "") continue;
          const line = document.createElement("span");
          line.className = className;
          line.textContent = String(value[key]);
          styleText(line, line.textContent);
          if (value.preformatted && key === "secondary") line.classList.add("evidence-stack");
          body.append(line);
        }
      } else {
        body.textContent = String(value ?? "—");
        styleText(body, body.textContent);
      }
      cell.append(body);
      tr.append(cell);
    }
    body.append(tr);
  }
  table.append(body);
  const scroller = document.createElement("div");
  scroller.className = "table-scroll";
  scroller.append(table);
  parent.append(scroller);
  return table;
}

function details(parent, title) {
  const section = document.createElement("details");
  section.className = "evidence-section";
  section.open = expandTechnical;
  const summary = document.createElement("summary");
  summary.textContent = title;
  section.append(summary);
  parent.append(section);
  return section;
}

function renderWhenOpen(section, render) {
  let rendered = false;
  const ensure = () => {
    if (section.open && !rendered) {
      rendered = true;
      render();
    }
  };
  section.addEventListener("toggle", ensure);
  ensure();
}

function metric(parent, label, value, target) {
  const card = document.createElement(target ? "a" : "div");
  card.className = "metric";
  if (target) card.href = target;
  const number = document.createElement("strong");
  number.textContent = String(value);
  const caption = document.createElement("span");
  caption.textContent = label;
  card.append(number, caption);
  parent.append(card);
}

function place(evidence) {
  return evidence ? `${evidence.file}:${evidence.line}:${evidence.column}` : "Unknown";
}

function groupSecurityFindings(findings) {
  const ordered = [...findings].sort((a, b) =>
    Number(b.priority === "high") - Number(a.priority === "high") ||
    a.title.localeCompare(b.title) || place(a.evidence).localeCompare(place(b.evidence)));
  const groups = [];
  const groupByKey = new Map();
  for (const finding of ordered) {
    const key = [finding.rule_id || finding.title, finding.title, finding.priority,
      finding.category, finding.why_review, finding.what_to_verify, finding.reference_url].join("\u0000");
    let group = groupByKey.get(key);
    if (!group) {
      group = { lead: finding, findings: [] };
      groupByKey.set(key, group);
      groups.push(group);
    }
    group.findings.push(finding);
  }
  return groups;
}

function urlStructure(finding) {
  let parsed;
  try { parsed = new URL(finding.url); } catch { /* Older reports may contain partial URLs. */ }
  return {
    scheme: finding.scheme || parsed?.protocol.replace(/:$/, "") || "unknown",
    path: finding.path || parsed?.pathname || "unknown",
    queryKeys: finding.query_keys || [...new Set(parsed?.searchParams.keys() || [])]
  };
}

function verifiedExternalRequests(report, acquisition) {
  const probe = report.result.chrome_probe;
  if (!probe || probe.archive_sha256 !== acquisition.sha256 ||
      probe.source_extension_id !== report.item.id ||
      probe.extension_id_in_sandbox !== report.item.id ||
      probe.extension_id_matches_source !== true ||
      probe.signature_verified !== true || probe.webstore_proof_verified !== true ||
      !Array.isArray(probe.requests)) return [];
  return probe.requests.filter(item => {
    try {
      const parsed = new URL(item.url);
      return ["http:", "https:", "ws:", "wss:"].includes(parsed.protocol) &&
        !["127.0.0.1", "[::1]", "localhost"].includes(parsed.hostname);
    } catch { return false; }
  });
}

function downloadReport(report) {
  report=canonicalReports.get(report) || report;
  const blob = new Blob([JSON.stringify(report, null, 2) + "\n"], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `crx-report-${id}.json`;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function addScoreRefresh(parent) {
  if(previewReport||localPreview||!id)return;
  const button=reportElement("button","secondary refresh-score","Update score from saved tests");button.type="button";
  const status=reportElement("span","muted score-refresh-status","No download or new tests. Keeps the original report.");status.setAttribute("role","status");
  button.addEventListener("click",async()=>{
    button.disabled=true;status.textContent="Updating the score from local evidence…";
    try{
      const saved=await hostMessage("reassess_report",{data:{id,report_id:crypto.randomUUID()}});
      status.dataset.reportId=saved.id;
      await chrome.tabs.create({url:`report.html?id=${encodeURIComponent(saved.id)}&view=advanced#security-guidance`});
      status.textContent="Updated report saved and opened in a new tab. Original kept.";
    }catch(error){status.textContent=error.message;}
    finally{button.disabled=false;}
  });
  parent.append(button,status);
}

function renderOfflineProbe(report, acquisition) {
  const probe = report.result.dynamic_probe;
  if (!probe) return null;
  const section = details(output, `JavaScript test (${probe.attempts?.length || 0} API calls)`);
  section.id = "report-offline-probe";
  section.open = expandTechnical;
  const matchingArchive = probe.archive_sha256 === acquisition.sha256 &&
    probe.extension_id === report.item.id && probe.signature_verified === true &&
    probe.webstore_proof_verified === true;
  if (!matchingArchive) {
    const warning = document.createElement("p");
    warning.className = "probe-warning";
    warning.textContent = "The test used a different archive. Results are hidden.";
    section.append(warning);
    return section;
  }
  const intro = document.createElement("p");
  intro.className = "probe-intro";
  intro.textContent = "Selected scripts ran with simulated browser APIs. Network access was blocked.";
  section.append(intro);
  addFields(section, [
    ["Archive downloaded", probe.captured_at_ms ? displayDate(probe.captured_at_ms) : "Unknown"],
    ["Test started", displayDate(probe.analysis_started_at_ms)],
    ["Test completed", displayDate(probe.analysis_completed_at_ms)],
    ["Archive SHA-256", probe.archive_sha256],
    ["Selected scripts", `${probe.scripts_selected?.length || 0}`],
    ["Scripts executed", `${probe.scripts_executed?.length || 0}`],
    ["Network namespace", (probe.network_interfaces || []).join(", ") || "Unknown"],
    ["Direct socket check", probe.network_probe?.connected === false
      ? `Blocked (${probe.network_probe.error || "unknown error"})` : "Not confirmed"],
    ["Host home", probe.host_home_visible === false ? "Not visible" : "Not confirmed"],
    ["System write", probe.system_write_blocked === true ? "Blocked" : "Not confirmed"]
  ]);
  renderWhenOpen(section, () => {
    const scripts = [...new Set([...(probe.scripts_selected || []), ...(probe.scripts_executed || [])])];
    const executed = new Set(probe.scripts_executed || []);
    addTable(section, ["Selected entry script", "Execution"],
      scripts.map(script => [script, executed.has(script) ? "Ran" : "Did not complete"]));
    const heading = document.createElement("h3");
    heading.textContent = "Recorded API calls";
    section.append(heading);
    addTable(section, ["Script", "API and method", "Target", "Request shape"],
      (probe.attempts || []).map(attempt => [
        attempt.script,
        `${attempt.api} · ${attempt.method || "unresolved"}`,
        attempt.url && attempt.url !== "unresolved" ? attempt.url : "No URL established",
        `Headers: ${(attempt.header_names || []).join(", ") || "none"}; body: ${attempt.body_bytes ?? 0} bytes`
      ]));
    if (probe.attempts_truncated) section.append("API attempt list was truncated. ");
    if (probe.errors?.length) {
      const errorHeading = document.createElement("h3");
      errorHeading.textContent = "Execution errors";
      section.append(errorHeading);
      addTable(section, ["Script", "Error"], probe.errors.map(item => [item.script, item.message]));
    }
    if (probe.errors_truncated) section.append("Execution error list was truncated. ");
    const limits = document.createElement("p");
    limits.className = "muted";
    limits.textContent = (probe.limitations || []).join(" ");
    section.append(limits);
  });
  return section;
}

function renderRuntimeErrorReview(parent, review) {
  if (!review || review.schema_version !== 1) return;
  const panel = document.createElement("section");
  panel.className = "runtime-review";
  panel.id = "runtime-error-review";
  const heading = document.createElement("h3"); heading.textContent = "Runtime error analysis";
  const summary = document.createElement("p"); summary.textContent = review.summary || "";
  const provenance = document.createElement("p"); provenance.className = "muted";
  provenance.textContent = `${review.mode === "automatic" ? `Automatic · ${review.model_version}` : "Follow-up review"} · ${displayDate(review.reviewed_at_ms)}`;
  panel.append(heading, summary, provenance);
  for (const finding of review.findings || []) {
    const title = document.createElement("h4"); title.textContent = finding.title;
    const explanation = document.createElement("p"); explanation.textContent = review.model_version === "runtime-attribution-v2" ? finding.explanation : "An error was recorded, but this older report does not establish what caused it.";
    const evidence = document.createElement("code"); evidence.textContent = finding.evidence;
    panel.append(title);
    if (finding.classification && review.model_version === "runtime-attribution-v2") {
      const context = document.createElement("p"); context.className = "muted";
      context.textContent = `${finding.classification} · Origin: ${finding.origin} (${finding.origin_confidence || finding.confidence}) · Trigger: ${finding.trigger} (${finding.trigger_confidence || finding.confidence}) · ${finding.occurrences} events`;
      panel.append(context);
    }
    panel.append(explanation, evidence);
    if (finding.source?.excerpt) {
      const source = document.createElement("details");
      const summary = document.createElement("summary"); summary.textContent = "Source code";
      const code = document.createElement("pre"); code.textContent = finding.source.excerpt;
      const hash = document.createElement("p"); hash.className="muted mono";
      hash.textContent = `File SHA-256: ${finding.source.sha256 || "Not captured"}. Excerpt starts at column ${finding.source.excerpt_start_column || "unknown"}.`;
      source.append(summary,code,hash);panel.append(source);
    }
  }
  if (review.experiment_summary) {
    const heading = document.createElement("h4"); heading.textContent = "Offline comparison";
    const explanation = document.createElement("p"); explanation.textContent = review.experiment_summary;
    panel.append(heading, explanation);
  }
  if (review.limitations) {
    const method = document.createElement("details");
    const label = document.createElement("summary"); label.textContent = "Method and limits";
    const limits = document.createElement("p"); limits.className = "muted"; limits.textContent = review.limitations;
    method.append(label, limits);
    panel.append(method);
  }
  parent.append(panel);
}

function guidanceLink(source, label) {
  try {
    const url = new URL(source?.url);
    if (url.protocol !== "https:" || url.username || url.password ||
        !["cheatsheetseries.owasp.org","developer.chrome.com","extensionworkshop.com","cwe.mitre.org"].includes(url.hostname)) return null;
    const link=reportElement("a","guidance-reference",label||source.title);
    link.href=url.href;link.target="_blank";link.rel="noopener noreferrer";
    return link;
  } catch { return null; }
}

function matchedGuidanceControls(guidance) {
  const positive=value=>Number.isSafeInteger(value)&&value>0;
  return (guidance?.controls||[]).filter(control=>positive(control.checks?.matched)||
    positive(control.checks?.confirmed_findings)||positive(control.local_scan?.matched_paths));
}

function renderSecurityGuidance(parent, guidance, report) {
  if(!["extension-guidance-catalog-v1","extension-guidance-catalog-v2"].includes(guidance?.model_version)||!Array.isArray(guidance.controls))return;
  const section=reportElement("details","security-guidance");section.id="security-guidance";
  const matchedControls=matchedGuidanceControls(guidance);
  section.append(reportElement("summary","",`Security guidance · ${matchedControls.length} matching topics`));
  renderWhenOpen(section,()=>{
    const recordedRules=new Set((report?.result?.analysis?.code_observations||[]).map(o=>o.rule_id));
    section.append(reportElement("p","","OWASP, Chrome and Mozilla references for detected patterns. Open a check to see its tests."));
    section.append(reportElement("p","muted",`${guidance.weight_policy} Reference review: ${guidance.reviewed_on}. Analysis uses the bundled catalog; reference links open only when clicked.`));
    if(guidance.scan_limited)section.append(reportElement("p","validation-unavailable","This capture has shortened inventories or results. See Analysis limits for coverage."));
    const filter=reportElement("div","guidance-filter");
    const label=reportElement("label","","Reference");label.htmlFor="guidance-provider";
    const provider=reportElement("select","");provider.id="guidance-provider";
    for(const name of ["All references","OWASP","Chrome","Mozilla"]){const option=reportElement("option","",name);option.value=name;provider.append(option);}
    const count=reportElement("span","muted");count.setAttribute("aria-live","polite");filter.append(label,provider,count);
    const list=reportElement("div","guidance-controls");
    const status={tested:"Tests completed",partly_tested:"Some checks not tested",unable_to_test:"Not tested",no_matches:"No matching patterns",unresolved_inputs:"Input sources not fully traced",not_recorded:"No test results saved",not_implemented:"Check not available",not_observable:"Cannot check from the archive",inventory_only:"Files listed; behavior not tested"};
    function render(){
      const controls=matchedControls.filter(c=>provider.value==="All references"||c.provider===provider.value);
      count.textContent=`${controls.length} matching topics`;list.replaceChildren();
      if(!controls.length)list.append(reportElement("p","muted","No matching topics recorded for this reference."));
      for(const control of controls){
        const card=reportElement("article","guidance-control");card.dataset.controlId=control.id;
        const heading=reportElement("div","guidance-control-heading");
        heading.append(reportElement("span","guidance-control-id",`${control.provider}${control.provider==="OWASP"?` ${control.section}`:""}`),reportElement("span","guidance-control-status",status[control.status]||"Unknown coverage"));
        card.append(heading,reportElement("h4","",control.title),reportElement("p","",control.scope));
        if(control.local_scan){const scan=control.local_scan;card.append(reportElement("p","guidance-check-counts",`${scan.files_checked} files scanned · ${scan.inputs_checked} operation inputs checked · ${scan.unresolved_inputs} inputs not fully traced${scan.limited?" · some code could not be fully scanned":""}`));}
        if(control.checks?.matched||control.checks?.confirmed_findings){
          const checks=control.checks;card.append(reportElement("p","guidance-check-counts",`${checks.tested} checks completed · ${checks.unable_to_test} not tested · ${checks.confirmed_findings} issues confirmed`));
        }
        const links=reportElement("div","guidance-control-links");
        const reference=guidanceLink(guidance.sources?.[control.source],"Read guidance ↗");if(reference)links.append(reference);
        if(control.checks?.matched)for(const rule of control.rules||[]){
          // Only recorded source checks have a test panel to navigate to.
          if(!recordedRules.has(rule))continue;
          const jump=reportElement("a","",rule.replaceAll("_"," "));jump.href="#report-source-validation";jump.dataset.validationRule=rule;links.append(jump);
        }
        for(const id of control.cwe||[]){const cwe=guidanceLink(guidance.sources?.[`cwe-${id}`],`Related: CWE-${id}`);if(cwe)links.append(cwe);}
        card.append(links);list.append(card);
      }
    }
    provider.addEventListener("change",render);render();section.append(filter,list,reportElement("p","muted",guidance.taxonomy_note));
    const digest=reportElement("p","guidance-digest");digest.append("Bundled catalog SHA-256 · ",reportElement("code","",guidance.catalog_sha256));section.append(digest);
    renderInputTraceAudit(section,report?.result?.analysis);
  });
  parent.append(section);
}
function renderInputTraceAudit(parent,analysis) {
  const files=(analysis?.owasp_data_flow||[]).filter(f=>Array.isArray(f.inputs)&&f.inputs.length);
  if(!files.length)return;
  const rows=files.flatMap(file=>file.inputs.map(input=>({file: file.file,hash:file.source_sha256,...input})));
  const panel=details(parent,`Input trace ledger · ${rows.length} inputs`);panel.classList.add('input-trace-ledger');panel.id='input-trace-ledger';
  renderWhenOpen(panel,()=>{
    panel.append(reportElement('p','muted','Each row identifies an input by source hash and byte range. A completed source trace does not establish execution, consent or caller authorization.'));
    if(files.some(f=>f.input_audit_truncated))panel.append(reportElement('p','validation-unavailable','Some input records exceeded the audit limit. The coverage counts include those unresolved inputs.'));
    const bar=reportElement('div','guidance-filter'),state=reportElement('select'),file=reportElement('select');
    state.setAttribute('aria-label','Input trace status');file.setAttribute('aria-label','Input trace file');
    for(const [value,label]of [['open','Incomplete inputs'],['complete','Completed source traces'],['all','All inputs']]){const option=reportElement('option','',label);option.value=value;state.append(option);}
    for(const name of ['All files',...files.map(f=>f.file)]){const option=reportElement('option','',name);option.value=name;file.append(option);}
    const previous=reportElement('button','','Previous'),next=reportElement('button','','Next'),count=reportElement('span','muted'),table=reportElement('div');
    previous.type=next.type='button';count.setAttribute('aria-live','polite');bar.append(state,file,previous,next,count);panel.append(bar,table);let page=0;
    const display=()=>{
      const selected=rows.filter(row=>(file.value==='All files'||row.file===file.value)&&(state.value==='all'||(row.gaps.length>0)===(state.value==='open')));
      const pages=Math.max(1,Math.ceil(selected.length/25));page=Math.min(page,pages-1);previous.disabled=page===0;next.disabled=page>=pages-1;count.textContent=`${selected.length} inputs · page ${page+1} of ${pages}`;table.replaceChildren();
      addTable(table,['Source / SHA-256','Input / sink bytes','Check','Trace result','Input ownership'],selected.slice(page*25,page*25+25).map(row=>[
        {primary:row.file,secondary:row.hash,tertiary:row.trace_id?`Trace ${row.trace_id}`:''},
        {primary:`${row.input[0]}–${row.input[1]}`,secondary:`Sink ${row.sink[0]}–${row.sink[1]}`},
        {primary:row.rule.replaceAll('_',' '),secondary:row.kind.replaceAll('_',' ')},
        {primary:row.gaps.length?'Incomplete':'Source trace completed',secondary:row.gaps.map(g=>g.replaceAll('_',' ')).join('\n'),tertiary:row.value_model_gaps?.length?`Value replay remains unsupported: ${row.value_model_gaps.join(', ')}`:row.sources.length?`Source kinds: ${row.sources.join(', ')}`:'No supported sensitive source identified',preformatted:true},
        {primary:row.ownership?.source_kinds?.length?row.ownership.source_kinds.join(', '):row.ownership?'No owner established':'Additional walk not needed',secondary:(row.ownership?.open_boundaries||[]).join('\n'),tertiary:row.ownership?`${row.ownership.states_visited||0} states · ${row.ownership.contexts_created||0} call contexts${row.ownership.truncated?' · walk limit reached':''}${row.ownership.evidence_truncated?' · source samples shortened':''}`:'',preformatted:true}
      ]));
    };
    for(const select of [state,file])select.addEventListener('change',()=>{page=0;display();});previous.addEventListener('click',()=>{page--;display();});next.addEventListener('click',()=>{page++;display();});display();
  });
}
// Display labels describe recorded evidence, not a new safety verdict. In particular,
// running an isolated function does not establish who supplies its normal inputs.
function reportCheckStatus(item) {
  const validation = item?.validation || {status:item?.outcome,test_status:item?.test_status,followup:item?.followup};
  const tested = validation.test_status === "tested";
  const callerStatus = validation.caller_validation?.status || item?.caller_input_status || validation.followup?.input_trust;
  const test = !tested ? "No completed test saved" : validation.followup?.original_function_tested
    ? "Completed with sample inputs" : validation.runtime_test ? "Browser test completed" : "Completed";
  if (!tested) return {key:"not-tested",result:"Not tested",test,
    explanation:"This report has no completed test for this check. The result is unknown."};
  if (validation.status === "confirmed") return {key:"confirmed",result:"Issue confirmed",test,
    explanation:"The test reproduced the reported issue. The evidence below shows what happened."};
  if (callerStatus === "unresolved") return {key:"unclear",result:"Result unclear",test,
    explanation:validation.followup?.constructor_blocked_at_original_site
      ? "Chrome blocked the attempted code generation in the sample tests. The scan could not determine who supplies the normal input or whether those callers are allowed to use it."
      : "The test ran, but the scan could not determine who supplies the normal input or whether those callers are allowed to use it."};
  if (validation.status === "resolved_input") return {key:"input-checked",result:"Input checked",test,
    explanation:"The input value was checked. No issue was confirmed by this check."};
  if (validation.data_flow && ["validated_fact","validated_control"].includes(validation.status)) return {
    key:"behavior-tested",result:"Sample input tested",test,
    explanation:"A test value was followed through a model of this code. The extension's normal callers were not run by this test."};
  if (validation.status === "validated_fact") return {key:"setting-checked",result:"Setting checked",test,
    explanation:"The declared setting or access was checked. This does not show whether the extension misuses it."};
  if (validation.status === "validated_control") return {key:"behavior-tested",result:"Behavior tested",test,
    explanation:"The test recorded how this operation behaved. No issue was confirmed by this check."};
  return {key:"unclear",result:"Result unclear",test,
    explanation:"The test completed without a confirmed answer. See the test evidence and remaining gaps below."};
}

function reportInputStatus(caller) {
  const labels = {packaged_literal:"Extension's own text",bounded_input:"Text and numbers only",
    page_controlled:"Web page input confirmed",unresolved:"Unknown"};
  const label = labels[caller?.status] || "Unknown";
  if (caller?.status === "packaged_literal") return {label,explanation:"The checked value comes from text included in the extension."};
  if (caller?.status === "bounded_input") return {label,explanation:"The checked value is limited to the extension's text and numeric formatting. This does not identify every caller."};
  if (caller?.status === "page_controlled") return {label,explanation:"A value from the test web page reached this code. This alone does not confirm a security issue."};
  const path = caller?.path_execution;
  let explanation = "The scan could not determine who can supply this input.";
  if (path?.false_guards > 0 && path.source_site_hits === 0)
    explanation += " A required condition was false in the observed calls, so those calls did not reach the checked operation.";
  else if (path?.startup_source_site_hits > 0 && path.ordinary_source_site_hits === 0)
    explanation += " The operation ran at startup, but the web-page input tests did not reach it.";
  else if (path?.reviewed_function_entries > 0 && path.source_site_hits === 0)
    explanation += " The function ran, but the checked operation was not reached.";
  else if (path?.caller_function_entries > 0 && path.source_site_hits === 0)
    explanation += " An earlier function in the calling path ran, but the checked operation was not reached.";
  else if (path?.callback_setup_entries > 0 && path.source_site_hits === 0)
    explanation += " The callback was set up, but its use was not observed.";
  else if (caller?.runtime_attempts?.extension_ui_marker_observations > 0)
    explanation += " Input from the extension's screen reached the code; control from a web page was not confirmed.";
  else if (path?.source_site_hits > 0)
    explanation += " The operation ran, but its input source was not confirmed.";
  else if (caller?.runtime_attempts?.status === "tested" && caller.runtime_attempts.source_site_hits === 0)
    explanation += " The browser input tests did not reach this operation.";
  return {label,explanation};
}

function reportContributorStatus(item) {
  if (item.confirmed) return "Issue confirmed";
  const checks = Array.isArray(item.checks) ? item.checks : [];
  if (!checks.length) return item.test_status === "tested" ? "Test completed · result unclear"
    : item.test_status === "partly_tested" ? "Some tests could not complete" : "Not tested";
  const states = checks.map(reportCheckStatus);
  const notTested = states.filter(state=>state.key === "not-tested").length;
  if (notTested) return notTested === states.length ? "Not tested"
    : `${states.length-notTested} of ${states.length} checks completed · ${notTested} not tested`;
  const unclear = states.filter(state=>state.key === "unclear").length;
  if (unclear) return `Result unclear · ${unclear} of ${states.length} ${states.length===1 ? "check" : "checks"}`;
  const results = [...new Set(states.map(state=>state.result))];
  return results.length === 1 ? results[0] : "Mixed results · see checks";
}

function renderSecurityAssessment(parent, assessment, report) {
  if (!assessment) assessment = {available:false,reason:"This report has no validated security score."};
  if (!["validated-concerns-v2","validated-concerns-v3","evidence-concerns-v1","extension-guidance-v1","extension-guidance-v2","extension-guidance-v3"].includes(assessment.model_version)) assessment = {available:false,reason:"This older report has no score with recorded test coverage."};
  const panel = reportElement("section", "assessment-panel");
  panel.id = "security-assessment";
  if (!assessment.available || !Number.isInteger(assessment.score) || assessment.score < 0 || assessment.score > 100) {
    panel.classList.add("validation-pending");
    panel.append(reportElement("p", "eyebrow", "Security validation"),
      reportElement("h3", "", "Score unavailable"),
      reportElement("p", "muted", assessment.reason || "Validation is incomplete."));
    const validation = report?.result?.finding_validation;
    if (validation) {
      const counts = reportElement("div", "validation-counts");
      for (const [value,label] of [[validation.confirmed_findings,"Issues confirmed"],[validation.resolved_inputs,"Inputs checked"],[validation.runtime_checks_executed ?? 0,"Browser checks completed"],[validation.unresolved_checks,"Results unclear"]]) {
        const item = reportElement("div"); item.append(reportElement("strong","",value),reportElement("span","",label));counts.append(item);
      }
      panel.append(counts);
    }
    const view = reportElement("a","score-source-jump","View code check results →");view.href="#report-source-validation";panel.append(view);
    parent.append(panel);
    return;
  }
  const score = assessment.score;
  panel.dataset.band = score < 15 ? "low" : score < 35 ? "review" : score < 60 ? "elevated" : "high";
  const instrument = reportElement("div", "score-instrument");
  const heading = reportElement("h3", "score-heading", "Suspicion score");
  const number = reportElement("div", "assessment-score");
  number.append(reportElement("strong", "score-value", score), reportElement("span", "score-maximum", "/ 100"));
  const band = reportElement("p", "score-band", assessment.band);
  instrument.append(heading, number, band);
  instrument.append(reportElement("p", "score-context", "The score includes possible risks as well as confirmed issues. Open a check to see what the tests found."));
  const inputReview=assessment.input_review;
  if(inputReview?.sink_inputs_checked){
    const hasLedger=(report?.result?.analysis?.owasp_data_flow||[]).some(file=>Array.isArray(file.inputs)&&file.inputs.length);
    const trace=reportElement('a','score-source-jump',`${inputReview.completed_source_traces} / ${inputReview.sink_inputs_checked} source inputs traced · ${inputReview.incomplete_source_traces} incomplete`);trace.href=hasLedger?'#input-trace-ledger':'#security-guidance';instrument.append(trace);
  }

  const scale = reportElement("div", "score-scale");
  scale.setAttribute("role", "meter");
  scale.setAttribute("aria-label", "Suspicion score");
  scale.setAttribute("aria-valuemin", "0");
  scale.setAttribute("aria-valuemax", "100");
  scale.setAttribute("aria-valuenow", String(score));
  scale.setAttribute("aria-valuetext", `${score} out of 100. ${assessment.band}`);
  for (let index = 0; index < 100; index++) {
    const tick = reportElement("span", "score-tick");
    tick.setAttribute("aria-hidden", "true");
    tick.dataset.filled = String(index < score);
    tick.dataset.range = index < 15 ? "low" : index < 35 ? "review" : index < 60 ? "elevated" : "high";
    scale.append(tick);
  }
  const axis = reportElement("div", "score-axis");
  for (const value of [0, 15, 35, 60, 100]) {
    const label = reportElement("span", "", value);
    label.style.left = `${value}%`;
    axis.append(label);
  }
  instrument.append(scale, axis);

  const categories = reportElement("div", "score-categories");
  categories.setAttribute("aria-label", "Filter score contributors by category");
  const ledger = reportElement("div", "score-ledger");
  const ledgerHeader = reportElement("div", "score-ledger-heading");
  const title = reportElement("h4", "", "What adds points");
  const reset = reportElement("button", "score-reset", "All categories");
  reset.type = "button";
  reset.hidden = true;
  ledgerHeader.append(title, reset);
  const caption = reportElement("p", "score-ledger-caption");
  caption.setAttribute("aria-live", "polite");
  const list = reportElement("div", "score-contributors");
  const more = reportElement("button", "score-show-all");
  more.type = "button";
  ledger.append(ledgerHeader, caption, list, more);
  let selected = "all";
  let showAll = expandTechnical;
  const buttons = [];
  const contributors = Array.isArray(assessment.contributors) ? [...assessment.contributors].sort((a, b) =>
    Number(b.points) - Number(a.points) || String(a.title).localeCompare(String(b.title))) : [];
  const visibleLimit = 4;
  const breakdown = Array.isArray(assessment.breakdown) ? assessment.breakdown : [];
  const sourceText = evidence => typeof evidence === "string" ? evidence :
    evidence?.file ? place(evidence) : evidence?.url || "Location unavailable";

  for (const category of breakdown) {
    const button = reportElement("button", "score-category");
    button.type = "button";
    button.dataset.category = category.category;
    button.setAttribute("aria-pressed", "false");
    button.setAttribute("aria-label", `${category.label}: ${category.points} of ${category.cap} points`);
    const copy = reportElement("span", "score-category-copy");
    copy.append(reportElement("span", "", category.label),
      reportElement("span", "score-category-points", `${category.points} / ${category.cap}`));
    const track = reportElement("span", "score-category-track");
    const fill = reportElement("span", "");
    const percentage = Number(category.cap) > 0 ? Number(category.points) / Number(category.cap) * 100 : 0;
    fill.style.width = `${Math.max(0, Math.min(100, percentage || 0))}%`;
    track.append(fill);
    button.append(copy, track);
    button.addEventListener("click", () => {
      selected = selected === category.category ? "all" : category.category;
      showAll = false;
      renderContributors();
    });
    categories.append(button);
    buttons.push(button);
  }
  instrument.append(categories);

  function renderContributors() {
    const filtered = contributors.filter(item => selected === "all" || item.category === selected);
    const category = breakdown.find(item => item.category === selected);
    title.textContent = category?.label || "What adds points";
    caption.textContent = `${filtered.length} ${filtered.length === 1 ? "concern" : "concerns"}${category ? ` · ${category.points} points after the category cap` : " · each counted once"}`;
    reset.hidden = selected === "all";
    for (const button of buttons) button.setAttribute("aria-pressed", String(button.dataset.category === selected));
    list.replaceChildren();
    if (!filtered.length) list.append(reportElement("p", "score-empty", "No points in this category."));
    for (const item of (showAll ? filtered : filtered.slice(0, visibleLimit))) {
      const row = reportElement("details", "score-contributor");
      row.open = expandTechnical;
      const summary = reportElement("summary", "");
      const copy = reportElement("span", "score-concern-copy");
      const sources = (item.evidence || []).map(sourceText);
      copy.append(reportElement("span", "score-concern-title", item.title),
        reportElement("span", "score-test-status", reportContributorStatus(item)),
        reportElement("span", "score-concern-source", sources[0] || item.evidence_type));
      summary.append(copy, reportElement("strong", "score-concern-points", `+${item.points}`));
      row.append(summary);
      const detail = reportElement("div", "score-concern-detail");
      detail.append(reportElement("p", "", `${item.confidence}. ${item.reason}`));
      if(Number.isInteger(item.evidence_adjustment)&&item.evidence_adjustment!==0)detail.append(reportElement('p','score-test-status',`Base ${item.base_points} · Test adjustment ${item.evidence_adjustment>0?'+':''}${item.evidence_adjustment} · Current ${item.points} points`));
      if (item.assumption) detail.append(reportElement("p", "score-assumption", `Why it adds points: ${item.assumption}`));
      if(item.guidance_refs?.length&&assessment.guidance){
        const refs=reportElement("div","score-guidance-refs");
        for(const ref of item.guidance_refs){const control=assessment.guidance.controls?.find(c=>c.id===ref);if(!control)continue;
          const link=guidanceLink(assessment.guidance.sources?.[control.source],`${control.provider} · ${control.title}`);if(link)refs.append(link);
        }
        detail.append(refs);
      }
      if (item.checks?.length) detail.append(reportElement("p", "", `${item.tested_checks} checks completed · ${item.unable_to_test_checks} not tested. Open a check to see its result and what remains unknown.`));
      const evidence = reportElement("ul", "score-source-list");
      for (const source of sources) evidence.append(reportElement("li", "mono", source));
      detail.append(evidence);
      const staticFinding = report?.result?.analysis?.security_findings?.find(finding =>
        finding.rule_id === item.rule_id || item.rule_id === "main_world" && finding.rule_id === "manifest_main_world");
      const jump = reportElement("a", "score-source-jump", item.confirmed ? "View confirmed issue ↗" : "View check results ↗");
      jump.href = item.rule_id === "sensitive_capabilities" ? "#report-permissions" :
        item.rule_id === "observed_plaintext_request" ? "#report-real-chrome" :
        item.confirmed ? "#report-security" : "#report-source-validation";
      if (!item.confirmed) jump.dataset.validationRule = item.rule_id;
      if (staticFinding) jump.dataset.reviewQuery = staticFinding.title;
      detail.append(jump);
      row.append(detail);
      list.append(row);
    }
    more.hidden = filtered.length <= visibleLimit;
    more.textContent = showAll ? "Show fewer ↑" : `Show all ${filtered.length} concerns ↓`;
    more.setAttribute("aria-expanded", String(showAll));
  }
  reset.addEventListener("click", () => { selected = "all"; showAll = false; renderContributors(); });
  more.addEventListener("click", () => { showAll = !showAll; renderContributors(); });
  renderContributors();
  panel.append(instrument, ledger);

  const explanation = reportElement("details", "assessment-details");
  explanation.id = "score-method";
  explanation.open = expandTechnical;
  explanation.append(reportElement("summary", "", `Score model · ${assessment.model_version}`));
  renderWhenOpen(explanation, () => {
    explanation.append(reportElement("p", "", assessment.interpretation));
    if (assessment.assessed_at_ms) explanation.append(reportElement("p", "muted", `Scored at ${displayDate(assessment.assessed_at_ms)}.`));
    if (report.assessment_revision?.mode === "saved_evidence_only") explanation.append(reportElement("p", "muted", "Score refreshed from saved evidence. Capture times and Chrome test results are unchanged."));
    addTable(explanation, ["Category", "Points", "Before cap", "Cap"],
      breakdown.map(item => [item.label, item.points, item.raw_points ?? item.points, item.cap]));
    const data = assessment.coverage || {};
    const coverage = reportElement("p", "muted", data.dynamic_observed
      ? "Offline Chrome results are included." : "Static analysis only; runtime checks could not be tested.");
    if (data.static_truncated || data.dynamic_requests_truncated || data.dynamic_errors_truncated)
      coverage.append(" Some results were omitted because of the report size limit.");
    if (data.unresponsive_context) coverage.append(" A browser context stopped responding.");
    explanation.append(coverage);
    const ignored = reportElement("p", "muted", `Not scored: ${(assessment.not_scored || []).join("; ")}.`);
    const limits = reportElement("ul", "score-model-limits");
    for (const limit of assessment.limitations || []) limits.append(reportElement("li", "", limit));
    explanation.append(ignored, limits);
  });
  panel.append(explanation);
  renderSecurityGuidance(panel,assessment.guidance,report);
  const validation = report?.result?.finding_validation;
  if (validation) {
    const counts = reportElement("div", "validation-counts");
    for (const [value,label] of [[validation.tested_checks ?? validation.resolved_inputs,"Checks completed"],
      [validation.unable_to_test_checks ?? 0,"Not tested"],[validation.resolved_inputs,"Inputs checked"],
      [validation.runtime_checks_executed ?? 0,"Browser checks completed"],[validation.confirmed_findings,"Issues confirmed"]]) {
      const item=reportElement("div");item.append(reportElement("strong","",value),reportElement("span","",label));counts.append(item);
    }
    if(validation.original_functions_tested){
      const item=reportElement("div");item.append(reportElement("strong","",validation.original_functions_tested),reportElement("span","","Original functions tested"));counts.append(item);
    }
    panel.append(counts);
  }
  parent.append(panel);
}

function renderRealChrome(report, acquisition) {
  const probe = report.result.chrome_probe;
  if (!probe) return null;
  const requests = probe.requests || [];
  const isLoopback = url => {
    try { return ["127.0.0.1", "[::1]", "localhost"].includes(new URL(url).hostname); }
    catch { return false; }
  };
  const external = requests.filter(item => /^(?:https?|wss?):\/\//.test(item.url) && !isLoopback(item.url));
  // Older saved probes omitted fixture_url. Infer only the runner's root navigation,
  // never classify every loopback request as harness traffic.
  const fixtureUrl = probe.fixture_url || requests.find(item =>
    item.target_type === "page" && item.method === "GET" && item.initiator === "other" &&
    /^http:\/\/127\.0\.0\.1:\d+\/$/.test(item.url))?.url;
  const section = details(output, `Real Chrome behavior (${external.length} external ${external.length === 1 ? "request attempt" : "request attempts"})`);
  section.id = "report-real-chrome";
  section.open = expandTechnical;
  if (probe.archive_sha256 !== acquisition.sha256 ||
      probe.source_extension_id !== report.item.id ||
      probe.extension_id_in_sandbox !== report.item.id ||
      probe.extension_id_matches_source !== true ||
      probe.signature_verified !== true || probe.webstore_proof_verified !== true) {
    const warning = document.createElement("p");
    warning.className = "probe-warning";
    warning.textContent = "The Chrome run used a different archive. Results are hidden.";
    section.append(warning);
    return section;
  }
  const intro = document.createElement("p");
  intro.className = "probe-intro";
  intro.textContent = `Tested in a temporary ${probe.browser_version || "Chrome"} profile. Chrome recorded ${external.length} external ${external.length === 1 ? "request" : "requests"}; all were blocked. Actions and script coverage are listed below.`;
  section.append(intro);
  const sandbox = probe.chrome_sandbox_status || "";
  addFields(section, [
    ["Chrome run started", displayDate(probe.analysis_started_at_ms)],
    ["Chrome run completed", displayDate(probe.analysis_completed_at_ms)],
    ...(probe.execution_status ? [["Browser test status", {
      "bounded observation completed":"Completed for the listed actions",
      "partial: unresponsive context":"Incomplete: part of the browser stopped responding"
    }[probe.execution_status] || probe.execution_status]] : []),
    ["Original extension ID kept", probe.extension_id_matches_source ? "Yes" : "Not confirmed"],
    ["Service workers seen", probe.extension_service_workers ?? "Unknown"],
    ["Network interfaces", (probe.network_interfaces || []).join(", ") || "Unknown"],
    ["Direct socket check", probe.network_probe?.connected === false
      ? `Blocked (${probe.network_probe.error || "unknown error"})` : "Not confirmed"],
    ...(probe.network_checks ? [
      ["UDP literal-IP check", probe.network_checks.udp_literal_ip?.sent === false ? "Blocked" : "Not confirmed"],
      ["External DNS check", probe.network_checks.external_dns?.resolved === false ? "Blocked" : "Not confirmed"]
    ] : []),
    ["Chrome PID and network sandbox", sandbox.includes("PID namespaces\tYes") &&
      sandbox.includes("Network namespaces\tYes") ? "Enabled" : "Not confirmed"],
    ["Chrome Seccomp sandbox", sandbox.includes("Seccomp-BPF sandbox\tYes")
      ? "Enabled" : "Not confirmed"],
    ["Memory cap", probe.memory_cap_bytes ? `${Math.round(probe.memory_cap_bytes / 1024 ** 3)} GiB` : "Unknown"],
    ["CRX SHA-256", probe.archive_sha256],
    ["Sandbox archive copy", probe.temporary_crx_retained === false ? "Discarded" : "Not confirmed"]
  ]);
  renderWhenOpen(section, () => {
    if (probe.context_health?.length) {
      const heading = document.createElement("h3"); heading.textContent = "Worker responsiveness"; section.append(heading);
      addTable(section,["Context","Worker","Outcome"],probe.context_health.map(item => [item.context === "service_worker" ? "Extension worker" : item.context,item.url,
        `${{responsive:"Responding",unresponsive:"Not responding"}[item.status] || item.status}${item.execution_terminated ? " · stopped after timeout" : ""}`]))?.classList.add("worker-health-table");
    }
    if (probe.stimuli?.length) {
      const heading = document.createElement("h3"); heading.textContent = "Actions exercised"; section.append(heading);
      addTable(section, ["Action", "Status", "Details"], probe.stimuli.map(item => [item.action, {completed:"Completed",skipped:"Not run",failed:"Failed"}[item.status] || item.status, item.detail]))?.classList.add("stimuli-table");
    }
    if (probe.entry_point_coverage?.length) {
      const heading = document.createElement("h3"); heading.textContent = "Declared entry-point coverage"; section.append(heading);
      addTable(section, ["Entry point", "File", "What was observed"], probe.entry_point_coverage.map(item => [item.kind, item.path, {
        parsed:"Chrome compiled this script; full execution not confirmed",
        "not observed":"Script not observed in this run"
      }[item.status] || item.status]));
    }
    if (probe.runtime_errors?.length) {
      const heading = document.createElement("h3"); heading.textContent = "Runtime errors"; section.append(heading);
      const groups = new Map();
      for (const item of probe.runtime_errors) {
        const key = JSON.stringify([item.context, item.message]);
        const entry = groups.get(key) || {...item,count:0};
        entry.count += 1; groups.set(key,entry);
      }
      const note = document.createElement("p"); note.className = "muted";
      note.textContent = `${probe.runtime_errors.length} error events · ${groups.size} distinct ${groups.size === 1 ? "error" : "errors"}. Repeated events are grouped; the saved JSON retains every event.`;
      section.append(note);
      addTable(section, ["Context", "Error", "Count"], [...groups.values()].map(item => {
        const [message,...stack] = String(item.message).split("\n");
        const context = String(item.context || "Unknown context");
        return [{primary:context.startsWith("service_worker ") ? "Extension worker" : "Browser context",
          secondary:context.replace(/^service_worker\s+/,"")},
          {primary:message,secondary:stack.join("\n"),preformatted:true},item.count];
      }))?.classList.add("runtime-error-table");
    }
    renderRuntimeErrorReview(section, report.result.runtime_error_review);
    const scriptsHeading = document.createElement("h3");
    scriptsHeading.textContent = "Extension scripts parsed by Chrome";
    section.append(scriptsHeading);
    addTable(section, ["Context", "Script"],
      (probe.extension_scripts_parsed || []).map(item => [item.target_type, item.url]));
    const requestsHeading = document.createElement("h3");
    requestsHeading.textContent = "Browser request events";
    section.append(requestsHeading);
    if (fixtureUrl) {
      const note = document.createElement("p");
      note.className = "fixture-note";
      const faviconSeen = requests.some(item => item.url === `${fixtureUrl}favicon.ico`);
      note.textContent = "Localhost is the sandbox’s test page." +
        (faviconSeen ? " Chrome also requested that page's favicon." : "") +
        " It runs inside the isolated network.";
      section.append(note);
    }
    const tableHost = document.createElement("div");
    let selectedRequestView = requests.length > 10 ? "web" : "all";
    let filterCount = null;
    if (requests.length > 10) {
      const filter = document.createElement("div");
      filter.className = "request-filter";
      const label = document.createElement("label");
      label.textContent = "Show ";
      const select = document.createElement("select");
      select.setAttribute("aria-label", "Filter browser request events");
      const webCount = requests.filter(item => /^(?:https?|wss?):\/\//.test(item.url)).length;
      const packagedCount = requests.filter(item => item.url?.startsWith("chrome-extension://")).length;
      for (const [value, title] of [
        ["web", `Web traffic (${webCount})`],
        ["external", `External attempts (${external.length})`],
        ["packaged", `Packaged files (${packagedCount})`],
        ["all", `All events (${requests.length})`]
      ]) {
        const option = document.createElement("option");
        option.value = value;
        option.textContent = title;
        select.append(option);
      }
      select.value = selectedRequestView;
      label.append(select);
      filterCount = document.createElement("span");
      filterCount.className = "muted";
      filter.append(label, filterCount);
      section.append(filter);
      select.addEventListener("change", () => {
        selectedRequestView = select.value;
        renderRequestTable();
      });
    }
    section.append(tableHost);
    function renderRequestTable() {
      const visible = requests.filter(item =>
        selectedRequestView === "all" ||
        selectedRequestView === "web" && /^(?:https?|wss?):\/\//.test(item.url) ||
        selectedRequestView === "external" && /^(?:https?|wss?):\/\//.test(item.url) && !isLoopback(item.url) ||
        selectedRequestView === "packaged" && item.url?.startsWith("chrome-extension://"));
      tableHost.replaceChildren();
      const table = addTable(tableHost, ["Context", "Request", "Outcome"],
        visible.map(item => {
        const fixturePage = (probe.fixture_urls || [fixtureUrl]).includes(item.url);
        const favicon = item.url === `${fixtureUrl}favicon.ico`;
        const kind = fixturePage ? "Fixture page" : favicon ? "Page icon" :
          item.url?.startsWith("chrome-extension://") ? "Packaged file" :
          /^(?:https?|wss?):\/\//.test(item.url) ? isLoopback(item.url) ? "Other loopback" : "External attempt" :
          "Browser internal";
        const outcome = item.error
          ? { primary: item.error === "net::ERR_INTERNET_DISCONNECTED" ? "Blocked offline" : "Failed",
              secondary: item.error }
          : { primary: item.status == null ? "No response recorded" : `HTTP ${item.status}` };
        return [item.target_type === "service_worker" ? "Extension worker" :
          item.target_type === "page" ? "Page context" : item.target_type || "Unknown",
          { primary: `${item.method || "Unknown"} · ${kind}`, secondary: item.url,
            tertiary: `DevTools initiator: ${item.initiator || "unknown"}` },
          outcome];
        }));
      table?.classList.add("browser-request-table");
      if (filterCount) filterCount.textContent = `Showing ${visible.length} of ${requests.length} recorded events`;
    }
    renderRequestTable();
    if (probe.requests_truncated) section.append("Browser request event list was truncated. ");
    const limits = details(section, "Test coverage");
    const list = document.createElement("ul");
    for (const text of probe.limitations || []) {
      const item = document.createElement("li");
      item.textContent = text;
      list.append(item);
    }
    limits.append(list);
  });
  return section;
}

function setupOverviewTabs(previews) {
  const sections = [...previews.children];
  if (!sections.length) return;
  const tabs = reportElement("div", "overview-tabs");
  tabs.setAttribute("role", "tablist");
  tabs.setAttribute("aria-label", "Report highlights");
  const buttons = [];
  const activate = index => {
    buttons.forEach((button, i) => {
      button.setAttribute("aria-selected", String(i === index));
      button.tabIndex = i === index ? 0 : -1;
      sections[i].hidden = i !== index;
    });
  };
  sections.forEach((section, index) => {
    const name = section.querySelector("h3")?.textContent || "Highlights";
    const button = reportElement("button", "overview-tab", name);
    button.type = "button";
    button.id = `overview-tab-${index}`;
    button.setAttribute("role", "tab");
    section.id = `overview-panel-${index}`;
    section.classList.add("overview-tabpanel");
    section.setAttribute("role", "tabpanel");
    section.setAttribute("aria-labelledby", button.id);
    button.setAttribute("aria-controls", section.id);
    button.addEventListener("click", () => activate(index));
    button.addEventListener("keydown", event => {
      let next;
      if (event.key === "ArrowRight") next = (index + 1) % sections.length;
      if (event.key === "ArrowLeft") next = (index + sections.length - 1) % sections.length;
      if (event.key === "Home") next = 0;
      if (event.key === "End") next = sections.length - 1;
      if (next == null) return;
      event.preventDefault();
      activate(next);
      buttons[next].focus();
    });
    buttons.push(button);
    tabs.append(button);
  });
  previews.prepend(tabs);
  activate(0);
}

function setupReportWorkspace(report, entries) {
  document.body.classList.add("report-page");
  const main = reportElement("div", "report-main");
  main.append(...output.children);
  const sidebar = reportElement("aside", "report-sidebar");
  const reportId = String(id || "").slice(0, 8);
  sidebar.append(reportElement("p", "report-index-title", "Report index"),
    reportElement("p", "report-index-id mono", reportId ? `#${reportId}` : "Saved report"));
  const nav = reportElement("nav", "report-section-nav");
  nav.setAttribute("aria-label", "Report sections");
  const visibleEntries = entries.filter(entry => entry.section);
  const links = [];
  const setActive = target => {
    links.forEach(link => {
      if (link.getAttribute("href") === `#${target}`) link.setAttribute("aria-current", "location");
      else link.removeAttribute("aria-current");
    });
  };
  const navigationEntry = target => visibleEntries.find(entry => entry.target === target) ||
    (target === "input-trace-ledger" ? visibleEntries.find(entry => entry.target === "security-guidance") : null);
  const navigate = (entry, link, requestedTarget = entry.target) => {
    setMode("advanced");
    if (entry.section instanceof HTMLDetailsElement) {
      entry.section.open = true;
      entry.section.dispatchEvent(new Event("toggle"));
    }
    const target = document.getElementById(requestedTarget) || entry.section;
    if (target !== entry.section && target instanceof HTMLDetailsElement) {
      target.open = true;
      target.dispatchEvent(new Event("toggle"));
    }
    let scrollTarget = target;
    if (link?.dataset.validationRule) {
      const rule = link.dataset.validationRule;
      const matches = [...target.querySelectorAll('.validation-record')].filter(record =>
        record.dataset.ruleId === rule || rule === "main_world" && record.dataset.ruleId === "manifest_main_world");
      for (const record of matches) record.open = true;
      scrollTarget = matches[0] || target;
    }
    const reviewQuery = link?.dataset.reviewQuery;
    if (reviewQuery) {
      const query = main.querySelector('#report-security input[type="search"]');
      const priority = main.querySelector('#report-security select');
      if (query) { query.value = reviewQuery; if (priority) priority.value = ""; query.dispatchEvent(new Event("input")); }
    }
    setActive(entry.target);
    history.replaceState(null, "", `#${target.id || entry.target}`);
    scrollTarget.scrollIntoView({behavior:matchMedia("(prefers-reduced-motion: reduce)").matches ? "instant" : "smooth",block:"start"});
  };
  visibleEntries.forEach((entry, index) => {
    entry.target ||= entry.section.id;
    const link = reportElement("a", "");
    link.href = `#${entry.target}`;
    link.append(reportElement("span", "nav-index", String(index + 1).padStart(2, "0")),
      reportElement("span", "nav-label", entry.label));
    if (entry.count != null) link.append(reportElement("span", "nav-count", entry.count));
    nav.append(link);
    links.push(link);
  });
  sidebar.append(nav);
  const fingerprint = reportElement("div", "report-fingerprint");
  const hash = report.result.acquisition?.sha256 || "";
  fingerprint.append(reportElement("span", "", "Archive SHA-256"),
    reportElement("code", "", hash.length === 64 ? `${hash.slice(0, 12)}…${hash.slice(-8)}` : hash));
  const copy = reportElement("button", "copy-fingerprint", "Copy hash ↗");
  copy.type = "button";
  copy.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(hash); copy.textContent = "Copied ✓"; }
    catch { copy.textContent = "Copy unavailable"; }
  });
  fingerprint.append(copy);
  sidebar.append(fingerprint);
  const shell = reportElement("div", "report-shell");
  shell.append(sidebar, main);
  const modebar=reportElement("div","report-modebar");
  const modecopy=reportElement("div","report-mode-copy");modecopy.append(reportElement("strong","","Report"),reportElement("span","","Summary or full analysis."));
  const modes=reportElement("div","view-mode-switch");modes.setAttribute("role","group");modes.setAttribute("aria-label","Report detail level");
  const modeButtons=[];
  for(const [value,label]of [["standard","Standard"],["advanced","Advanced"]]){
    const button=reportElement("button","",label);button.type="button";button.dataset.reportView=value;
    button.addEventListener("click",()=>{setMode(value,true);document.querySelector("#report").scrollIntoView({block:"start"});});modeButtons.push(button);modes.append(button);
  }
  modebar.append(modecopy,modes);output.append(modebar,shell);
  const showAdvanced=target=>{const entry=visibleEntries.find(entry=>entry.target===target);if(entry)navigate(entry);else setMode("advanced",true);};
  main.prepend(standardReport(report,showAdvanced));
  function setMode(value,persist=false){
    reportMode=value==="advanced"?"advanced":"standard";
    document.body.dataset.reportMode=reportMode;
    modeButtons.forEach(button=>button.setAttribute("aria-pressed",String(button.dataset.reportView===reportMode)));
    document.querySelector(".header-note").textContent=reportMode==="standard"?"Results, unknowns, and checks completed.":"Code, permissions, and offline browser evidence.";
    if(persist){
      const address=new URL(location.href);address.searchParams.set("view",reportMode);if(reportMode==="standard")address.hash="";history.replaceState(null,"",address.href);
      if(!localPreview)chrome.storage.local.get("ui_preferences").then(saved=>chrome.storage.local.set({ui_preferences:{...saved.ui_preferences,reportView:reportMode==="advanced"?"technical":"overview"}})).catch(()=>{});
      else try{localStorage.setItem("crx_report_view",reportMode);}catch{}
    }
  }
  setMode(reportMode);
  output.addEventListener("click", event => {
    const link = event.target.closest('a[href^="#"]');
    if (!link) return;
    const target = link.getAttribute("href").slice(1);
    const entry = navigationEntry(target);
    if (entry) { event.preventDefault(); navigate(entry, link, target); }
  });
  const observed = visibleEntries.filter(entry => entry.section.id === entry.target);
  const observer = new IntersectionObserver(records => {
    const first = records.filter(record => record.isIntersecting).sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top)[0];
    if (first) setActive(first.target.id);
  }, {rootMargin:"-100px 0px -65% 0px",threshold:0});
  for (const entry of observed) observer.observe(entry.section);
  setActive(visibleEntries[0]?.target);
  const initialTarget = location.hash.slice(1);
  const initial = navigationEntry(initialTarget);
  if (initial) requestAnimationFrame(() => navigate(initial, null, initialTarget));
}

function savedRerunOrigin(report){
  if(report.analysis_rerun?.input!=="saved_crx")return null;
  const note=reportElement("p","note","Reanalyzed the saved CRX. No download was made. ");
  const sourceId=report.analysis_rerun.source_report_id;
  if(!previewReport&&typeof sourceId==="string"){
    const link=reportElement("a","","Open original report");link.href=`report.html?id=${encodeURIComponent(sourceId)}`;note.append(link);
  }
  return note;
}

function standardReport(report,showAdvanced){
  const result=report.result,analysis=result.analysis,validation=result.finding_validation;
  const section=reportElement("section","standard-report");section.id="report-standard";
  const origin=savedRerunOrigin(report);if(origin)section.append(origin);
  if(report.result.archive_storage?.retained===true)section.append(reportElement("p","note","Original CRX kept on this device for offline code viewing."));
  const top=reportElement("div","standard-heading");const icon=document.querySelector(".report-title-row .extension-icon")?.cloneNode(true);if(icon)top.append(icon);
  const name=/^__MSG_.+__$/.test(analysis.name||"")?report.item.name:analysis.name||report.item.name;
  const title=reportElement("div");title.append(reportElement("p","eyebrow","Extension review"),reportElement("h2","",name||"Extension"));
  const developer=report.item.developer?.name||report.item.developer_name||analysis.manifest_author;
  title.append(reportElement("p","muted",[`Version ${analysis.version||report.item.version||"unknown"}`,typeof developer==="string"?developer:null].filter(Boolean).join(" · ")));top.append(title);section.append(top);
  if(result.analysis_profile==="bounded_static")section.append(reportElement("p","validation-unavailable","This report used the limited code scan. Text files over 10 MiB are excluded, and total text reads are capped. Binary contents were not inspected. Chrome was not run."));
  const assessment=result.security_assessment;
  const validScore=assessment?.available&&["validated-concerns-v2","validated-concerns-v3","evidence-concerns-v1","extension-guidance-v1","extension-guidance-v2","extension-guidance-v3"].includes(assessment.model_version)&&Number.isInteger(assessment.score)&&assessment.score>=0&&assessment.score<=100;
  const confirmed=(analysis.security_findings||[]).filter(f=>f.validation?.status==="confirmed"&&["finding-validation-v1","finding-validation-v2"].includes(f.validation.model));
  const score=reportElement("div","standard-score-card");
  const scoreText=reportElement("div");scoreText.append(reportElement("p","eyebrow","Suspicion score"),reportElement("h3","",validScore?`${assessment.score} / 100`:"Score unavailable"),reportElement("p","",validScore?"Includes points from unconfirmed checks.":assessment?.reason||"This report has no score with recorded test coverage."));
  score.append(scoreText);
  const facts=reportElement("div","standard-result-counts");
  for(const [value,label]of [[validation?.confirmed_findings??confirmed.length,"Issues confirmed"],[validation?.unresolved_checks??validation?.caller_trust_unresolved??"—","Results unclear"],[validation?.tested_checks??"—","Checks completed"]]){const fact=reportElement("div");fact.append(reportElement("strong","",value),reportElement("span","",label));facts.append(fact);}score.append(facts);section.append(score);
  const grid=reportElement("div","standard-cards");
  function card(title,copy,target,label){const node=reportElement("article","standard-card");node.append(reportElement("h3","",title),reportElement("p","",copy));if(target){const button=reportElement("button","standard-evidence-link",label||"See test details");button.type="button";button.addEventListener("click",()=>showAdvanced(target));node.append(button);}grid.append(node);return node;}
  card("Confirmed issues",confirmed.length?confirmed.slice(0,3).map(f=>f.title).join(" · "):validation?"No issues were confirmed in the completed checks.":"No code-test results are saved in this report.","report-security","View confirmed issues");
  const open=validation?.caller_trust_unresolved;
  const unknowns = [Number.isInteger(open)&&open>0 ? `The scan could not determine who supplies the input in ${open} checks.` : "",
    validation?.unresolved_checks>open || (!Number.isInteger(open)&&validation?.unresolved_checks)
      ? `${validation.unresolved_checks} checks have unclear results.` : "",
    validation?.unable_to_test_checks>0 ? `${validation.unable_to_test_checks} checks could not be completed.` : ""].filter(Boolean);
  card("What remains unknown",unknowns.length?`${unknowns.join(" ")} Open the results to see what was tested.`:validation?"No unclear results or unfinished tests are listed. Only the code and behavior covered by this scan were checked.":"This report has no code-test results.","report-source-validation","View check results");
  const chrome=result.chrome_probe;
  const offline=chrome?.archive_sha256===result.acquisition?.sha256&&chrome?.network_interfaces?.length===1&&chrome.network_interfaces[0]==="lo"&&chrome.network_probe?.connected===false;
  card("Checks run",`${analysis.file_count??analysis.files?.length??0} files in the archive. Code checks cover supported text files. ${offline?"Chrome also ran in a fresh profile with external connections blocked.":"No offline Chrome test is saved."}`,offline?"report-real-chrome":"report-files","View scan coverage");
  if(assessment?.guidance){
    const openInputs=(analysis.owasp_data_flow||[]).reduce((sum,file)=>sum+Object.values(file.checks||{}).reduce((n,check)=>n+(Number(check.unresolved_inputs)||0),0),0);
    const owaspMatches=matchedGuidanceControls(assessment.guidance).filter(control=>control.provider==="OWASP").length;
    card("Security guidance",`${owaspMatches} OWASP topics matched. Chrome and Mozilla references are included.${openInputs?` The scan could not fully trace ${openInputs} inputs.`:""}`,"security-guidance","See matches and references");
  }
  const powers=new Map([["proxy","Change proxy settings"],["cookies","Access cookies on permitted sites"],["history","Read browsing history"],["downloads","Manage downloads"],["nativeMessaging","Communicate with a local app"],["webRequest","Observe browser requests"],["clipboardRead","Read the clipboard"],["management","Read installed-extension details"]]);
  const permissionNames=(analysis.permissions||[]).map(p=>p.permission);
  const permissions=permissionNames.filter(p=>powers.has(p)).slice(0,4).map(p=>powers.get(p));
  card("Requested access",permissions.length?permissions.join(" · ")+". Permission use is listed in Advanced.":`${permissionNames.length} permissions and site-access declarations recorded.`,"report-permissions","See requested access");
  section.append(grid);
  if(!previewReport)section.append(savedArchiveAnalysis.create({id,name:report.item.name}));
  const limits=reportElement("div","standard-scope");limits.append(reportElement("h3","","Scan coverage"));
  const sample=chrome?.security_validation?.original_sites?.caller_diagnostic_sampling;
  const ui=chrome?.security_validation?.caller_probes;
  const list=reportElement("ul");
  const notes=[offline?"Only the local pages and extension screens listed in the report were exercised.":"Browser behavior was not exercised in this scan."];
  if(result.analysis_profile==="bounded_static")notes.push("Large-archive mode reads text within a fixed budget. See Advanced for skipped files and scan limits.");
  if(sample?.files?.some(f=>f.limit_reached))notes.push("Some browser observations reached their sample limit.");
  if(ui?.deadline_reached)notes.push("The caller-probe time limit was reached before every planned event could run.");
  if(Object.entries(analysis).some(([k,v])=>k.endsWith("_truncated")&&v===true)||chrome?.runtime_errors_truncated||chrome?.exception_inspection_truncated)notes.push("Some recorded lists were shortened at their limits.");
  if(validation?.caller_trust_unresolved)notes.push("Tests with sample inputs do not establish who supplies the extension's normal inputs.");
  for(const note of notes)list.append(reportElement("li","",note));limits.append(list);section.append(limits);
  const dates=reportElement("dl","standard-dates");for(const [label,value]of [["Captured",report.captured_at_ms||report.captured_at],["Analyzed",report.completed_at_ms||report.completed_at]])dates.append(reportElement("dt","",label),reportElement("dd","",displayDate(value)));section.append(dates);
  const actions=reportElement("div","standard-actions");const advanced=reportElement("button","","Open advanced report");advanced.type="button";advanced.addEventListener("click",()=>showAdvanced("report-source-validation"));const download=reportElement("button","secondary","Download report JSON");download.type="button";download.addEventListener("click",()=>downloadReport(report));actions.append(advanced,download);addScoreRefresh(actions);section.append(actions);
  return section;
}

function renderStatic(report) {
  const analysis = report.result.analysis;
  const acquisition = report.result.acquisition;
  const manifestName = analysis.name || "";
  const displayName = /^__MSG_.+__$/.test(manifestName)
    ? report.item.name || manifestName : manifestName || report.item.name || "Extension";
  const calls = analysis.urls.filter(x => x.interaction !== "literal reference" &&
    x.interaction !== "static rule redirect target");
  const observedRequests = verifiedExternalRequests(report, acquisition);
  const domains = new Set(analysis.urls.map(x => x.domain)
    .filter(domain => domain && !/[\s*{}]/.test(domain)));
  const scopes = analysis.site_scopes || [];
  const apiUses = analysis.api_uses || [];
  const securityFindings = (analysis.security_findings || []).filter(item => item.validation?.status === "confirmed" && ["finding-validation-v1","finding-validation-v2"].includes(item.validation?.model));
  const codeObservations = analysis.code_observations || (analysis.security_findings || []).map(item => ({rule_id:item.rule_id,title:"Legacy source observation",evidence:item.evidence,validation:{status:"unverified",reason:"This report predates source validation."}}));
  const permissionFacts = (analysis.permissions || []).map(item => ({...item,level:"declared",reason:(analysis.manifest_details || []).find(detail => detail.value === item.permission)?.category || "Manifest declaration"}));
  const entryPoints = analysis.entry_points || [];
  const networkRules = analysis.network_rules || [];
  const components = analysis.components || [];
  const manifestDetails = analysis.manifest_details || [];
  const hero = document.createElement("section");
  hero.className = "panel report-hero";
  hero.id = "report-overview";
  const iconData = analysis.icon?.data_url;
  const hasPackagedIcon = typeof iconData === "string" && iconData.length <= 140000 &&
    /^data:image\/png;base64,[A-Za-z0-9+/]+={0,2}$/.test(iconData);
  const icon = document.createElement(hasPackagedIcon ? "img" : "div");
  icon.className = "extension-icon";
  if (hasPackagedIcon) {
    icon.src = iconData;
    icon.alt = `Packaged icon for ${displayName}`;
    icon.decoding = "async";
    icon.addEventListener("error", () => {
      const fallback = document.createElement("div");
      fallback.className = "extension-icon";
      fallback.setAttribute("aria-hidden", "true");
      fallback.textContent = displayName.trim().charAt(0).toUpperCase();
      icon.replaceWith(fallback);
    }, { once: true });
  } else {
    icon.setAttribute("aria-hidden", "true");
    icon.textContent = displayName.trim().charAt(0).toUpperCase();
  }
  const heading = document.createElement("h2");
  heading.textContent = displayName;
  const verified = document.createElement("span");
  verified.className = "verification-tag";
  verified.textContent = analysis.signature_verified && analysis.webstore_proof_verified
    ? "CRX identity verified" : "Identity verification incomplete";
  if (report.kind === "dynamic_analysis") verified.textContent += " · Dynamic analysis";
  const byline = document.createElement("p");
  byline.className = "muted mono";
  byline.textContent = `${analysis.extension_id} · archive version ${analysis.version || "unknown"}`;
  const titleCopy = document.createElement("div");
  titleCopy.className = "report-title-copy";
  titleCopy.append(heading, byline, verified);
  const titleRow = document.createElement("div");
  titleRow.className = "report-title-row";
  titleRow.append(icon, titleCopy);
  const intro = document.createElement("p");
  intro.className = "summary";
  intro.textContent = `${analysis.file_count ?? analysis.files.length} files analyzed · ${analysis.urls.length} URLs · ${securityFindings.length} security findings`;
  const metrics = document.createElement("div");
  metrics.className = "metric-grid";
  metric(metrics, "Code findings", securityFindings.length, "#report-security");
  metric(metrics, "Permissions", permissionFacts.length, "#report-permissions");
  metric(metrics, "Hosts", domains.size, "#report-urls");
  metric(metrics, observedRequests.length ? "Chrome requests" : "URL call sites",
    observedRequests.length || calls.length, observedRequests.length ? "#report-real-chrome" : "#report-urls");
  const errorCount = report.result.chrome_probe?.runtime_errors?.length;
  if (errorCount != null) metric(metrics, "Runtime errors", errorCount, "#runtime-error-review");
  else metric(metrics, "Files", analysis.file_count ?? analysis.files.length, "#report-files");
  const context = reportElement("div", "report-context");
  context.append(reportElement("span", "", report.kind === "dynamic_analysis" ? "Static + Chrome analysis" : "Static analysis"),
    reportElement("time", "", displayDate(report.completed_at_ms || report.completed_at)));
  hero.append(context, titleRow, intro);
  renderSecurityAssessment(hero, report.result.security_assessment, report);
  hero.append(metrics);
  if (report.result.dynamic_probe?.archive_sha256 === acquisition.sha256 &&
      report.result.dynamic_probe?.extension_id === report.item.id) {
    const probe = report.result.dynamic_probe;
    const note = document.createElement("p");
    note.className = "probe-summary";
    note.textContent = `JavaScript test: ${probe.scripts_executed?.length || 0} of ${probe.scripts_selected?.length || 0} selected scripts ran; ${probe.attempts?.length || 0} API calls were recorded. See the JavaScript test for details.`;
    hero.append(note);
  }
  if (report.result.chrome_probe?.archive_sha256 === acquisition.sha256 &&
      report.result.chrome_probe?.source_extension_id === report.item.id) {
    const probe = report.result.chrome_probe;
    const external = (probe.requests || []).filter(item => /^(?:https?|wss?):\/\//.test(item.url) &&
      !/^http:\/\/127\.0\.0\.1:\d+\//.test(item.url));
    const note = document.createElement("p");
    note.className = "probe-summary";
    note.textContent = `Offline Chrome: ${probe.extension_scripts_parsed?.length || 0} extension scripts parsed and ${external.length} external network ${external.length === 1 ? "attempt" : "attempts"} recorded. See Chrome behavior for details.`;
    if (probe.execution_status?.startsWith("partial")) {
      note.className = "probe-warning";
      note.textContent += ` Coverage is ${probe.execution_status}.`;
    }
    hero.append(note);
  }
  if (calls.length || permissionFacts.length || securityFindings.length || domains.size) {
    const previews = document.createElement("div");
    previews.className = "preview-grid";
    if (securityFindings.length) {
      const section = document.createElement("section");
      section.className = "security-preview";
      const heading = document.createElement("div");
      heading.className = "security-preview-heading";
      const title = document.createElement("h3");
      title.textContent = "Code findings";
      const all = document.createElement("a");
      all.href = "#report-security";
      all.textContent = "View full code review →";
      heading.append(title, all);
      const list = document.createElement("div");
      list.className = "security-preview-grid";
      for (const group of groupSecurityFindings(securityFindings).slice(0, 3)) {
        const finding = group.lead;
        const card = document.createElement("article");
        card.className = `security-finding security-lead ${finding.priority === "high" ? "security-finding-high" : ""}`;
        const top = document.createElement("div");
        top.className = "security-card-top";
        const headingBlock = document.createElement("div");
        headingBlock.className = "security-heading";
        const category = document.createElement("span");
        category.className = "security-category";
        category.textContent = finding.category || "Code pattern";
        const name = document.createElement("h3");
        name.textContent = finding.title;
        headingBlock.append(category, name);
        const priority = document.createElement("span");
        priority.className = `security-priority ${finding.priority === "high" ? "security-high" : ""}`;
        priority.textContent = `${finding.priority === "high" ? "High" : finding.priority === "medium" ? "Medium" : "General"} priority`;
        top.append(headingBlock, priority);
        const body = document.createElement("div");
        body.className = "security-card-body";
        const reasonBlock = document.createElement("div");
        reasonBlock.className = "security-detail";
        const reasonLabel = document.createElement("h4");
        reasonLabel.textContent = "Why it matters";
        const reason = document.createElement("p");
        reason.textContent = finding.why_review;
        reasonBlock.append(reasonLabel, reason);
        body.append(reasonBlock);
        const footer = document.createElement("div");
        footer.className = "security-card-footer";
        const evidence = document.createElement("div");
        evidence.className = "security-evidence";
        const evidenceLabel = document.createElement("h4");
        evidenceLabel.textContent = "Source location";
        const evidenceList = document.createElement("ul");
        const evidenceItem = document.createElement("li");
        const path = document.createElement("code");
        path.textContent = finding.evidence?.file || "Unknown file";
        const position = document.createElement("span");
        position.className = "security-evidence-position";
        position.textContent = finding.evidence ?
          `Line ${finding.evidence.line ?? "?"} · column ${finding.evidence.column ?? "?"}` :
          "Location unavailable";
        evidenceItem.append(path, position);
        evidenceList.append(evidenceItem);
        evidence.append(evidenceLabel, evidenceList);
        footer.append(evidence);
        if (group.findings.length > 1) {
          const more = document.createElement("span");
          more.className = "security-preview-more";
          more.textContent = `+${group.findings.length - 1} more ${group.findings.length === 2 ? "location" : "locations"}`;
          footer.append(more);
        }
        card.append(top, body, footer);
        list.append(card);
      }
      section.append(heading, list);
      previews.append(section);
    }
    if (calls.length) {
      const section = document.createElement("section");
      section.className = "security-preview url-call-preview";
      const heading = document.createElement("div");
      heading.className = "security-preview-heading";
      const title = document.createElement("h3");
      title.textContent = "URLs in code";
      const all = document.createElement("a");
      all.href = "#report-urls";
      all.textContent = "View all URL interactions →";
      heading.append(title, all);
      const note = document.createElement("p");
      note.className = "security-preview-note";
      note.textContent = "Requests recorded during the Chrome run appear under Chrome behavior.";
      const list = document.createElement("div");
      list.className = "url-call-list";
      for (const call of calls.slice(0, 3)) {
        const card = document.createElement("article");
        card.className = "security-finding url-call-card";
        const top = document.createElement("div");
        top.className = "security-card-top";
        const headingBlock = document.createElement("div");
        headingBlock.className = "security-heading";
        const category = document.createElement("span");
        category.className = "security-category";
        category.textContent = call.interaction || "Code interaction";
        const name = document.createElement("h3");
        name.textContent = call.domain || "Unresolved destination";
        headingBlock.append(category, name);
        const method = document.createElement("span");
        method.className = "url-call-method";
        method.textContent = call.method || "Method unresolved";
        top.append(headingBlock, method);
        const body = document.createElement("div");
        body.className = "security-card-body";
        const detail = document.createElement("div");
        detail.className = "security-detail";
        const label = document.createElement("h4");
        label.textContent = "URL in source";
        const address = document.createElement("code");
        address.className = "url-call-address";
        address.textContent = call.url;
        detail.append(label, address);
        body.append(detail);
        const footer = document.createElement("div");
        footer.className = "security-card-footer";
        const evidence = document.createElement("div");
        evidence.className = "security-evidence";
        const evidenceLabel = document.createElement("h4");
        evidenceLabel.textContent = "Source location";
        const evidenceList = document.createElement("ul");
        const evidenceItem = document.createElement("li");
        const path = document.createElement("code");
        path.textContent = call.evidence?.file || "Unknown file";
        const position = document.createElement("span");
        position.className = "security-evidence-position";
        position.textContent = call.evidence ?
          `Line ${call.evidence.line ?? "?"} · column ${call.evidence.column ?? "?"}` :
          "Location unavailable";
        evidenceItem.append(path, position);
        evidenceList.append(evidenceItem);
        evidence.append(evidenceLabel, evidenceList);
        footer.append(evidence);
        card.append(top, body, footer);
        list.append(card);
      }
      section.append(heading, note, list);
      previews.append(section);
    }
    if (permissionFacts.length) {
      const section = document.createElement("section");
      section.className = "security-preview permission-preview";
      const heading = document.createElement("div");
      heading.className = "security-preview-heading";
      const title = document.createElement("h3");
      title.textContent = "Declared permissions";
      const all = document.createElement("a");
      all.href = "#report-permissions";
      all.textContent = "View all permissions →";
      heading.append(title, all);
      const list = document.createElement("div");
      list.className = "security-preview-grid";
      const prioritized = [...permissionFacts].sort((a, b) => Number(b.level === "high") - Number(a.level === "high"));
      for (const permission of prioritized.slice(0, 3)) {
        const card = document.createElement("article");
        card.className = `security-finding security-lead ${permission.level === "high" ? "security-finding-high" : ""}`;
        const top = document.createElement("div");
        top.className = "security-card-top";
        const headingBlock = document.createElement("div");
        headingBlock.className = "security-heading";
        const category = document.createElement("span");
        category.className = "security-category";
        category.textContent = "Permission or site scope";
        const name = document.createElement("h3");
        name.textContent = permission.permission;
        headingBlock.append(category, name);
        const priority = document.createElement("span");
        priority.className = `security-priority ${permission.level === "high" ? "security-high" : ""}`;
        priority.textContent = "Declared";
        top.append(headingBlock, priority);
        const body = document.createElement("div");
        body.className = "security-card-body";
        const reasonBlock = document.createElement("div");
        reasonBlock.className = "security-detail";
        const reasonLabel = document.createElement("h4");
        reasonLabel.textContent = "Why it matters";
        const reason = document.createElement("p");
        reason.textContent = permission.reason;
        reasonBlock.append(reasonLabel, reason);
        body.append(reasonBlock);
        const footer = document.createElement("div");
        footer.className = "security-card-footer";
        const evidence = document.createElement("div");
        evidence.className = "security-evidence";
        const evidenceLabel = document.createElement("h4");
        evidenceLabel.textContent = "Source location";
        const evidenceList = document.createElement("ul");
        const evidenceItem = document.createElement("li");
        const path = document.createElement("code");
        path.textContent = permission.evidence?.file || "Unknown file";
        const position = document.createElement("span");
        position.className = "security-evidence-position";
        position.textContent = permission.evidence ?
          `Line ${permission.evidence.line ?? "?"} · column ${permission.evidence.column ?? "?"}` :
          "Location unavailable";
        evidenceItem.append(path, position);
        evidenceList.append(evidenceItem);
        evidence.append(evidenceLabel, evidenceList);
        footer.append(evidence);
        card.append(top, body, footer);
        list.append(card);
      }
      section.append(heading, list);
      previews.append(section);
    }
    if (domains.size) {
      const section = document.createElement("section");
      section.className = "security-preview host-preview";
      const heading = document.createElement("div");
      heading.className = "security-preview-heading";
      const title = document.createElement("h3");
      title.textContent = "Domains and IPs";
      const all = document.createElement("a");
      all.href = "#report-urls";
      all.textContent = "View all URLs →";
      heading.append(title, all);
      const card = document.createElement("article");
      card.className = "security-finding security-host-card";
      const top = document.createElement("div");
      top.className = "security-card-top";
      const headingBlock = document.createElement("div");
      headingBlock.className = "security-heading";
      const category = document.createElement("span");
      category.className = "security-category";
      category.textContent = "URLs";
      const name = document.createElement("h3");
      name.textContent = `${domains.size} ${domains.size === 1 ? "host" : "hosts"} in the archive`;
      headingBlock.append(category, name);
      top.append(headingBlock);
      const body = document.createElement("div");
      body.className = "security-card-body";
      const reasonBlock = document.createElement("div");
      reasonBlock.className = "security-detail";
      const reasonLabel = document.createElement("h4");
      reasonLabel.textContent = "What this shows";
      const reason = document.createElement("p");
      reason.textContent = "Hosts found in the extension files.";
      reasonBlock.append(reasonLabel, reason);
      body.append(reasonBlock);
      const footer = document.createElement("div");
      footer.className = "security-card-footer";
      const evidence = document.createElement("div");
      evidence.className = "security-evidence";
      const evidenceLabel = document.createElement("h4");
      evidenceLabel.textContent = "Hosts";
      const evidenceList = document.createElement("ul");
      const topHosts = [...domains].sort().slice(0, 8);
      for (const host of topHosts) {
        const item = document.createElement("li");
        const code = document.createElement("code");
        code.textContent = host;
        item.append(code);
        evidenceList.append(item);
      }
      evidence.append(evidenceLabel, evidenceList);
      footer.append(evidence);
      if (domains.size > topHosts.length) {
        const more = document.createElement("span");
        more.className = "security-preview-more";
        more.textContent = `+${domains.size - topHosts.length} more hosts`;
        footer.append(more);
      }
      card.append(top, body, footer);
      section.append(heading, card);
      previews.append(section);
    }
    setupOverviewTabs(previews);
    hero.append(previews);
  }
  const toolbar = document.createElement("div");
  toolbar.className = "action-row report-toolbar";
  const toggle = document.createElement("button");
  toggle.id = "toggle-evidence";
  toggle.type = "button";
  toggle.className = "secondary";
  toggle.textContent = expandTechnical ? "Collapse details" : "Expand details";
  toggle.addEventListener("click", () => {
    const shouldOpen = [...output.querySelectorAll("details")].some(section => !section.open);
    for (const section of output.querySelectorAll("details")) section.open = shouldOpen;
    toggle.textContent = shouldOpen ? "Collapse details" : "Expand details";
  });
  const download = document.createElement("button");
  download.id = "download-json";
  download.type = "button";
  download.className = "secondary";
  download.textContent = "Download report JSON";
  download.addEventListener("click", () => downloadReport(report));
  const source = document.createElement("a");
  source.href = `${previewReport ? "source-preview.html" : "source.html"}?id=${encodeURIComponent(id)}`;
  source.className = "source-link";
  source.target = "_blank";
  source.rel = "noopener noreferrer";
  source.textContent = previewReport && window.__CRX_LOCAL_PREVIEW_SOURCE_AVAILABLE === false
    ? "Open archive viewer" : "Open forensic CRX viewer";
  toolbar.append(toggle, download, source);
  addScoreRefresh(toolbar);
  const origin=savedRerunOrigin(report);if(origin)hero.append(origin);
  if(!previewReport)hero.append(savedArchiveAnalysis.create({id,name:report.item.name}));
  if (!previewReport) {
    const dynamic = document.createElement("button");
    dynamic.id = "run-dynamic";
    dynamic.type = "button";
    dynamic.className = "secondary";
    dynamic.textContent = "Analyze current Store version";
    dynamic.disabled = true;
    const archiveChoice=document.createElement("label");archiveChoice.className="archive-choice";
    const keepArchive=document.createElement("input");keepArchive.type="checkbox";keepArchive.disabled=true;keepArchive.id="report-keep-archive";
    archiveChoice.append(keepArchive,document.createTextNode("Keep CRX archive for the new analysis"));
    hostMessage("ping").then(result=>{keepArchive.disabled=!result.capabilities?.includes("retain_crx_archive");}).catch(()=>{});
    const dynamicStatus = document.createElement("p");
    dynamicStatus.className = "muted";
    dynamicStatus.id = "dynamic-status";
    dynamicStatus.setAttribute("role", "status");
    hostMessage("dynamic_status").then(result => {
      dynamic.disabled = !result.available;
      dynamicStatus.textContent = result.available
        ? "Analyze the current Store version in an isolated Chrome profile and save a new report."
        : `Offline Chrome analysis unavailable: ${result.reason}`;
    }).catch(error => { dynamicStatus.textContent = `Offline Chrome analysis unavailable: ${error.message}`; });
    dynamic.addEventListener("click", async () => {
      dynamic.disabled = true;
      dynamicStatus.textContent = "Running in offline Chrome… The saved dynamic report will open in a new tab when complete.";
      try {
        const response = await chrome.runtime.sendMessage({type:"analyze_item", mode:"dynamic", item:report.item, keep_archive:keepArchive.checked,
          browser_version:navigator.userAgent.match(/Chrome\/([\d.]+)/)?.[1] || "120.0.0.0"});
        if (!response?.ok) throw new Error(response?.error || "Dynamic analysis failed");
        dynamicStatus.textContent = "Dynamic report saved locally and opened in a new tab.";
      } catch (error) { dynamicStatus.textContent = error.message; }
      finally { dynamic.disabled = false; }
    });
    toolbar.append(archiveChoice,dynamic);
    hero.append(dynamicStatus);
  }
  hero.append(toolbar);
  output.append(hero);

  const metadata = details(output, "Archive and capture metadata");
  metadata.id = "report-metadata";
  addFields(metadata, [
    ["Report type", report.kind === "dynamic_analysis" ? "Dynamic analysis with static evidence" : "Static analysis"],
    ...(report.analysis_rerun?.input === "saved_crx" ? [["Analysis input", "Saved CRX archive; no download"], ["Source report", report.analysis_rerun.source_report_id], ["Original archive captured", displayDate(report.analysis_rerun.archive_original_captured_at_ms)]] : []),
    ...(report.kind === "dynamic_analysis" ? [["Dynamic evidence schema", report.result.dynamic_schema_version]] : []),
    ["Name from listing", report.item.name || "Not available"],
    ["Name declared in CRX", analysis.name],
    ["Signed extension ID", analysis.extension_id],
    ["Archive version", analysis.version],
    ["Manifest version", analysis.manifest_version],
    ["Author declared in CRX", analysis.manifest_author || "Not declared"],
    ["Homepage declared in CRX", analysis.manifest_homepage_url || "Not declared"],
    ["Icon packaged in CRX", analysis.icon?.path || "Not available"],
    ["Developer name from listing", report.item.developer_name || "Not available"],
    ["Installed version", report.item.version || "Unknown"],
    ["Install type", report.item.install_type || "Unknown"],
    ["Catalog source (declared)", report.item.source || "Not applicable"],
    ["Catalog snapshot captured", report.item.catalog_captured_at_ms
      ? displayDate(report.item.catalog_captured_at_ms) : "Not applicable"],
    ["Catalog rank", report.item.rank || "Not applicable"],
    ["Displayed users at capture", report.item.users ?? "Unknown"],
    ["Publisher from local metadata", report.item.publisher || "Not available"],
    ["Developer metadata source", report.item.developer_source || report.item.source || "Not available"],
    ["Developer metadata observed", report.item.developer_captured_at_ms
      ? displayDate(report.item.developer_captured_at_ms)
      : report.item.catalog_captured_at_ms ? displayDate(report.item.catalog_captured_at_ms) : "Not available"],
    ["Capture started", displayDate(report.captured_at_ms || report.captured_at)],
    ["Report saved", displayDate(report.completed_at_ms || report.completed_at)],
    ["Analysis started", displayDate(Number(analysis.analysis_started_at_ms))],
    ["Analysis completed", displayDate(Number(analysis.analysis_completed_at_ms))],
    ["CRX size", `${acquisition.bytes} bytes`],
    ["CRX SHA-256", acquisition.sha256],
    ["Signature", analysis.signature_verified && analysis.webstore_proof_verified
      ? "Developer and Chrome Web Store proofs verified" : "Verification incomplete"],
    ["Analyzer version", analysis.analyzer_version],
    ["Analysis schema version", analysis.schema_version],
    ["Local report schema version", report.report_schema_version || "Legacy browser record"],
    ["Saved CRX archive", report.result.archive_storage?.retained === true ? "Kept locally for offline source viewing" : report.result.archive_storage?.retained === false ? "Not kept" : "No storage choice recorded"],
    ...(report.result.archive_storage?.retained === true ? [["Saved archive", report.result.archive_storage.relative_path], ["Archive saved", displayDate(report.result.archive_storage.saved_at_ms)], ...(report.result.archive_storage.reused_at_ms ? [["Archive reused", displayDate(report.result.archive_storage.reused_at_ms)]] : [])] : []),
    ["Temporary analysis copy", "Discarded after analysis"]
  ]);

  const dynamicAttempt=report.result.dynamic_attempt;
  if(dynamicAttempt?.status==="unavailable"){
    const blocked=reportElement("section","panel");blocked.append(reportElement("h3","","Browser test not completed"),reportElement("p","",dynamicAttempt.reason),reportElement("p","muted","The code scan completed. No completed Chrome test is saved in this report."));output.append(blocked);
  }
  const chromeProbe = renderRealChrome(report, acquisition);
  const offlineProbe = renderOfflineProbe(report, acquisition);

  const urls = details(output, `URLs and interactions (${observedRequests.length} observed, ${analysis.urls.length} source)`);
  urls.id = "report-urls";
  renderWhenOpen(urls, () => {
    if (analysis.url_results_truncated) urls.append("URL finding list is truncated; see Analysis limits. ");
    const note = document.createElement("p");
    note.className = "probe-intro";
    note.textContent = observedRequests.length
      ? "Browser request attempts appear first, followed by URLs found in the archive. A URL in source code may never be requested."
      : "URLs found in the extension files. No Chrome requests were recorded for this archive.";
    urls.append(note);
    const sourceFindings = [...analysis.urls].sort((a, b) =>
      Number(a.interaction === "literal reference") - Number(b.interaction === "literal reference"));
    const items = [
      ...observedRequests.map((event, index) => ({
        source: "observed", event, index,
        url: event.url, domain: new URL(event.url).hostname
      })),
      ...sourceFindings.map(finding => ({
        source: finding.interaction === "literal reference" || finding.interaction === "static rule redirect target"
          ? "reference" : "source-call",
        finding, url: finding.url, domain: finding.domain
      }))
    ];
    const filter = document.createElement("div");
    filter.className = "evidence-filter";
    const query = document.createElement("input");
    query.id = "url-search";
    query.type = "search";
    query.placeholder = "Search URLs, methods, outcomes, source files";
    query.setAttribute("aria-label", "Search URL and request evidence");
    const host = document.createElement("select");
    host.id = "url-host";
    host.setAttribute("aria-label", "Filter by host");
    host.add(new Option("All hosts", ""));
    for (const domain of [...new Set(items.map(x => x.domain).filter(Boolean))].sort()) {
      host.add(new Option(domain, domain));
    }
    const kind = document.createElement("select");
    kind.id = "url-kind";
    kind.setAttribute("aria-label", "Filter by interaction type");
    kind.add(new Option("All results", "all"));
    if (observedRequests.length) kind.add(new Option("Observed requests", "observed"));
    kind.add(new Option("Source call sites", "interactions"));
    kind.add(new Option("Source references", "references"));
    const count = document.createElement("span");
    count.className = "filter-count muted";
    count.setAttribute("aria-live", "polite");
    count.setAttribute("aria-label", "Visible URLs items");
    filter.append(query, host, kind, count);
    urls.append(filter);
    const table = addTable(urls, ["Destination", "Interaction", "Source and result"],
      items.map(item => {
        const x = item.finding;
        const structure = urlStructure(x || item);
        if (item.source === "observed") {
          const event = item.event;
          const outcome = event.error === "net::ERR_INTERNET_DISCONNECTED"
            ? "Blocked offline" : event.error ? `Failed: ${event.error}` :
              event.status == null ? "No response recorded" : `HTTP ${event.status}`;
          return [
            { primary: item.domain, secondary: item.url,
              tertiary: `${structure.scheme.toUpperCase()} · ${structure.path} · query keys: ${structure.queryKeys.join(", ") || "none"}` },
            { primary: `${event.method || "Method unresolved"} · observed request attempt`,
              secondary: event.target_type === "service_worker" ? "Extension worker" :
                event.target_type === "page" ? "Page context" : event.target_type || "Unknown context",
              tertiary: `DevTools initiator: ${event.initiator || "unknown"}` },
            { primary: outcome, secondary: `Offline Chrome event ${item.index + 1}`,
              tertiary: event.error === "net::ERR_INTERNET_DISCONNECTED"
                ? "No external connection" : event.error || "Outcome recorded by Chrome" }
          ];
        }
        const isReference = item.source === "reference";
        return [
          {
            primary: item.domain || "Unresolved host",
            secondary: item.url,
            tertiary: `${structure.scheme.toUpperCase()} · ${structure.path} · query keys: ${structure.queryKeys.join(", ") || "none"}`
          },
          {
            primary: `${x.method ? `${x.method} · ` : ""}${x.interaction}`,
            secondary: x.request_detail || (isReference ? "No request established" : "Request details unresolved"),
            tertiary: `Evidence quality: ${x.confidence}`
          },
          {
            primary: x.evidence?.file || "Unknown file",
            secondary: x.evidence ? `Line ${x.evidence.line}, column ${x.evidence.column}` : "Location unknown"
          }
        ];
      }));
    table?.classList.add("url-evidence-table");
    const rows = [...(table?.querySelectorAll("tbody tr") || [])];
    rows.forEach((row, index) => { row.dataset.source = items[index].source; });
    const update = () => {
      let visible = 0;
      items.forEach((item, index) => {
        const kindMatches = kind.value === "all" || item.source ===
          (kind.value === "interactions" ? "source-call" : kind.value === "references" ? "reference" : kind.value);
        const matches = (!host.value || item.domain === host.value) && kindMatches &&
          (!query.value.trim() || rows[index].textContent.toLowerCase().includes(query.value.trim().toLowerCase()));
        rows[index].hidden = !matches;
        if (matches) visible++;
      });
      count.textContent = `${visible} of ${items.length}`;
    };
    for (const control of [query, host, kind]) control.addEventListener("input", update);
    update();
  });

  const security = details(output, `Confirmed issues (${securityFindings.length})`);
  security.id = "report-security";
  security.open = expandTechnical;
  renderWhenOpen(security, () => {
    const intro = document.createElement("div");
    intro.className = "security-intro";
    const note = document.createElement("p");
    note.textContent = "Findings include a completed validation test and its recorded result.";
    intro.append(note);
    const counts = document.createElement("div");
    counts.className = "security-counts";
    for (const [level, label] of [["high", "High priority"], ["medium", "Medium priority"]]) {
      const chip = document.createElement("span");
      chip.className = `security-count security-count-${level}`;
      const number = document.createElement("strong");
      number.textContent = String(securityFindings.filter(finding => finding.priority === level).length);
      chip.append(number, document.createTextNode(label));
      counts.append(chip);
    }
    intro.append(counts);
    security.append(intro);
    if (analysis.security_findings_truncated) {
      const warning = document.createElement("p");
      warning.className = "probe-warning";
      warning.textContent = "Finding list is truncated; see Analysis limits.";
      security.append(warning);
    }
    const groups = groupSecurityFindings(securityFindings);
    const filter = document.createElement("div");
    filter.className = "security-filter";
    const query = document.createElement("input");
    query.type = "search";
    query.placeholder = "Search code findings or file paths";
    query.setAttribute("aria-label", "Filter code security findings");
    const priority = document.createElement("select");
    priority.setAttribute("aria-label", "Filter by review priority");
    priority.add(new Option("All priorities", ""));
    priority.add(new Option("High priority", "high"));
    priority.add(new Option("Medium priority", "medium"));
    const count = document.createElement("span");
    count.className = "filter-count muted";
    count.setAttribute("aria-live", "polite");
    filter.append(query, priority, count);
    security.append(filter);
    const cards = [];
    for (const group of groups) {
      const finding = group.lead;
      const card = document.createElement("article");
      card.className = `security-finding ${finding.priority === "high" ? "security-finding-high" : ""}`;
      const top = document.createElement("div");
      top.className = "security-card-top";
      const headingBlock = document.createElement("div");
      headingBlock.className = "security-heading";
      const category = document.createElement("span");
      category.className = "security-category";
      category.textContent = finding.category || "Code pattern";
      const heading = document.createElement("h3");
      heading.textContent = finding.title;
      headingBlock.append(category, heading);
      const badges = document.createElement("div");
      badges.className = "security-badges";
      const tag = document.createElement("span");
      tag.className = `security-priority ${finding.priority === "high" ? "security-high" : ""}`;
      tag.textContent = `${finding.priority === "high" ? "High" : finding.priority === "medium" ? "Medium" : "General"} priority`;
      const locations = document.createElement("span");
      locations.className = "security-location-count";
      locations.textContent = `${group.findings.length} ${group.findings.length === 1 ? "location" : "locations"}`;
      badges.append(tag, locations);
      top.append(headingBlock, badges);
      const body = document.createElement("div");
      body.className = "security-card-body";
      const reasonBlock = document.createElement("div");
      reasonBlock.className = "security-detail";
      const reasonLabel = document.createElement("h4");
      reasonLabel.textContent = "Why it matters";
      const reason = document.createElement("p");
      reason.textContent = finding.why_review;
      reasonBlock.append(reasonLabel, reason);
      const verifyBlock = document.createElement("div");
      verifyBlock.className = "security-detail";
      const verifyLabel = document.createElement("h4");
      verifyLabel.textContent = "Remediation";
      const verify = document.createElement("p");
      verify.textContent = finding.what_to_verify;
      verifyBlock.append(verifyLabel, verify);
      body.append(reasonBlock, verifyBlock);
      const footer = document.createElement("div");
      footer.className = "security-card-footer";
      const evidence = document.createElement("div");
      evidence.className = "security-evidence";
      const evidenceLabel = document.createElement("h4");
      evidenceLabel.textContent = "Source location";
      const evidenceList = document.createElement("ul");
      for (const item of group.findings) {
        const li = document.createElement("li");
        const location = document.createElement("code");
        location.textContent = item.evidence?.file || "Unknown file";
        const position = document.createElement("span");
        position.className = "security-evidence-position";
        position.textContent = item.evidence ?
          `Line ${item.evidence.line ?? "?"} · column ${item.evidence.column ?? "?"}` :
          "Location unavailable";
        li.append(location, position);
        evidenceList.append(li);
      }
      evidence.append(evidenceLabel, evidenceList);
      const confidence = document.createElement("div");
      confidence.className = "security-confidence";
      const confidenceLabel = document.createElement("h4");
      confidenceLabel.textContent = "Validation";
      const confidenceText = document.createElement("p");
      confidenceText.textContent = [...new Set(group.findings.map(item => `${item.validation?.method || ""}. ${item.validation?.scope || ""}`).filter(Boolean))].join("; ") || "Not specified";
      confidence.append(confidenceLabel, confidenceText);
      footer.append(evidence, confidence);
      card.append(top, body, footer);
      if (typeof finding.reference_url === "string" &&
          finding.reference_url.startsWith("https://developer.chrome.com/docs/extensions/")) {
        const source = document.createElement("a");
        source.className = "security-doc-link";
        source.href = finding.reference_url;
        source.target = "_blank";
        source.rel = "noopener noreferrer";
        source.textContent = "Chrome documentation ↗";
        card.append(source);
      }
      security.append(card);
      cards.push(card);
    }
    const empty = document.createElement("p");
    empty.className = "security-empty muted";
    empty.hidden = true;
    empty.textContent = securityFindings.length ? "No code findings match these filters." :
      "No issues were confirmed.";
    security.append(empty);
    const update = () => {
      const term = query.value.trim().toLowerCase();
      let visibleFindings = 0;
      let visibleGroups = 0;
      groups.forEach((group, index) => {
        const matches = (!priority.value || group.lead.priority === priority.value) &&
          (!term || cards[index].textContent.toLowerCase().includes(term));
        cards[index].hidden = !matches;
        if (matches) {
          visibleFindings += group.findings.length;
          visibleGroups++;
        }
      });
      count.textContent = `${visibleFindings} of ${securityFindings.length} findings · ${visibleGroups} ${visibleGroups === 1 ? "pattern" : "patterns"}`;
      empty.hidden = visibleGroups > 0;
    };
    query.addEventListener("input", update);
    priority.addEventListener("change", update);
    update();
  });

  const validation = report.result.finding_validation;
  const observationSection = details(output, `Code check results (${codeObservations.length} checks)`);
  observationSection.id = "report-source-validation";
  renderWhenOpen(observationSection, () => {
    observationSection.append(reportElement("p", "muted", validation
      ? `${validation.tested_checks ?? validation.resolved_inputs} checks completed · ${validation.unable_to_test_checks ?? 0} not tested · ${validation.confirmed_findings ?? 0} issues confirmed · ${validation.unresolved_checks} results unclear.`
      : "This older report has no code-test results. Its code pattern matches are not counted as confirmed issues or included in the score."));
    observationSection.append(reportElement("p","validation-status-key","A completed test can still have an unclear result. “Input checked,” “Setting checked” and “Behavior tested” describe what was examined; they do not mean the extension is safe."));
    if(validation?.original_functions_tested)observationSection.append(reportElement("p","original-test-summary",
      `${validation.original_functions_tested} functions tested with sample inputs in ${validation.original_function_cases} cases. Chrome blocked code generation at ${validation.original_constructor_paths_blocked} original code locations.`));
    if(validation?.caller_trust_questions)observationSection.append(reportElement("p","caller-trust-summary",
      `Input sources: ${validation.caller_trust_resolved} identified · ${validation.caller_trust_constrained || 0} limited to known value types · ${validation.caller_trust_unresolved} unknown`));
    if(validation?.caller_routes_traced)observationSection.append(reportElement("p","caller-route-summary",
      `${validation.caller_routes_traced} sites with source callers traced · ${validation.caller_routes_observed ?? 0} sites with original function values observed in Chrome`));
    if(validation?.caller_guards_tested)observationSection.append(reportElement("p","caller-guard-summary",`${validation.caller_guards_tested} caller sites with native guard observations`));
    const callerProbes=report.result.chrome_probe?.security_validation?.caller_probes;
    const sampling=report.result.chrome_probe?.security_validation?.original_sites?.caller_diagnostic_sampling;
    if(callerProbes){
      const attempts=details(observationSection,`Caller path probes (${callerProbes.probes?.length || 0} attempts)`);
      attempts.classList.add("caller-probe-log");
      renderWhenOpen(attempts,()=>{
        attempts.append(reportElement("p","muted",callerProbes.scope));
        addTable(attempts,["Event","Delivery","Result"],(callerProbes.probes || []).map(p=>[
          p.kind==="page_dom" ? "Page DOM" : p.kind==="page_resource_iframe" ? "Packaged iframe" : p.kind==="extension_ui" ? "Extension UI" : p.kind==="page_ui" ? "Page UI" : "Page message",{primary:p.path || p.control || "Local document navigation",secondary:p.query_inputs?.length ? `URL inputs: ${p.query_inputs.map(q=>`${q.parameter} (${q.control})`).join(", ")}` : p.actions?.length ? p.actions.map(a=>`${a.element.label}: ${a.executed?"delivered":a.unavailable||"not delivered"}`).join(" · ") : ""},
          p.executed&&p.origin_verified ? p.mode==="ordinary_extension_event" ? "Native action in verified extension origin" : "Delivered on verified local origin" : p.unavailable || "Delivery not verified"]));
        if(callerProbes.deadline_reached)attempts.append(reportElement("p","validation-unavailable","The caller-probe deadline was reached; later planned events were not delivered."));
        if(callerProbes.resource_cleanup_stopped)attempts.append(reportElement("p","validation-unavailable","Further resource probes stopped because holder cleanup could not be verified."));
        if(callerProbes.ui_page_coverage?.length)addTable(attempts,["UI page","Controls selected","Coverage"],callerProbes.ui_page_coverage.map(p=>[p.path||"Private fixture",String(p.selected_controls),p.unavailable||"Document verified; controls selected for native input"]));
        if(sampling?.files?.some(file=>file.limit_reached))addTable(attempts,["Caller diagnostic sampling","Pauses","Result"],sampling.files.map(file=>[file.file,String(file.inspections),file.limit_reached ? "Further diagnostics skipped; sink breakpoint kept" : "Within per-file limit"]));
        if(callerProbes.runtime_errors?.length){
          attempts.append(reportElement("p","muted","Errors during browser input tests. Their causes have not been confirmed."));
          addTable(attempts,["Context","Observed error"],callerProbes.runtime_errors.map(error=>[error.context,{primary:error.message,secondary:error.source?.file ? `${error.source.file}:${error.source.line}:${error.source.column}` : "No source excerpt available"}]));
          if(callerProbes.runtime_errors_truncated)attempts.append(reportElement("p","validation-unavailable","More errors were reported than this list can hold."));
        }
      });
    }
    const list=reportElement("div","validation-records");
    for (const item of codeObservations) {
      const record=reportElement("details","validation-record");
      record.dataset.ruleId=item.rule_id;
      const summary=reportElement("summary");
      const tested=item.validation?.test_status === "tested";
      const flow=item.validation?.data_flow;
      const state=reportCheckStatus(item);
      record.dataset.result=state.key;
      summary.append(reportElement("span","",item.title),reportElement("strong","",state.result));
      record.append(summary,reportElement("code","validation-source",place(item.evidence)));
      const status=reportElement("dl","check-status");
      for(const [label,value] of [["Result",state.result],["Test",state.test]])
        status.append(reportElement("dt","",label),reportElement("dd","",value));
      record.append(status,reportElement("p","check-explanation",state.explanation));
      const notes=reportElement("details","check-technical-notes");
      notes.append(reportElement("summary","","Technical test notes"));
      for(const text of new Set([item.validation?.reason,item.validation?.test_note].filter(Boolean)))
        notes.append(reportElement("p","",text));
      if(notes.children.length>1)record.append(notes);
      const proof=item.validation?.runtime_test;
      if(flow){
        const panel=reportElement("section","data-flow-result");
        panel.append(reportElement("h4","","Sensitive-value dependency"),reportElement("p","",`Sources: ${(flow.sources||[]).map(s=>s.replaceAll('_',' ')).join(', ')||'Not established'}.`));
        panel.append(reportElement("p","muted","The canary test uses the source-bound data recipe and native browser operations. It does not run the original caller or read real private values."));
        if(flow.gaps?.length)panel.append(reportElement("p","validation-unavailable",`Could not trace: ${flow.gaps.map(g=>g.replaceAll('_',' ')).join('; ')}.`));
        if(proof?.actual?.primitive)panel.append(reportElement("p","",`Native test: ${proof.actual.primitive.replaceAll('_',' ')} · ${proof.actual.marker_preserved?'canary retained':'canary not retained'}.`));
        record.append(panel);
      }
      if (proof) {
        record.append(reportElement("p","muted",`Test: ${proof.test_id} · ${proof.scope || "Scoped offline test"}`));
        const evidence=reportElement("pre","validation-proof");evidence.textContent=JSON.stringify(proof.actual || {},null,2);record.append(evidence);
      }
      const expression=item.validation?.expression;
      const caller=item.validation?.caller_validation;
      if(caller){
        const sourceRef=caller.source_analysis_ref;
        const source=caller.source_analysis || (sourceRef?.model_version==="caller-source-reference-v1"&&sourceRef.source_sha256===item.validation?.analyzed_text_sha256&&sourceRef.source_sha256===item.validation?.caller_trust?.analyzed_text_sha256 ? item.validation.caller_trust : {});
        const panel=reportElement("section","caller-trust-result");
        panel.dataset.status=caller.status;
        const input=reportInputStatus(caller);
        panel.append(reportElement("h4","",`Input source: ${input.label}`),reportElement("p","",input.explanation));
        if(caller.reason){const note=reportElement("details","check-technical-notes");note.append(reportElement("summary","","Technical input notes"),reportElement("p","",caller.reason));panel.append(note);}
        if(caller.value_constraint){
          const proof=reportElement("details","input-control-evidence");proof.append(reportElement("summary","","Value construction checked"));
          renderWhenOpen(proof,()=>{proof.append(reportElement("p","muted",caller.value_constraint.scope));const code=reportElement("pre","validation-proof");code.textContent=JSON.stringify(caller.value_constraint.construction,null,2);proof.append(code);});panel.append(proof);
        }
        const attempt=caller.runtime_attempts;
        if(attempt)panel.append(reportElement("p","caller-test-coverage",attempt.status==="tested"
          ? `Browser input tests completed · ${attempt.ordinary_events_delivered} page events · ${attempt.extension_ui_events_delivered || 0} extension-screen events · ${attempt.source_scripts_verified} source files verified · ${attempt.source_site_hits} observations at this code location`
          : `Input path not tested · ${attempt.source_scripts_verified} source files verified`));
        const pathExecution=caller.path_execution;
        if(pathExecution){
          const section=details(panel,"Caller path checks");section.classList.add("caller-entry-tests");
          renderWhenOpen(section,()=>{
            section.append(reportElement("p","muted",pathExecution.scope));
            const siteCounts=Number.isInteger(pathExecution.startup_source_site_hits)
              ? `${pathExecution.startup_source_site_hits} startup / ${pathExecution.ordinary_source_site_hits} input probes`
              : String(pathExecution.source_site_hits);
            addTable(section,["Reviewed function entries","Source caller entries","Callback setup entries","False guards / measured","Sink observations"],[[String(pathExecution.reviewed_function_entries),String(pathExecution.caller_function_entries),String(pathExecution.callback_setup_entries||0),`${pathExecution.false_guards} / ${pathExecution.measured_guards}`,siteCounts]]);
            const native=originalSiteFor(item,report.result);
            const entries=(caller.caller_entries?.observations || []).flatMap(ref=>{const value=Number.isInteger(ref.index)?native?.entry_observations?.[ref.index]:null;return value&&ref.model_version==="caller-entry-reference-v1"&&ref.check_key===native.check_key&&ref.source_sha256===value.source_sha256?[value]:[];});
            if(entries.length)addTable(section,["Original function","Call depth","Phase","Observed position"],entries.map(e=>[e.role==="reviewed_function"?"Reviewed function":e.role==="callback_setup"?"Callback setup":"Source caller",e.role==="callback_setup"?"Setup only":e.call_depth??"Not recorded",e.phase,e.location?`${item.evidence.file}:${e.location.lineNumber+1}:${e.location.columnNumber+1}`:"Unavailable"]));
            else section.append(reportElement("p","validation-unavailable","No function-entry breakpoint was hit on these paths."));
          });
        }
        const blockers=source.blockers || [];
        const routes=item.validation?.caller_trust?.routes;
        const transfers=caller.runtime_routes?.observations || [];
        const control=routes?.input_control;
        if(control){
          const section=reportElement("details","input-control-evidence");section.append(reportElement("summary","",`Caller input · ${control.sources?.length || 0} source dependencies`));
          renderWhenOpen(section,()=>{
            section.append(reportElement("p","muted",control.scope));
            section.append(reportElement("p","caller-test-coverage",`${control.truncated ? "Traversal incomplete" : "Supported traversal finished"} · ${control.states_visited ?? 0} value states · ${control.parameter_substitution_states ?? 0} parameter routes · ${control.projection_steps ?? 0} summary steps`));
            const labels={document_or_window_dependency:"Document/window dependency",module_api_caller:"Module API caller supplies input",caller_parameter:"Caller supplies parameter",caller_object_property:"Caller supplies property",packaged_literal:"Packaged literal",packaged_function_source:"Packaged function source",packaged_object_structure:"Packaged object structure",property_not_declared:"Property absent from this declaration",opaque_producer:"Unresolved producer",global_or_unresolved_binding:"Global or unresolved binding",unsupported_input_shape:"Unsupported expression",computed_property_selection:"Computed property selection"};
            const at=point=>`${item.evidence?.file || ""}:${(point?.line ?? 0)+1}:${(point?.column ?? 0)+1}`;
            addTable(section,["Possible controller","Dependency","Source"],(control.sources || []).map(source=>[source.controller || labels[source.kind] || source.kind,{primary:source.expression,secondary:source.property_path?.join(" → "),tertiary:source.exports?.length ? `Export: ${source.exports.join(", ")} · argument ${(source.parameter_index ?? 0)+1}` : source.function_signature},at(source.location)]));
            addTable(section,["Backward step","Source expression"],(control.evidence || []).map(step=>[step.kind,{primary:step.expression,secondary:at(step.location)}]));
            if(control.api_inputs?.length){
              const apis=reportElement("details","api-input-evidence");apis.append(reportElement("summary","",`Exported API inputs · ${control.api_inputs.length}`));
              renderWhenOpen(apis,()=>{
                for(const api of control.api_inputs){
                  const card=reportElement("article","api-input-card");card.append(reportElement("h5","",`${api.exports.join(", ")} · argument ${api.parameter_index+1}`));
                  card.append(reportElement("p","muted",`Defined at ${at(api.function)}. ${api.coverage}`));
                  if(api.known_callers?.length)addTable(card,["Supplied argument","Call site and caller"],api.known_callers.map(call=>[call.argument,{primary:at(call.location),secondary:`Caller function: ${at(call.caller_function)}`} ]));
                  else card.append(reportElement("p","validation-unavailable",api.reference_audit?.callback_site_count ? "Passed as an iteration callback; see its registration and input route." : "No supported packaged direct call sites found."));
                  const controllers=(api.controller_indices || []).filter(index=>Number.isInteger(index)&&index>=0).map(index=>control.sources?.[index]).filter(Boolean);
                  addTable(card,["Possible controller on this API path","Dependency","Source"],controllers.map(source=>[source.controller || labels[source.kind] || source.kind,{primary:source.expression,secondary:source.property_path?.join(" → ")},at(source.location)]));
                  const audit=api.reference_audit || (api.reference_audit_ref?.model_version === "export-reference-audit-reference-v1" ? report.result.analysis?.reference_audits?.[api.reference_audit_ref.sha256] : null);
                  if(audit){
                    const uses=reportElement("details","api-reference-audit");uses.append(reportElement("summary","",`Namespace use audit · ${audit.namespace_read_count} reads inspected`));
                    uses.append(reportElement("p","muted",audit.scope));
                    addTable(uses,["Namespace read","Relation to this export","Source"],(audit.namespace_reads || []).map(read=>[read.expression,read.property==null ? "Computed property · unresolved" : read.matches_tracked_property ? "Tracked property" : `Other property: ${read.property}`,at(read.location)]));
                    if(audit.callback_sites?.length)addTable(uses,["Callback registration","Source"],audit.callback_sites.map(call=>[call.expression,at(call.location)]));
                    if(audit.call_sites?.length)addTable(uses,["Supported API caller","Source"],audit.call_sites.map(call=>[call.expression,at(call.location)]));
                    addTable(uses,["Unmodeled transfer","Source"],(audit.unmodeled_uses || []).map(use=>[use.expression,at(use.location)]));
                    if(audit.truncated || audit.evidence_truncated)uses.append(reportElement("p","validation-unavailable",audit.truncated ? "Namespace traversal stopped at a bound." : "Read samples reached the display limit; the inspected count includes the remaining reads."));
                    card.append(uses);
                  }
                  apis.append(card);
                }
                if(control.api_evidence_truncated)apis.append(reportElement("p","validation-unavailable","Additional API records or call sites reached the evidence limit."));
              });section.append(apis);
            }
            if(control.computed_selections?.length)addTable(section,["Computed selection","Source keys","Source"],control.computed_selections.map(selection=>[{primary:`${selection.owner_expression}[${selection.key_expression}]`,secondary:selection.property_path?.join(" → ")},selection.key_candidates?.length ? selection.key_candidates.join(", ") : "Runtime key unresolved · declared candidates traced",at(selection.location)]));
            if(control.callback_routes?.length)addTable(section,["Callback route","Input receiver","Source"],control.callback_routes.map(route=>[{primary:route.method,secondary:`Callback: ${at(route.callback)}`},route.receiver,at(route.location)]));
            if(control.producer_summaries?.length)addTable(section,["Producer summary","Selected fields","Traversal"],control.producer_summaries.map(summary=>[at(summary.function),summary.property_path.join(" → "),{primary:summary.truncated ? "Incomplete" : "Supported summary finished",secondary:`${summary.dependencies} dependency candidates`}]));
            if(routes.producer_value_recipes?.length){
              const native=originalSiteFor(item,report.result);
              const measured=(caller.producer_tests?.observations || []).flatMap(ref=>{const value=Number.isInteger(ref.index)?native?.producer_observations?.[ref.index]:null;return value&&ref.model_version==="producer-value-reference-v1"&&ref.check_key===native.check_key&&ref.source_sha256===value.source_sha256?[value]:[];});
              section.append(reportElement("h5","","Producer value tests"),reportElement("p","muted",caller.producer_tests?.scope || "No local value was captured."));
              addTable(section,["Producer","Local result","Measured path"],measured.map(value=>[{primary:value.producer_expression,secondary:at(value.producer_site?.start)},{primary:`${value.result_expression}: ${value.value.value_subtype || value.value.value_type}`,secondary:value.projection_status.replaceAll("_"," ")},value.property_chain.length?value.property_chain.map(step=>`${step.property}: ${step.state.value_type} / ${step.state.lookup_kind}`).join(" → "):"No property read"]));
              if(native?.producer_attempts?.length)addTable(section,["Producer test attempt","Source"],native.producer_attempts.map(attempt=>[attempt.status.replaceAll("_"," "),at(attempt.source_site?.start)]));
              if(!measured.length)section.append(reportElement("p","validation-unavailable","These local values were not observed during browser input tests."));
            }
            const selections=originalSiteFor(item,report.result);
            if(routes.computed_selection_recipes?.length){
              const snapshots=selections?.selection_observations || [];
              section.append(reportElement("h5","","Computed selection tests"));
              section.append(reportElement("p","muted",snapshots.length ? `${snapshots.length} passive snapshots. Each snapshot shows a key and property value. Callback execution is checked separately.` : `${selections?.selection_breakpoint_installs || 0} source breakpoints installed; no native selection snapshot was obtained.`));
              if(snapshots.length)addTable(section,["Selection observed","Selected path","Native result","Source"],snapshots.map(snapshot=>[{primary:`${snapshot.owner_expression}[${JSON.stringify(snapshot.property)}]`,secondary:`Key expression: ${snapshot.key_expression}`},{primary:snapshot.property_path?.join(" → ") || "Selected value",secondary:(snapshot.projection_status || "not recorded").replaceAll("_"," ")},{primary:(snapshot.property_chain?.at(-1)?.state || snapshot.selected)?.value_type || "Unknown",secondary:snapshot.callback_target?.matches_original_function ? "Callback reference matches original function" : (snapshot.property_chain?.at(-1)?.state || snapshot.selected)?.lookup_kind},at(snapshot.source_site?.start)]));
              const pathSteps=snapshots.flatMap(snapshot=>(snapshot.property_chain || []).map(step=>[`${snapshot.owner_expression}[${JSON.stringify(snapshot.property)}] → ${step.property}`,{primary:step.state.value_type,secondary:step.state.lookup_kind},at(snapshot.source_site?.start)]));
              if(pathSteps.length)addTable(section,["Property inspected","Descriptor state","Source"],pathSteps);
              if(selections?.selection_attempts?.length)addTable(section,["Test attempt","Source"],selections.selection_attempts.map(attempt=>[attempt.status.replaceAll("_"," "),at(attempt.source_site?.start)]));
            }
            if(control.source_evidence_truncated)section.append(reportElement("p","validation-unavailable","Dependency samples reached the display limit. Source kinds and traversal counters include the remaining work."));
            if(control.property_overrides?.length)addTable(section,["Possible property override","Owner relation","Source"],control.property_overrides.map(write=>[{primary:`${write.owner_expression}.${write.property}`,secondary:write.value_expression},write.owner_link,at(write.location)]));
            if(control.upstream_queries?.length)addTable(section,["Upstream lookup issued","Callers","Traversal"],control.upstream_queries.map(query=>[at(query.function),String(query.callers),query.truncated ? "Stopped at a bound" : "Supported traversal complete"]));
            if(control.open_boundaries?.length){const list=reportElement("ul","caller-blockers");control.open_boundaries.forEach(text=>list.append(reportElement("li","",text)));section.append(list);}
            if(control.truncated)section.append(reportElement("p","validation-unavailable","Input tracing stopped at a bound. Other sources may remain."));
          });panel.append(section);
        }
        const originalSite=originalSiteFor(item,report.result);
        if(routes?.property_write_recipes?.length){
          const section=reportElement("details","property-ownership-evidence");
          const ownership=(caller.property_ownership?.observations || []).flatMap(ref=>{
            const match=Number.isInteger(ref.index)?originalSite?.owner_matches?.[ref.index]:null;
            const write=match&&originalSite?.write_observations?.[match.write_index];
            return match&&write&&ref.check_key===originalSite?.check_key&&ref.source_sha256===match.source_sha256&&match.source_sha256===write.source_sha256?[{match,write}]:[];
          });
          section.append(reportElement("summary","",`Property owners · ${ownership.length} matched`));
          renderWhenOpen(section,()=>{
            section.append(reportElement("p","muted",caller.property_ownership?.scope || "No object match is available."));
            const describe=value=>value?.value_type==="string"?`string (${value.string_length} characters)`:value?.value_subtype==="null"?"null":value?.value_type || "Not measured";
            addTable(section,["Candidate assignment","Owner comparison","Property snapshots"],ownership.map(({match,write})=>[{primary:`${write.owner_expression}.${write.property} = ${write.value_expression}`,secondary:`${item.evidence?.file}:${write.location.lineNumber+1}:${write.location.columnNumber+1}`},"Same object at the caller guard",{primary:`Statement: ${describe(write.property_snapshot)}`,secondary:`Caller guard: ${describe(match.current)}`,tertiary:write.native_value_owner ? `RHS owner: native ${write.native_value_owner.node_name} · ${write.native_value_owner.child_count ?? "unknown"} child nodes` : "RHS owner not established"}]));
            section.append(reportElement("p","muted",`${originalSite?.write_observations?.length || 0} candidate statement snapshots recorded. A statement snapshot can be before or after the assignment; it does not prove the assignment ran.`));
            if(!ownership.length)section.append(reportElement("p","validation-unavailable","This run did not connect a candidate assignment owner to the inspected caller object."));
          });panel.append(section);
        }
        const guards=(caller.caller_guards?.observations || []).flatMap(guard=>{
          if(!guard || typeof guard!=="object")return [];
          if(guard.model_version!=="caller-guard-reference-v1")return [guard];
          const measured=Number.isInteger(guard.index) ? originalSite?.guard_observations?.[guard.index] : null;
          return measured && guard.check_key===originalSite?.check_key && guard.source_sha256===measured.source_sha256 ? [{...measured,value_function_source:guard.value_function_source_verified===true?measured.value_function_source:null}] : [];
        });
        if(routes?.guard_recipes?.length){
          const section=reportElement("details","caller-guard-evidence");section.append(reportElement("summary","",`Caller guard tests · ${guards.length} ${guards.length===1 ? "observation" : "observations"}`));
          renderWhenOpen(section,()=>{
            if(guards.length)section.append(reportElement("p","muted",caller.caller_guards?.scope || "Guard observations apply to the inspected object and phase."));
            const value=g=>g.lookup_kind==="absent" ? "Absent · prototype chain closed" : `${g.lookup_kind==="prototype_data" ? "Inherited" : "Own"} ${g.value_subtype==="null" ? "null" : g.value_type} value · getter not invoked`;
            addTable(section,["Guard requirement","Measured property","Clause at inspection","Combined condition","Function source"],guards.map(g=>[`${g.owner_expression}.${g.property} must be falsy`,value(g),g.clause_satisfied ? "Condition met" : "Condition not met",typeof g.condition_satisfied==="boolean" ? {primary:g.condition_satisfied ? "True" : "False",secondary:g.condition} : "Not measured in this report",g.value_function_source?{primary:`${g.value_function_source.file}:${g.value_function_source.location.line+1}:${g.value_function_source.location.column+1}`,secondary:`SHA-256 ${g.value_function_source.source_sha256}`} : "Not established"]));
            if(!guards.length)section.append(reportElement("p","validation-unavailable","This condition was found in the code but was not measured in Chrome."));
          });panel.append(section);
        }
        if(routes?.predicate_recipes?.length){
          const measured=(caller.caller_predicates?.observations || []).flatMap(ref=>{
            const value=Number.isInteger(ref.index)?originalSite?.predicate_observations?.[ref.index]:null;
            return value&&ref.check_key===originalSite?.check_key&&ref.source_sha256===value.source_sha256?[value]:[];
          });
          const section=reportElement("details","caller-predicate-evidence");section.append(reportElement("summary","",`Caller branch tests · ${measured.length} ${measured.length===1 ? "measurement" : "measurements"}`));
          renderWhenOpen(section,()=>{
            section.append(reportElement("p","muted",caller.caller_predicates?.scope || "No branch result is available."));
            const description=value=>value.value_subtype==="null"?"null":value.value_type==="string"?`string (${value.string_length} characters)`:value.value_type==="boolean"?String(value.primitive_value):value.value_type==="number"?String(value.number_token ?? value.number_value):value.value_type;
            addTable(section,["Source condition","Measured binding","Result"],measured.map(value=>[value.condition,`${value.expression}: ${description(value)}`,value.condition_satisfied?"True · branch allowed at inspection":"False · this call was skipped"]));
            if(measured.some(value=>!value.condition_satisfied))section.append(reportElement("p","caller-stop-reason","A measured condition was false. The reviewed call is in its true branch, so that activation did not reach it."));
            if(!measured.length)section.append(reportElement("p","validation-unavailable","The condition was not measured in this run."));
          });panel.append(section);
        }
        if(routes){
          const sourceRoutes=reportElement("details","caller-route-evidence");
          sourceRoutes.append(reportElement("summary","",`Module, options and callback routes · ${routes.caller_count ?? 0} ${routes.caller_count===1 ? "caller" : "callers"}`));
          renderWhenOpen(sourceRoutes,()=>{
            sourceRoutes.append(reportElement("p","muted",routes.scope));
            const at=point=>`${item.evidence?.file || ""}:${(point?.line ?? 0)+1}:${(point?.column ?? 0)+1}`;
            const labels={module_export:"Module export",module_export_getter:"Export getter",module_import:"Module import",binding_alias:"Binding alias",callback_parameter:"Callback parameter",options_parameter:"Options parameter",callback_or_owner_store:"Stored function or owner",callback_array:"Array of callbacks",array_callback_dispatch:"Array callback dispatch",ordered_option_merge:"Ordered option merge",enumerated_option_copy:"Enumerated option copy",object_property:"Object property",object_spread:"Object spread",source_caller:"Source caller"};
            addTable(sourceRoutes,["Caller expression","Source"],(routes.callers || []).map(entry=>[entry.expression,at(entry.location)]));
            const upstream=routes.reachability;
            if(upstream){
              sourceRoutes.append(reportElement("p","muted",`Upstream trace: ${upstream.functions?.length || 0} functions. ${upstream.truncated ? "Some paths remain incomplete." : "Supported paths traced."}`));
              addTable(sourceRoutes,["Call depth","Caller expression","Call site"],(upstream.edges || []).map(edge=>[String(edge.depth),edge.expression,at(edge.call_site)]));
              if(upstream.stop_reasons?.length)sourceRoutes.append(reportElement("p","validation-unavailable",upstream.stop_reasons.join(" · ")));
            }
            if(routes.first_caller_input){
              sourceRoutes.append(reportElement("p","muted",routes.first_caller_input.scope));
              addTable(sourceRoutes,["First caller input dependency","Source"],(routes.first_caller_input.steps || []).map(step=>[{primary:step.expression,secondary:step.kind+(step.mutated ? " · multiple assignments" : "")},at(step.location)]));
            }
            addTable(sourceRoutes,["Transfer","Code excerpt and source"],(routes.source_routes || []).map(edge=>[labels[edge.kind] || edge.kind,{primary:edge.expression,secondary:at(edge.location),tertiary:edge.property_path?.length ? `Property: ${edge.property_path.join(" → ")}` : "Function reference"}]));
            const additional=(routes.source_routes || []).flatMap(edge=>(edge.additional_locations || []).map(location=>[labels[edge.kind] || edge.kind,at(location)]));
            if(additional.length)addTable(sourceRoutes,["Grouped reference","Additional source location"],additional);
            if(routes.open_boundaries?.length){const boundaries=reportElement("ul","caller-blockers");routes.open_boundaries.forEach(reason=>boundaries.append(reportElement("li","",reason)));sourceRoutes.append(boundaries);}
            if(routes.truncated)sourceRoutes.append(reportElement("p","validation-unavailable","The trace stopped at a limit or unsupported code. More callers may exist."));
            if(routes.evidence_truncated)sourceRoutes.append(reportElement("p","validation-unavailable","Traversal coverage and displayed evidence have separate limits; some source records were omitted from this report."));
          });panel.append(sourceRoutes);
          panel.append(reportElement("p","caller-transfer-status",transfers.length ? `${transfers.length} original function ${transfers.length===1 ? "value" : "values"} observed at transfer sites during startup or ordinary page events` : "No original function value observed on these routes during startup or ordinary page events"));
        }
        if(transfers.length){
          const evidence=reportElement("details","caller-route-observations");evidence.append(reportElement("summary","","Observed function-transfer evidence"));
          renderWhenOpen(evidence,()=>{
            evidence.append(reportElement("p","muted",caller.runtime_routes.scope));
            addTable(evidence,["Transfer","Execution","Original source"],transfers.map(entry=>[entry.kind,entry.phase==="baseline" ? "Normal startup" : "Ordinary page event",`${item.evidence?.file || ""}:${(entry.function_location?.lineNumber ?? 0)+1}:${(entry.function_location?.columnNumber ?? 0)+1}`]));
            const raw=reportElement("pre","caller-route-observation-proof");raw.textContent=JSON.stringify(transfers,null,2);evidence.append(raw);
          });panel.append(evidence);
        }
        if(blockers.length){
          const list=reportElement("ul","caller-blockers");
          blockers.forEach(text=>list.append(reportElement("li","",text)));
          panel.append(list);
        }
        const callers=reportElement("details","caller-source-evidence");
        callers.append(reportElement("summary","",`Source callers and references · lexical pass · ${source.direct_caller_count ?? 0} direct · ${(source.escapes || []).length} open references`));
        renderWhenOpen(callers,()=>{
          callers.append(reportElement("p","muted",source.scope));
          const location=entry=>`${item.evidence?.file || ""}:${(entry.location?.line ?? 0)+1}:${(entry.location?.column ?? 0)+1}`;
          addTable(callers,["Reference","Source","Result"],[
            ...(source.direct_callers || []).map(entry=>[entry.expression,location(entry),"Direct lexical caller"]),
            ...(source.escapes || []).map(entry=>[entry.expression,location(entry),entry.reason])]);
          if(source.index_complete===false)callers.append(reportElement("p","validation-unavailable","Caller index is incomplete; coverage cannot be closed."));
        });
        panel.append(callers);
        if(caller.witness){
          const proof=reportElement("details","caller-witness");proof.append(reportElement("summary","","Page-to-input flow evidence"));
          renderWhenOpen(proof,()=>{const raw=reportElement("pre","caller-witness-proof");raw.textContent=JSON.stringify({probe:caller.probe,witness:caller.witness},null,2);proof.append(raw);});panel.append(proof);
        }
        record.append(panel);
      }
      const followup=item.validation?.followup;
      if(followup){
        const summary=reportElement("section","original-path-result");
        summary.append(reportElement("h4","",followup.original_function_tested ? `Function tested with sample inputs · ${followup.completed_cases} ${followup.completed_cases===1 ? "case" : "cases"}` : "Function test not completed"),
          reportElement("p","",followup.constructor_blocked_at_original_site ? "Chrome's script policy (CSP) blocked code generation in the tested string, DOM-element and selector cases." : followup.execution_question),
          reportElement("p","muted",followup.scope));
        const original=originalSiteFor(item,report.result);
        if(original){
          const tests=reportElement("details","original-tests");tests.append(reportElement("summary","","Original-function test evidence"));
          renderWhenOpen(tests,()=>{
            addTable(tests,["Case","Measured result"],(original.replays || []).map(test=>[test.test,test.unavailable ||
              (test.exception ? `${test.exception.name}: ${test.exception.message?.split('\n')[0] || ""}` :
                `${test.result?.returned_type || "unknown"}${test.result?.value!=null ? `: ${test.result.value}` : ""}`)]));
            const raw=reportElement("pre","validation-proof original-function-proof");raw.textContent=JSON.stringify(original,null,2);tests.append(raw);
          });
          summary.append(tests);
        }
        record.append(summary);
      }
      const trace=item.validation?.source_context;
      if(trace){
        const section=reportElement("details","input-source-trace");section.append(reportElement("summary","","Local input trace and containing function"));
        renderWhenOpen(section,()=>{
          section.append(reportElement("p","muted",trace.scope));
          addTable(section,["Source operation","Value or expression"],(trace.edges || []).map(edge=>[edge.target || edge.kind,edge.value || edge.expression]));
          if(trace.function?.source){const code=reportElement("pre","validation-expression");code.textContent=trace.function.source;section.append(code);}
          if(trace.truncated)section.append(reportElement("p","muted","Trace reached its size limit; additional operations were not recorded."));
        });record.append(section);
      }
      if(expression)record.append(reportElement("pre","validation-expression",expression));
      const sha=item.validation?.analyzed_text_sha256 || item.validation?.file_sha256;
      if(sha)record.append(reportElement("p","muted mono",`Analyzed text SHA-256: ${sha}`));
      list.append(record);
    }
    observationSection.append(list);
    // Keep a compact factual index for export and table-based report tooling.
    addTable(observationSection,["Code check","Result","Test","Source"],codeObservations.map(item=>{const state=reportCheckStatus(item);return [item.title,state.result,state.test,place(item.evidence)];}));
  });

  const permissions = details(output, `Declared permissions (${permissionFacts.length})`);
  permissions.id = "report-permissions";
  renderWhenOpen(permissions, () => {
    if (analysis.permissions_truncated) permissions.append("Declaration list is truncated.");
    addTable(permissions, ["Permission or scope", "Status", "Declaration", "Source"],
      permissionFacts.map(x => [x.permission, x.level, x.reason, place(x.evidence)]));
  });

  const siteScopes = details(output, `Manifest site scopes (${scopes.length})`);
  renderWhenOpen(siteScopes, () => {
    if (analysis.site_scopes_truncated) siteScopes.append("Scope list is truncated.");
    addTable(siteScopes, ["Pattern", "Domain pattern", "Scope", "Source"],
      scopes.map(x => [x.pattern, x.domain_pattern, x.scope_kind, place(x.evidence)]));
  });

  const manifestSection = details(output, `Manifest declarations (${manifestDetails.length})`);
  manifestSection.id = "report-manifest";
  renderWhenOpen(manifestSection, () => {
    if (analysis.manifest_details_truncated) manifestSection.append("Manifest declaration list is truncated.");
    addTable(manifestSection, ["Category", "Declared value", "Source"],
      manifestDetails.map(x => [x.category, x.value, place(x.evidence)]));
  });

  const apiSection = details(output, `Privileged API call sites (${apiUses.length})`);
  renderWhenOpen(apiSection, () => {
    if (analysis.api_uses_truncated) apiSection.append("Call list is truncated.");
    addTable(apiSection, ["API", "Related permission", "Confidence", "Source"],
      apiUses.map(x => [x.api, x.related_permission, x.confidence, place(x.evidence)]));
  });

  const entrySection = details(output, `Manifest entry points (${entryPoints.length})`);
  renderWhenOpen(entrySection, () => {
    if (analysis.entry_points_truncated) entrySection.append("Entry point list is truncated.");
    addTable(entrySection, ["Path", "Role", "Source"],
      entryPoints.map(x => [x.path, x.role, place(x.evidence)]));
  });

  const rulesSection = details(output, `Packaged network rules (${networkRules.length})`);
  renderWhenOpen(rulesSection, () => {
    if (analysis.network_rules_truncated) rulesSection.append("Rule list is truncated.");
    addTable(rulesSection, ["Rule ID", "Action", "Condition", "Action details", "Enabled in manifest", "Source"],
      networkRules.map(x => [x.rule_id, x.action, x.condition,
        x.action_detail + (x.detail_truncated ? " [details truncated]" : ""),
        x.enabled_in_manifest ? "Yes" : "No", place(x.evidence)]));
  });

  const libraries = details(output, `Libraries and packages (${analysis.libraries.length})`);
  libraries.id = "report-software";
  renderWhenOpen(libraries, () => {
    if (analysis.libraries_truncated) libraries.append("Finding list is truncated.");
    addTable(libraries, ["Name", "Version", "License", "Confidence", "Source"],
      analysis.libraries.map(x => [x.name, x.version, x.license, x.confidence, place(x.evidence)]));
  });

  const componentSection = details(output, `Packaged binary and archive components (${components.length})`);
  renderWhenOpen(componentSection, () => {
    if (analysis.components_truncated) componentSection.append("Component list is truncated.");
    addTable(componentSection, ["Path", "Type", "Bytes", "Confidence", "Source"],
      components.map(x => [x.path, x.kind, x.bytes, x.confidence, place(x.evidence)]));
  });

  const limits = details(output, `Analysis limits (${analysis.limitations.length})`);
  limits.id = "report-limits";
  renderWhenOpen(limits, () => {
    if (analysis.limitations_truncated) limits.append("Additional limitations were omitted by the report limit.");
    const list = document.createElement("ul");
    for (const text of analysis.limitations) {
      const li = document.createElement("li");
      li.textContent = text;
      list.append(li);
    }
    limits.append(list);
  });

  const files = details(output, `Archive files (${analysis.file_count})`);
  files.id = "report-files";
  renderWhenOpen(files, () => {
    if (analysis.file_results_truncated) {
      const note = document.createElement("p");
      note.textContent = "File list is truncated in this report.";
      files.append(note);
    }
    addTable(files, ["Path", "Uncompressed bytes"], analysis.files.map(x => [x.path, x.bytes]));
  });
  apiSection.id = "report-apis";
  setupReportWorkspace(report, [
    {label:"Overview",section:hero},
    {label:"Suspicion score",section:hero.querySelector("#security-assessment")},
    {label:"Security guidance",section:hero.querySelector("#security-guidance"),count:matchedGuidanceControls(report.result.security_assessment?.guidance).length},
    {label:"Confirmed issues",section:security,count:securityFindings.length},
    {label:"Code check results",section:observationSection,count:codeObservations.length},
    {label:"Chrome behavior",section:chromeProbe,count:observedRequests.length},
    ...(chromeProbe ? [{label:"Runtime errors",section:chromeProbe,target:"runtime-error-review",count:errorCount ?? 0}] : []),
    {label:"JavaScript test",section:offlineProbe},
    {label:"Network",section:urls,count:analysis.urls.length},
    {label:"Permissions",section:permissions,count:permissionFacts.length},
    {label:"Manifest",section:manifestSection},
    {label:"Browser APIs",section:apiSection,count:apiUses.length},
    {label:"Software",section:libraries,count:analysis.libraries.length},
    {label:"Files",section:files,count:analysis.file_count},
    {label:"Metadata",section:metadata},
    {label:"Analysis limits",section:limits,count:analysis.limitations.length}
  ]);
}

function renderAcquisition(report) {
  const hero = document.createElement("section");
  hero.className = "panel report-hero";
  const heading = document.createElement("h2");
  heading.textContent = report.item.name || "Extension";
  const note = document.createElement("p");
  note.className = "summary";
  note.textContent = "This older report checked archive retrieval only. It contains no code analysis.";
  const download = document.createElement("button");
  download.id = "download-json";
  download.type = "button";
  download.className = "secondary";
  download.textContent = "Download report JSON";
  download.addEventListener("click", () => downloadReport(report));
  hero.append(heading, note, download);
  output.append(hero);
  const metadata = details(output, "Archive and capture metadata");
  metadata.open = true;
  addFields(metadata, [
    ["Extension", report.item.name],
    ["Extension ID", report.item.id],
    ["Capture time", displayDate(report.captured_at_ms || report.captured_at)],
    ["Check completed", displayDate(report.completed_at_ms || report.completed_at)],
    ["CRX size", `${report.result.bytes} bytes`],
    ["SHA-256", report.result.sha256],
    ["Temporary CRX", "Discarded after check"]
  ]);
}

async function loadReport() {
  if (!id || !/^(?:[0-9a-f]{32}|[0-9a-f-]{36})$/.test(id)) {
    output.textContent = "Invalid report ID.";
    return;
  }
  if (!previewReport) {
    try {
      const saved = await chrome.storage.local.get("ui_preferences");
      expandTechnical = saved.ui_preferences?.reportView === "technical";
      reportMode = saved.ui_preferences?.reportView === "technical" ? "advanced" : "standard";
      dateFormat = saved.ui_preferences?.dateFormat === "utc" ? "utc" : "local";
    } catch { /* Keep readable defaults if preferences are unavailable. */ }
  }
  if(localPreview)try{reportMode=localStorage.getItem("crx_report_view")==="advanced"?"advanced":"standard";}catch{}
  const requestedView=new URLSearchParams(location.search).get("view");
  if(["standard","advanced"].includes(requestedView))reportMode=requestedView;
  else if(location.hash&&!["#report-overview","#report-standard"].includes(location.hash))reportMode="advanced";
  try {
    let report = previewReport || await hostMessage("get_report", { data: { id } }).catch(async error => {
      const records = await chrome.storage.local.get(id);
      if (!records[id]) throw error;
      return records[id];
    });
    if (!report) {
      output.textContent = "Report not found.";
      return;
    }
    const canonicalReport=report;
    report=structuredClone(canonicalReport);
    await expandSourceEvidence(report.result);
    canonicalReports.set(report,canonicalReport);
    output.replaceChildren();
    if (report.kind === "dynamic_analysis") document.querySelector(".header-note").textContent = "Code and offline Chrome activity.";
    document.title = `${report.item?.name || "Analysis report"} · CRX Local Analyzer`;
    if (["static_analysis", "dynamic_analysis"].includes(report.kind) && report.result?.analysis) renderStatic(report);
    else if (report.kind === "acquisition_check") renderAcquisition(report);
    else output.textContent = "This report format is not supported by this UI.";
  } catch (error) { output.textContent = error.message; }
}
loadReport();
