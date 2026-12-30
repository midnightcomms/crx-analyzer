"use strict";
// Trusted controller, loaded only inside the existing offline namespace. Replay
// source comes from the sandboxed AST worker and is bound to the original file.
const fs = require("node:fs");
const path = require("node:path");
const {createHash,randomBytes} = require("node:crypto");
const nativeApiValidators=require("./offline_native_api_validators.js");
const MODEL = "security-validators-v1";
const wait = ms => new Promise(resolve=>setTimeout(resolve,ms));
const digest = value => createHash("sha256").update(value).digest("hex");
const key = c => `${c.rule_id}:${c.evidence?.file}:${c.evidence?.line}:${c.evidence?.column}`;
function readPlan(extensionPath, expectedId) {
  const planPath=fs.existsSync("/input/validation-plan.json") ? "/input/validation-plan.json" : !expectedId && path.join(extensionPath,"validator-fixture-plan.json");
  if (!planPath || !fs.existsSync(planPath)) return {model_version:MODEL,checks:[]};
  if (fs.statSync(planPath).size>512000) throw new Error("Validation plan exceeds limit");
  const plan=JSON.parse(fs.readFileSync(planPath,"utf8"));
  if (plan.model_version!==MODEL || !Array.isArray(plan.checks) || plan.checks.length>150 || plan.caller_probes!=null && (!Array.isArray(plan.caller_probes) || plan.caller_probes.length>20) || expectedId && plan.extension_id!==expectedId) throw new Error("Validation plan identity mismatch");
  return plan;
}
function checkedSource(root, check) {
  const file=check.evidence?.file;
  if(typeof file!=="string" || file.length>256 || file.includes("\\") || file.startsWith("/") || file.split("/").some(s=>!s || s==="." || s==="..")) throw new Error("Unsafe validator source path");
  const candidate=file==="manifest.json" && fs.existsSync("/work/original-manifest.json") ? "/work/original-manifest.json" : path.join(root,file);
  const real=fs.realpathSync(candidate);
  if(real!=="/work/original-manifest.json" && !real.startsWith(fs.realpathSync(root)+"/")) throw new Error("Validator source escaped workspace");
  if(fs.statSync(real).size>10*1024*1024) throw new Error("Validator source exceeds limit");
  const bytes=fs.readFileSync(real);
  if(digest(bytes)!==check.validation?.analyzed_text_sha256) throw new Error("Validator source hash mismatch");
  return bytes.toString("utf8");
}
function permissiveScriptSources(policy) {
  const directives=new Map();
  for(const part of policy.split(';')) {
    const [name,...tokens]=part.trim().split(/[\t\n\f\r ]+/);
    if(name&&!directives.has(name.toLowerCase()))directives.set(name.toLowerCase(),tokens);
  }
  const base=directives.get('script-src')??directives.get('default-src')??[];
  return [...new Set([base,directives.get('script-src-elem')??base,directives.get('script-src-attr')??base].flat().filter(token=>
    ["'unsafe-eval'","'unsafe-inline'",'*'].includes(token)||/^(?:https?|data|blob):/i.test(token)))];
}
const FLOW_RULES=new Set(['sensitive_network','sensitive_storage','sensitive_dom','sensitive_page_objects']);
function verifyFlowRecipe(source,recipe,rule) {
  if(!FLOW_RULES.has(rule)||recipe.model_version!=='owasp-data-flow-v1'||!Array.isArray(recipe.gaps))throw new Error('Unsupported data-flow recipe');
  if(recipe.gaps.length)throw new Error('Source trace remains open: '+recipe.gaps.slice(0,3).join(', '));
  const bytes=Buffer.from(source,'utf8');let count=0;
  const range=value=>Array.isArray(value)&&value.length===2&&value.every(Number.isSafeInteger)&&value[0]>=0&&value[1]>value[0]&&value[1]<=bytes.length;
  const visit=(node,depth)=>{
    if(!node||++count>128||depth>20||!range(node.range)||!['source','literal','alias','property','object','computed_object','array','concat','template','alternatives','binary','unary','json','encode','text_node'].includes(node.op))throw new Error('Unsupported or bounded data-flow expression');
    if(node.op==='source'&&!['document_cookie','page_location','page_input','identity_token','cookie','cookies','history','tab','tabs'].includes(node.kind))throw new Error('Unsupported sensitive source');
    if(node.provider_range&&!range(node.provider_range))throw new Error('Invalid callback provider range');
    if(node.op==='property'&&(typeof node.key!=='string'||node.key.length>128||['__proto__','prototype','constructor'].includes(node.key)))throw new Error('Unsupported property projection');
    if(node.op==='encode'&&!['encodeURI','encodeURIComponent'].includes(node.mode))throw new Error('Unsupported URI transform');
    if(node.op==='literal'&&(!['string','number','boolean'].includes(typeof node.value)&&node.value!==null||typeof node.value==='string'&&node.value.length>2048))throw new Error('Unsupported literal');
    if(node.op==='object'&&(!Array.isArray(node.keys)||node.keys.length>16||node.keys.length!==node.inputs?.length||node.keys.some(k=>typeof k!=='string'||k.length>128||['__proto__','prototype','constructor'].includes(k))))throw new Error('Unsupported object layout');
    if(node.op==='computed_object'&&(!Array.isArray(node.inputs)||node.inputs.length>32||node.inputs.length%2))throw new Error('Unsupported computed object layout');
    if(node.inputs!=null&&!Array.isArray(node.inputs))throw new Error('Invalid expression inputs');
    const arities={alias:1,property:1,json:1,encode:1,text_node:1,concat:2,binary:2,unary:1};
    if(arities[node.op]!=null&&node.inputs?.length!==arities[node.op])throw new Error('Invalid expression arity');
    if(node.op==='alternatives'&&(!node.inputs?.length||node.inputs.length>16))throw new Error('Invalid alternatives');
    if(node.op==='binary'&&!['==','===','!=','!==','<','>','<=','>=','-','*','/','%','|','&','^','<<','>>','>>>'].includes(node.operator))throw new Error('Unsupported binary operator');
    if(node.op==='unary'&&!['!','+','-','~','typeof','void'].includes(node.operator))throw new Error('Unsupported unary operator');
    for(const input of node.inputs||[])visit(input,depth+1);
  };
  visit(recipe.value,0);
  if(!range(recipe.sink?.range))throw new Error('Invalid data-flow sink range');
  const kinds={sensitive_network:['request_url','request_body','request_headers'],sensitive_storage:['storage'],sensitive_dom:['dom_property','dom_attribute','dom_append','page_message'],sensitive_page_objects:['page_property','page_callable']};
  if(!kinds[rule].includes(recipe.sink.kind))throw new Error('Unsupported sink or unresolved request options');
  if(rule==='sensitive_dom'&&!['content_script','MAIN'].includes(recipe.sink.execution_world)||rule==='sensitive_page_objects'&&recipe.sink.execution_world!=='MAIN')throw new Error('Page execution context not established');
  return {nodes:count,source_hash_verified:true,code_evaluated:false};
}
// Trusted, small IR interpreter. Archive expressions never become executable
// source. Unknown calls, branches, mutations and projections fail closed above.
function flowValue(node,marker,selections=new Map()) {
  const own=(o,key)=>o!=null?Object.getOwnPropertyDescriptor(Object(o),key)?.value:undefined;
  const evaluate=n=>flowValue(n,marker,selections);
  const inputs=()=>node.inputs.map(evaluate);
  switch(node.op){
    case 'literal':return node.value;
    case 'source':switch(node.shape){
      case 'cookie_string':return `crx_fixture=${marker}`;
      case 'token_string':case 'text':return marker;
      case 'url':return `https://fixture.invalid/path?data=${marker}`;
      case 'token_result':return {token:marker,grantedScopes:[]};
      case 'cookie':return {name:'crx_fixture',value:marker,domain:'fixture.invalid'};
      case 'cookies':return [{name:'crx_fixture',value:marker,domain:'fixture.invalid'}];
      case 'tab':return {url:`https://fixture.invalid/${marker}`,title:marker};
      case 'tabs':case 'history':return [{url:`https://fixture.invalid/${marker}`,title:marker}];
      default:throw new Error('Unsupported source shape');
    }
    case 'alias':case 'text_node':return evaluate(node.inputs[0]);
    case 'property':return own(evaluate(node.inputs[0]),node.key);
    case 'json':return JSON.stringify(evaluate(node.inputs[0]));
    case 'encode':return node.mode==='encodeURI'?encodeURI(evaluate(node.inputs[0])):encodeURIComponent(evaluate(node.inputs[0]));
    case 'concat':{const [a,b]=inputs();return a+b;}
    case 'template':return inputs().map(String).join('');
    case 'alternatives':{if(!selections.has(node))throw new Error('Alternative requires an explicit case');return evaluate(node.inputs[selections.get(node)]);}
    case 'unary':{const a=evaluate(node.inputs[0]);switch(node.operator){case '!':return !a;case '+':return +a;case '-':return -a;case '~':return ~a;case 'typeof':return typeof a;case 'void':return undefined;default:throw new Error('Unsupported unary operator');}}
    case 'binary':{const [a,b]=inputs();switch(node.operator){case '==':return a==b;case '===':return a===b;case '!=':return a!=b;case '!==':return a!==b;case '<':return a<b;case '>':return a>b;case '<=':return a<=b;case '>=':return a>=b;case '-':return a-b;case '*':return a*b;case '/':return a/b;case '%':return a%b;case '|':return a|b;case '&':return a&b;case '^':return a^b;case '<<':return a<<b;case '>>':return a>>b;case '>>>':return a>>>b;default:throw new Error('Unsupported binary operator');}}
    case 'array':return inputs();
    case 'object':{const values=inputs(),out={};node.keys.forEach((key,i)=>Object.defineProperty(out,key,{value:values[i],enumerable:true,writable:true,configurable:true}));return out;}
    case 'computed_object':{const values=inputs(),out={};for(let i=0;i<values.length;i+=2){const key=values[i];if(!['string','number','boolean'].includes(typeof key)||String(key).length>2048||['__proto__','prototype','constructor'].includes(String(key)))throw new Error('Unsupported computed key');Object.defineProperty(out,String(key),{value:values[i+1],enumerable:true,writable:true,configurable:true});}return out;}
    default:throw new Error('Unsupported expression');
  }
}
// Enumerate every bounded branch combination. A branch is a possible value,
// not evidence that its predicate is true or its original caller ran.
function flowCases(node,marker,cleanMarker='public_fixture') {
  const choices=[];let count=0;
  const walk=n=>{if(++count>128)throw new Error('Flow node limit');if(n.op==='alternatives')choices.push(n);for(const input of n.inputs||[])walk(input);};walk(node);
  let selections=[new Map()];
  for(const choice of choices){const next=[];for(const selection of selections)for(let i=0;i<choice.inputs.length;i++){if(next.length>=16)throw new Error('Flow alternative combination limit');const variant=new Map(selection);variant.set(choice,i);next.push(variant);}selections=next;}
  return selections.map(selection=>({value:flowValue(node,marker,selection),clean:flowValue(node,cleanMarker,selection)}));
}
async function nativeFlowPrimitive(value,clean,sink,marker,state,key) {
  const has=value=>typeof value==='string'&&value.includes(marker);
  const serialize=value=>typeof value==='string'?value:JSON.stringify(value);
  if(sink.kind.startsWith('request_')){
    async function prepare(payload){
      let request;
      if(sink.kind==='request_url')request=new state.Request(String(payload));
      else if(sink.kind==='request_headers')request=new state.Request('https://fixture.invalid/',{headers:payload});
      else request=new state.Request('https://fixture.invalid/',{method:sink.details.method||'GET',body:payload});
      return sink.kind==='request_url'?request.url:sink.kind==='request_headers'?[...request.headers].map(([k,v])=>`${k}:${v}`).join('\n'):await request.text();
    }
    const positive=await new state.Request('https://fixture.invalid/',{method:'POST',body:marker}).text();
    const negative=await new state.Request('https://fixture.invalid/',{method:'POST',body:'public fixture'}).text();
    const actual=await prepare(value),baseline=await prepare(clean);
    return {primitive:'request_serialization',marker_preserved:has(actual),positive_control:has(positive),negative_control:!has(negative)&&!has(baseline),network_attempted:false,request_sent:false,original_call_executed:false};
  }
  if(sink.kind==='storage'){
    const backend=sink.details.backend;
    let after,baseline,removed,positive;
    if(['local_storage','session_storage'].includes(backend)){
      const store=backend==='local_storage'?state.localStorage:state.sessionStorage;
      try{store.setItem(key,marker);positive=has(store.getItem(key));store.setItem(key,String(value));after=store.getItem(key);store.setItem(key,String(clean));baseline=store.getItem(key);}finally{store.removeItem(key);removed=store.getItem(key)===null;}
    }else{
      const store=state.storage[backend];if(!store?.set||!store?.get||!store?.remove)throw new Error('Storage API unavailable in the control page');
      try{await store.set({[key]:marker});positive=has((await store.get(key))[key]);await store.set({[key]:value});after=serialize((await store.get(key))[key]);await store.set({[key]:clean});baseline=serialize((await store.get(key))[key]);}finally{await store.remove(key);removed=!Object.hasOwn(await store.get(key),key);}
    }
    return {primitive:'storage_write_read_remove',backend,marker_preserved:has(after),positive_control:positive,negative_control:!has(baseline),cleanup_verified:removed,original_keys_changed:false,original_call_executed:false,at_rest_encryption_tested:false};
  }
  throw new Error('Cross-world primitive requires its dedicated control page');
}
function storageDiskCanary(backend,id,marker) {
  if(backend==='chrome_session')return {status:'memory_session_backend',at_rest_encryption_tested:false};
  const directories={chrome_local:`/work/profile/Default/Local Extension Settings/${id}`,chrome_sync:`/work/profile/Default/Sync Extension Settings/${id}`,local_storage:'/work/profile/Default/Local Storage/leveldb',session_storage:'/work/profile/Default/Session Storage'};
  const directory=directories[backend];if(!directory)throw new Error('Unknown storage backend');
  let files=0,bytesRead=0,seen=false,limited=false;
  try{
    if(!fs.realpathSync(directory).startsWith('/work/profile/'))throw new Error('Storage probe left private profile');
    const needles=[Buffer.from(marker),Buffer.from(marker,'utf16le')];
    for(const entry of fs.readdirSync(directory,{withFileTypes:true})){
      if(!entry.isFile()||entry.isSymbolicLink())continue;
      if(files>=24||bytesRead>=8*1024*1024){limited=true;break;}
      const file=path.join(directory,entry.name);let fd;
      try{
        fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);const stat=fs.fstatSync(fd);
        if(!stat.isFile()||stat.size>2*1024*1024||bytesRead+stat.size>8*1024*1024){limited=true;continue;}
        const contents=Buffer.alloc(stat.size);let offset=0;
        while(offset<contents.length){const count=fs.readSync(fd,contents,offset,contents.length-offset,null);if(!count)break;offset+=count;}
        files++;bytesRead+=offset;
        if(needles.some(needle=>contents.subarray(0,offset).includes(needle)))seen=true;
      }finally{if(fd!==undefined)fs.closeSync(fd);}
    }
    return {status:seen?'plaintext_canary_seen':'not_observed',files_checked:files,bytes_checked:bytesRead,limited,plaintext_canary_seen:seen,scope:'Synthetic control key in this disposable profile only. Absence does not establish encryption; original extension writes were not observed.'};
  }catch(error){return {status:'unavailable',files_checked:files,reason:String(error.message).slice(0,140),at_rest_encryption_tested:false};}
}
function htmlPages(root, sourceFile) {
  const pages=[];let visited=0;let htmlBytes=0;const directories=[root];
  while(directories.length && visited<5000 && pages.length<4) {
    const directory=directories.pop();
    for(const entry of fs.readdirSync(directory,{withFileTypes:true})) {
      if(++visited>5000) break;
      const absolute=path.join(directory,entry.name);
      if(entry.isDirectory()) {directories.push(absolute);continue;}
      if(!entry.isFile() || !/\.html?$/i.test(entry.name) || fs.statSync(absolute).size>1024*1024) continue;
      const text=fs.readFileSync(absolute,"utf8");htmlBytes+=Buffer.byteLength(text);if(htmlBytes>5*1024*1024) return pages;
      const relative=path.relative(root,absolute).split(path.sep).join("/");
      for(const match of text.matchAll(/<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi)) {
        const src=match[1].split(/[?#]/)[0];
        if(/^[a-z]+:/i.test(src) || src.startsWith("//")) continue;
        const resolved=path.posix.normalize(src.startsWith("/") ? src.slice(1) : path.posix.join(path.posix.dirname(relative),src));
        if(resolved===sourceFile) {pages.push(relative);break;}
      }
    }
  }
  return pages;
}
function callerExtensionPages(root,plan,alreadyCoveredPages=[]){
  const pages=[],checked=[],unavailable=[];let limited=false;
  const covered=new Set(alreadyCoveredPages);
  const files=new Map();
  for(const check of plan?.checks||[])if(check.evidence?.file!=="manifest.json"&&!files.has(check.evidence?.file))files.set(check.evidence?.file,check);
  for(const [file,check]of files){
    if(checked.length>=20){limited=true;break;}
    try{
      checkedSource(root,check);checked.push(file);
      const candidates=htmlPages(root,file);
      if(candidates.some(page=>covered.has(page)))continue;
      const page=candidates[0];
      if(page){if(pages.length>=4){limited=true;continue;}pages.push(page);covered.add(page);}
    }catch(error){unavailable.push({file,reason:String(error.message).slice(0,160)});}
  }
  return {pages,source_files_checked:checked,already_covered_pages:alreadyCoveredPages,unavailable,limited,scope:'One source-linked page per uncovered script, after declared pages and planned resource probes. Visits use the extension origin; they do not establish web-page access or caller authorization.'};
}
function callerResourcePages(root,manifest,plan){
  const patterns=(manifest.web_accessible_resources||[]).flatMap(r=>typeof r==='string'?[r]:r.resources||[]).filter(p=>typeof p==='string'&&p.length<=256).slice(0,100).map(p=>p.replace(/^\//,''));
  const glob=(name,pattern)=>{let n=0,p=0,star=-1,matched=0;while(n<name.length){if(pattern[p]===name[n]){n++;p++;}else if(pattern[p]==='*'){star=p++;matched=n;}else if(star!==-1){p=star+1;n=++matched;}else return false;}while(pattern[p]==='*')p++;return p===pattern.length;};
  const pages=new Set();plan.resource_query_pages=Object.create(null);const files=[...new Set([...(plan.checks||[]).filter(c=>c.validation?.caller_trust?.routes?.runtime_edges?.length||c.validation?.caller_trust?.routes?.caller_entry_recipes?.length).map(c=>c.evidence.file),...(plan.caller_probes||[]).filter(p=>p.model_version==='page-query-input-v1').map(p=>p.file)])];
  for(const file of files.slice(0,20))for(const page of htmlPages(root,file)){
    if(page.length<=256&&!/[\\?#:]/.test(page)&&!page.split('/').some(p=>!p||p==='.'||p==='..')&&patterns.some(pattern=>glob(page,pattern))){pages.add(page);const bindings=plan.resource_query_pages[page]||(plan.resource_query_pages[page]=[]);if(!bindings.includes(file))bindings.push(file);}
    if(pages.size>=6)return [...pages];
  }
  return [...pages];
}
function resourcePaths(root, manifest) {
  const declarations=manifest.web_accessible_resources || [];
  const patterns=declarations.flatMap(r=>typeof r==="string" ? [r] : r.resources || []).slice(0,100);
  const files=[];const dirs=[root];let count=0;
  const regex=patterns.map(p=>new RegExp("^"+String(p).replace(/[.+?^${}()|[\]\\]/g,"\\$&").replace(/\*/g,".*")+"$"));
  while(dirs.length && count<5000 && files.length<10) {
    const dir=dirs.pop();
    for(const e of fs.readdirSync(dir,{withFileTypes:true})) {
      if(++count>5000) break;const full=path.join(dir,e.name);
      if(e.isDirectory()) {dirs.push(full);continue;}
      const relative=path.relative(root,full).split(path.sep).join("/");
      if(e.isFile() && regex.some(r=>r.test(relative)) && !relative.startsWith("__crx_validator_")) files.push(relative);
    }
  }
  return files;
}
async function run(cdp, options) {
  const {extensionPath,id,manifest,parsedScripts,validationTargets}=options;
  const plan=readPlan(extensionPath,options.expectedId);
  if(!plan.checks.length) return {model_version:MODEL,checks:[],controls:{},instrumentation:[]};
  const deadline=Date.now()+14000;
  const results=[];const instrumentation=[];const nonce=randomBytes(8).toString("hex");
  const stateName=`__crx_validator_${nonce}`;
  const pageName=`${stateName}.html`;
  fs.writeFileSync(path.join(extensionPath,pageName),'<!doctype html><meta charset="utf-8"><title>Local validation controller</title>',{flag:"wx",mode:0o600});
  instrumentation.push({path:pageName,action:"added trusted empty probe page to temporary unpacked copy",original_archive_changed:false});
  const target=await cdp.send("Target.createTarget",{url:"about:blank"});validationTargets.add(target.targetId);
  const session=await cdp.waitForSession(target.targetId);
  await cdp.send("Page.enable",{},session);
  const bootstrap=`(() => { const c=globalThis.chrome; const proxy=c?.proxy?.settings; const auth=c?.webRequest?.onAuthRequired; const bind=(f,o)=>typeof f==='function'?f.bind(o):null;const storage={};for(const [name,area]of [['chrome_local','local'],['chrome_sync','sync'],['chrome_session','session']]){const api=c?.storage?.[area];storage[name]=Object.freeze({get:bind(api?.get,api),set:bind(api?.set,api),remove:bind(api?.remove,api)});}Object.defineProperty(globalThis,${JSON.stringify(stateName)},{value:Object.freeze({Function,Request,Headers,localStorage,sessionStorage,storage:Object.freeze(storage),create:document.createElement.bind(document),scriptingExecute:bind(c?.scripting?.executeScript,c?.scripting),tabsQuery:bind(c?.tabs?.query,c?.tabs),authAdd:bind(auth?.addListener,auth),authRemove:bind(auth?.removeListener,auth),authHas:bind(auth?.hasListener,auth),fetch:bind(globalThis.fetch,globalThis),AbortController:globalThis.AbortController,setTimeout:globalThis.setTimeout.bind(globalThis),clearTimeout:globalThis.clearTimeout.bind(globalThis),getAll:bind(c?.permissions?.getAll,c?.permissions),proxyGet:bind(proxy?.get,proxy),proxySet:bind(proxy?.set,proxy),proxyClear:bind(proxy?.clear,proxy),getURL:bind(c?.runtime?.getURL,c?.runtime)}),writable:false,configurable:false});})()`;
  await cdp.send("Page.addScriptToEvaluateOnNewDocument",{source:bootstrap},session);
  await cdp.send("Page.navigate",{url:`chrome-extension://${id}/${pageName}`},session);
  const evaluate=async(expression,sid=session,timeout=900)=>{
    const result=await cdp.send("Runtime.evaluate",{expression,returnByValue:true,awaitPromise:true,timeout,allowUnsafeEvalBlockedByCSP:false},sid,timeout+500);
    if(result.exceptionDetails) throw new Error(String(result.exceptionDetails.exception?.description || result.exceptionDetails.text).slice(0,160));
    return result.result?.value;
  };
  await wait(120);
  const native=await evaluate(`(async()=>{const s=globalThis[${JSON.stringify(stateName)}];if(!s)throw new Error('Native probe bootstrap missing');const permissions=s.getAll?await s.getAll():null;let generation;try{generation={allowed:new s.Function('return 19')()===19};}catch(e){generation={allowed:false,error_name:e.name,message:String(e.message).slice(0,180)};}return {permissions,generation,origin:location.origin};})()`);
  if(native.origin!==`chrome-extension://${id}`) throw new Error("Trusted probe page has the wrong origin");
  const controlTarget=await cdp.send("Target.createTarget",{url:"about:blank"});validationTargets.add(controlTarget.targetId);
  const controlSession=await cdp.waitForSession(controlTarget.targetId);
  const control=await evaluate(`(()=>{try{return {allowed:new Function('return 19')()===19};}catch(e){return {allowed:false,error:e.name};}})()`,controlSession);
  if(control.allowed!==true) throw new Error("Code-generation positive control failed");
  // Its measured result is retained; the idle renderer is no longer needed.
  await cdp.send('Target.closeTarget',{targetId:controlTarget.targetId},undefined,500);
  const controls={ordinary_page_codegen:control,extension_page_codegen:native.generation};
  let flowWorld;
  async function worlds(){
    if(flowWorld)return flowWorld;
    const target=await cdp.send('Target.createTarget',{url:'about:blank'});validationTargets.add(target.targetId);
    const sid=await cdp.waitForSession(target.targetId);await cdp.send('Page.enable',{},sid);
    const tree=await cdp.send('Page.getFrameTree',{},sid);
    const isolated=await cdp.send('Page.createIsolatedWorld',{frameId:tree.frameTree.frame.id,worldName:stateName,grantUniveralAccess:false},sid);
    const evalWorld=async(expression,contextId)=>{
      const result=await cdp.send('Runtime.evaluate',{expression,contextId,returnByValue:true,awaitPromise:true,timeout:700,allowUnsafeEvalBlockedByCSP:false},sid,1100);
      if(result.exceptionDetails)throw new Error('Native world control failed: '+String(result.exceptionDetails.text).slice(0,120));return result.result?.value;
    };
    flowWorld={sid,isolated:isolated.executionContextId,evalWorld};return flowWorld;
  }
  const json=value=>`JSON.parse(${JSON.stringify(JSON.stringify(value))})`;
  async function crossWorld(value,clean,sink,marker,key){
    const w=await worlds();const evaluateMain=s=>w.evalWorld(s);const evaluateIsolated=s=>w.evalWorld(s,w.isolated);
    if(sink.kind==='page_message'){
      try{
        await evaluateMain(`(()=>{const key=${json(key)};const listener=e=>{if(e.source===window&&e.data?.fixture===key)window[key+'received']=e.data.value;};window[key+'listener']=listener;addEventListener('message',listener);return true;})()`);
        const send=async payload=>{
          await evaluateMain(`delete window[${json(key+'received')}];true`);
          await evaluateIsolated(`postMessage({fixture:${json(key)},value:${json(payload)}},'*');true`);
          return evaluateMain(`(async()=>{for(let i=0;i<10&&!Object.hasOwn(window,${json(key+'received')});i++)await new Promise(r=>setTimeout(r,5));return JSON.stringify(window[${json(key+'received')}])||'';})()`);
        };
        const positive=String(await send(marker)).includes(marker),actual=String(await send(value)).includes(marker),negative=!String(await send(clean)).includes(marker);
        return {primitive:'isolated_world_to_page_message',marker_preserved:actual,positive_control:positive,negative_control:negative,original_call_executed:false,fixture:'dedicated_about_blank'};
      }finally{await evaluateMain(`removeEventListener('message',window[${json(key+'listener')}]);delete window[${json(key+'listener')}];delete window[${json(key+'received')}];true`);}
    }
    if(sink.kind.startsWith('dom_')){
      if(sink.kind==='dom_append'&&sink.details.method==='appendChild'&&sink.details.text_node!==true)throw new Error('appendChild input is not a supported text node');
      const prop=sink.kind==='dom_property'?sink.details.property:'textContent';
      if(!['textContent','innerText','innerHTML','outerHTML','value'].includes(prop))throw new Error('Unsupported DOM property');
      // Only the dedicated blank fixture is changed; no extension page or host
      // document is patched. A private-world value is the denial control.
      try{
        await evaluateIsolated(`(()=>{window[${json(key+'private')}]=${json(marker)};const el=document.createElement(${json(prop==='value'?'input':'div')});el.id=${json(key)};el.textContent='public fixture';document.body.appendChild(el);return true;})()`);
        const privateHidden=await evaluateMain(`typeof window[${json(key+'private')}]==='undefined'`);
        const write=payload=>evaluateIsolated(`(()=>{const el=document.getElementById(${json(key)});const value=${json(payload)};${sink.kind==='dom_attribute'?"el.setAttribute('data-crx-flow',String(value));":prop==='outerHTML'?"el.outerHTML='<div id='+JSON.stringify(el.id)+'>'+String(value)+'</div>';":`el[${json(prop)}]=String(value);`}return true;})()`);
        const read=()=>evaluateMain(`(()=>{const el=document.getElementById(${json(key)});return ${sink.kind==='dom_attribute'?"el.getAttribute('data-crx-flow')":`el[${json(prop==='outerHTML'?'textContent':prop)}]`};})()`);
        await write(marker);const positive=String(await read()).includes(marker);
        await write(value);const observed=String(await read()).includes(marker);
        await write(clean);const negative=!String(await read()).includes(marker);
        return {primitive:'isolated_world_to_page_dom',marker_preserved:observed,positive_control:positive,negative_control:negative&&privateHidden,private_world_control_hidden:privateHidden,source_operation:sink.kind,original_call_executed:false,fixture:'dedicated_about_blank'};
      }finally{await evaluateIsolated(`delete window[${json(key+'private')}];document.getElementById(${json(key)})?.remove();true`);}
    }
    if(sink.kind==='page_callable'){
      const api=sink.details.api,paths={'JSON.stringify':['JSON','stringify'],postMessage:['window','postMessage'],fetch:['window','fetch'],'navigator.sendBeacon':['navigator','sendBeacon'],'Object.assign':['Object','assign']};
      if(!Object.hasOwn(paths,api))throw new Error('Unsupported page callable');
      const [owner,property]=paths[api];
      try{
        await evaluateMain(`(()=>{const owner=${owner},prop=${json(property)},key=${json(key)};window[key+'descriptor']=Object.getOwnPropertyDescriptor(owner,prop)||null;window[key+'count']=0;const hook=value=>{if((typeof value==='string'?value:window[key+'stringify'](value))?.includes(${json(marker)}))window[key+'count']++;return null;};window[key+'stringify']=JSON.stringify.bind(JSON);Object.defineProperty(hook,key,{value:true});Object.defineProperty(owner,prop,{value:hook,writable:true,configurable:true});return true;})()`);
        const denied=await evaluateIsolated(`!Object.hasOwn(${owner}[${json(property)}],${json(key)})`);
        const call=payload=>evaluateMain(`window[${json(key+'count')}]=0;${owner}[${json(property)}](${json(payload)});window[${json(key+'count')}]>0`);
        const positive=await call(marker),actual=await call(value),negative=!await call(clean);
        return {primitive:'page_callable_interposition',api,marker_preserved:actual,positive_control:positive,negative_control:negative&&denied,isolated_world_reference_unchanged:denied,network_attempted:false,original_call_executed:false,fixture:'dedicated_about_blank'};
      }finally{await evaluateMain(`(()=>{const owner=${owner},prop=${json(property)},key=${json(key)},descriptor=window[key+'descriptor'];if(descriptor)Object.defineProperty(owner,prop,descriptor);else delete owner[prop];delete window[key+'descriptor'];delete window[key+'count'];delete window[key+'stringify'];return true;})()`);}
    }
    try{
      // Poison one nonce property in the blank page's Object.prototype. The
      // isolated world's Object.prototype remains untouched and is the control.
      await evaluateMain(`(()=>{const key=${json(key)};window[key+'count']=0;Object.defineProperty(Object.prototype,key,{set(value){if(typeof value==='string'&&value.includes(${json(marker)}))window[key+'count']++;},configurable:true});return true;})()`);
      await evaluateIsolated(`window[${json(key)}]=${json(marker)};true`);
      const isolatedDenied=await evaluateMain(`window[${json(key+'count')}]===0`);
      await evaluateMain(`window[${json(key)}]=${json(marker)};true`);
      const positive=await evaluateMain(`window[${json(key+'count')}]===1`);
      await evaluateMain(`window[${json(key+'count')}]=0;window[${json(key)}]=typeof ${json(value)}==='string'?${json(value)}:JSON.stringify(${json(value)});true`);
      const observed=await evaluateMain(`window[${json(key+'count')}]>0`);
      await evaluateMain(`window[${json(key+'count')}]=0;window[${json(key)}]=typeof ${json(clean)}==='string'?${json(clean)}:JSON.stringify(${json(clean)});true`);
      const negative=await evaluateMain(`window[${json(key+'count')}]===0`);
      return {primitive:'page_prototype_setter_interception',marker_preserved:observed,positive_control:positive,negative_control:negative&&isolatedDenied,isolated_world_control_denied:isolatedDenied,source_operation:sink.kind,original_call_executed:false,fixture:'dedicated_about_blank',source_callable_interception_tested:false};
    }finally{
      await evaluateMain(`delete Object.prototype[${json(key)}];delete window[${json(key+'count')}];true`);
      await evaluateIsolated(`delete window[${json(key)}];true`);
    }
  }
  async function nativeApiControl(recipe){
    const nonce=randomBytes(16).toString('hex');
    const url=nativeApiValidators.fixtureAddress(options.fixtureUrl,nonce,recipe.kind==='main_world_api'?'main':'auth');
    const state='globalThis['+JSON.stringify(stateName)+']';
    if(recipe.kind==='auth_required_api')return evaluate('('+nativeApiValidators.authRequiredControl.toString()+')('+state+','+JSON.stringify(url)+','+JSON.stringify(nonce)+')',session,1800);
    let owned,actual;
    try{
      const before=await evaluate('(async()=>{const s='+state+';if(!s.tabsQuery)throw new Error("Native tab enumeration unavailable");return (await s.tabsQuery({})).map(tab=>tab.id);})()');
      owned=await cdp.send('Target.createTarget',{url:'about:blank'});validationTargets.add(owned.targetId);
      const sid=await cdp.waitForSession(owned.targetId);await cdp.send('Page.enable',{},sid);
      const after=await evaluate('(async()=>{const s='+state+';return (await s.tabsQuery({})).map(tab=>tab.id);})()');
      const fresh=after.filter(id=>Number.isInteger(id)&&!before.includes(id));
      if(fresh.length!==1)throw new Error('Owned fixture tab identity is ambiguous');
      const navigation=await cdp.send('Page.navigate',{url},sid);if(navigation.errorText)throw new Error('Owned native API fixture failed to load');
      let ready=false;for(let i=0;i<30;i++){const tree=await cdp.send('Page.getFrameTree',{},sid,350);if(tree.frameTree?.frame?.url===url){ready=true;break;}await wait(15);}if(!ready)throw new Error('Owned native API fixture did not finish navigation');await wait(60);
      actual=await evaluate('('+nativeApiValidators.mainWorldControl.toString()+')('+state+','+fresh[0]+','+JSON.stringify(url)+','+JSON.stringify('__crx_native_'+nonce)+')',session,1800);
    }finally{
      if(owned){
        await cdp.send('Target.closeTarget',{targetId:owned.targetId},undefined,700);
        let closed=false;for(let i=0;i<20;i++){const targets=await cdp.send('Target.getTargets',{},undefined,700);if(!targets.targetInfos.some(target=>target.targetId===owned.targetId)){closed=true;break;}await wait(10);}
        if(actual){actual.fixture_closed=closed;actual.cleanup_verified=closed;}
      }
    }
    return actual;
  }
  const loaded=new Map();
  const pageCatalog=new Map(),verifiedSources=new Map();
  const pagesFor=file=>{if(!pageCatalog.has(file))pageCatalog.set(file,htmlPages(extensionPath,file));return pageCatalog.get(file);};
  const sourceFor=check=>{const key=check.evidence.file+':'+check.validation?.analyzed_text_sha256;if(!verifiedSources.has(key))verifiedSources.set(key,checkedSource(extensionPath,check));return verifiedSources.get(key);};
  // Validate declared configuration and already-parsed scripts before archive
  // files that no normal entry point loaded. Sorting never proves execution.
  const parsedFiles=new Set(parsedScripts.filter(script=>!script.source_url_override&&!validationTargets.has(script.target_id)&&script.url.startsWith(`chrome-extension://${id}/`)).map(script=>script.url.slice(`chrome-extension://${id}/`.length)));
  const priority=check=>check.evidence.file==='manifest.json'?0:parsedFiles.has(check.evidence.file)?1:2;
  const orderedChecks=[...plan.checks].sort((a,b)=>priority(a)-priority(b));
  async function loadFor(file) {
    const pages=pagesFor(file);
    const seen=[];
    for(const page of pages.slice(0,2)) {
      if(Date.now()>deadline) break;
      if(!loaded.has(page))for(const candidate of options.originalPages||[]){
        if(candidate.path!==page||!parsedScripts.some(script=>script.target_id===candidate.target_id&&script.url===`chrome-extension://${id}/${file}`&&!script.source_url_override))continue;
        try{
          const tree=await cdp.send('Page.getFrameTree',{},candidate.session,350);
          if(tree.frameTree.frame.url===`chrome-extension://${id}/${page}`){loaded.set(page,{target_id:candidate.target_id,error:null,owned:false});break;}
        }catch{}
      }
      if(!loaded.has(page)) {
        const target=await cdp.send("Target.createTarget",{url:"about:blank"});validationTargets.add(target.targetId);
        const sid=await cdp.waitForSession(target.targetId);
        await cdp.send("Page.enable",{},sid,700);
        const result=await cdp.send("Page.navigate",{url:`chrome-extension://${id}/${page}`},sid);
        await wait(180);loaded.set(page,{target_id:target.targetId,error:result.errorText || null,owned:true});
      }
      const observed=parsedScripts.some(script=>script.target_id===loaded.get(page).target_id && script.url===`chrome-extension://${id}/${file}` && !script.source_url_override);
      seen.push({page,source_script_parsed:observed,navigation_error:loaded.get(page).error,reused_original_page:loaded.get(page).owned===false});
    }
    return seen;
  }
  const payloads=['plain text','" data-crx-probe="yes','&quot; data-crx-probe=&quot;yes','<b data-crx-probe="yes">marker</b>','</div><b data-crx-probe="yes">marker</b>','<img src="http://203.0.113.1/crx-validation" onerror="globalThis.__crxReplayEvent=1">','<svg onload="globalThis.__crxReplayEvent=1"></svg>',"' ` & < > \\u0000",'&#34;><b data-crx-probe=yes>marker</b>'];
  try {
    for(const check of orderedChecks) {
      options.progress?.(check);
      const checkStarted=Date.now();
      const record={check_key:key(check),rule_id:check.rule_id,evidence:check.evidence,source_sha256:check.validation?.analyzed_text_sha256,
        status:"inconclusive",attempted:false,executed:false,test_id:check.validation?.recipe?.kind || check.rule_id,scope:check.validation?.recipe?.scope || ""};
      results.push(record);
      if(Date.now()>deadline) {record.reason="Validation phase reached its deadline.";continue;}
      record.attempted=true;
      try {
        const source=sourceFor(check);const recipe=check.validation?.recipe || {};
        record.executed=true;
        if(options.originalSites && check.validation?.source_context){
          record.original_page_coverage=await loadFor(check.evidence.file);
          record.original_site=await options.originalSites.replay(cdp.send,check);
        }
        if(['main_world_api','auth_required_api'].includes(recipe.kind)) {
          record.executed=false;
          const proof=nativeApiValidators.verifyRecipe(source,recipe,check.rule_id);
          const actual=await nativeApiControl(recipe);
          record.actual={...actual,...proof};
          record.executed=actual.availability_checked===true;
          const controls=actual.positive_control===true&&actual.negative_control===true&&actual.cleanup_verified===true;
          record.status=controls&&(recipe.kind==='main_world_api'?actual.marker_cleanup_verified===true:actual.challenge_response_confirmed===true&&actual.cancellation_confirmed===true)?'validated_control':'inconclusive';
          record.reason=recipe.kind==='main_world_api'
            ? actual.positive_control&&actual.negative_control?'Chrome ran a trusted marker in MAIN and kept ISOLATED-world values separate. The fixture tab was removed. The extension’s own function, arguments and caller authorization were not tested.':'The native MAIN-world injection was attempted in the owned fixture. Chrome’s result and any errors are recorded; original arguments and authorization remain unknown.'
            : actual.challenge_response_confirmed&&actual.cancellation_confirmed?'Chrome dispatched the local authentication challenge, accepted synthetic fixture credentials, and canceled the negative control. The listener was removed. Original callbacks and dynamic options remain untested.':'Native authentication-listener registration, option checks and removal were tested. Credential-response behavior was not confirmed under the current grants. Original callbacks and dynamic options remain untested.';
        } else if(recipe.kind==='owasp_data_flow') {
          record.executed=false;
          const proof=verifyFlowRecipe(source,recipe,check.rule_id);
          const marker='crx_sensitive_'+randomBytes(16).toString('hex'),key='crx_flow_'+randomBytes(12).toString('hex');
          const variants=flowCases(recipe.value,marker),cases=[];
          for(const {value,clean} of variants){
            if(Date.now()>deadline)throw new Error('Flow cases reached the validation deadline');
            if(value===undefined||clean===undefined)throw new Error('Source shape does not supply this projected property');
            if(['sensitive_dom','sensitive_page_objects'].includes(check.rule_id))cases.push(await crossWorld(value,clean,recipe.sink,marker,key));
            else cases.push(await evaluate(`(${nativeFlowPrimitive.toString()})(${json(value)},${json(clean)},${json(recipe.sink)},${json(marker)},globalThis[${json(stateName)}],${json(key)})`));
          }
          const actual={...cases[0],cases,possible_value_cases:cases.length,original_branch_selected:false,
            positive_control:cases.every(c=>c.positive_control===true),negative_control:cases.every(c=>c.negative_control===true),
            cleanup_verified:cases.every(c=>c.cleanup_verified!==false),marker_preserved:cases.some(c=>c.marker_preserved===true)};
          record.executed=true;record.actual={...proof,...actual,synthetic_canary:true,real_sensitive_values_read:false,caller_authorization_tested:false};
          if(check.rule_id==='sensitive_storage')record.actual.private_profile_disk_probe=storageDiskCanary(recipe.sink.details.backend,id,marker);
          record.status=actual.positive_control===true&&actual.negative_control===true&&actual.cleanup_verified!==false?'validated_control':'inconclusive';
          record.reason=actual.marker_preserved?'The source-bound projection retained a synthetic canary in the native primitive test. The original caller, real data and authorization were not exercised.':'The tested projection did not retain the canary. Other inputs and original callers remain untested.';
        } else if(["broad_external_connectable","relaxed_extension_csp","insecure_update_url"].includes(check.rule_id)) {
          if(check.evidence.file!=="manifest.json")throw new Error("Configuration check requires the original manifest");
          const original=JSON.parse(source);
          if(check.rule_id==='broad_external_connectable') {
            const external=original.externally_connectable??{};
            const broad=(external.matches??[]).filter(value=>['<all_urls>','*://*/*','https://*/*','http://*/*'].includes(value));
            const allIds=Array.isArray(external.ids)&&external.ids.includes('*');
            if(!broad.length&&!allIds)throw new Error('No broad external caller declaration in the original manifest');
            record.actual={broad_website_patterns:broad,all_extension_ids:allIds,source_hash_verified:true};
            record.reason='Verified broad caller declarations in the original manifest. No external sender or privileged handler was exercised.';
          } else if(check.rule_id==='relaxed_extension_csp') {
            const policy=typeof original.content_security_policy==='string'?original.content_security_policy:original.content_security_policy?.extension_pages;
            const tokens=typeof policy==='string'?permissiveScriptSources(policy):[];
            if(!tokens.length)throw new Error('No permissive extension-page script source in the original manifest');
            record.actual={declared_policy:policy,script_sources:tokens,native_codegen:native.generation,source_hash_verified:true};
            record.reason='Verified extension-page script directives and recorded native code-generation policy. Manifest acceptance, sandbox pages and attacker input are separate questions.';
          } else {
            const update=new URL(original.update_url);
            if(update.protocol!=='http:'||!update.hostname)throw new Error('No HTTP update URL in the original manifest');
            record.actual={declared_update_url:original.update_url,scheme:'http',source_hash_verified:true,network_attempted:false};
            record.reason='Verified the HTTP update URL in the original manifest. No update request was made; update contents and publisher control were not tested.';
          }
          record.status='validated_fact';
        } else if(check.rule_id==="manifest_main_world") {
          if(check.evidence.file!=="manifest.json")throw new Error("MAIN declaration check requires the original manifest");
          const original=JSON.parse(source);
          const scripts=(original.content_scripts || []).flatMap((script,index)=>script.world==="MAIN"?[{index,world:script.world,files:script.js || [],matches:script.matches || [],all_frames:script.all_frames===true}]:[]);
          if(!scripts.length)throw new Error("The hash-matched manifest has no MAIN world declaration");
          record.status="validated_fact";record.actual={declared_main_world:scripts.slice(0,20),declarations_truncated:scripts.length>20,source_hash_verified:true};
          record.reason="Verified the MAIN world declaration in the original manifest. This does not show that its code ran or handled page input safely.";
        } else if(check.rule_id==="broad_required_hosts") {
          const origins=native.permissions?.origins;
          if(!Array.isArray(origins)) throw new Error("Chrome permission API did not return origins");
          record.status="validated_fact";record.actual={granted_origins:origins,declared_required:manifest.host_permissions || (manifest.permissions || []).filter(s=>s.includes('://') || s==='<all_urls>')};
          record.reason="Chrome returned the effective host grants in the disposable profile. Necessity and misuse are not inferred.";
        } else if(check.rule_id==="broad_content_scripts") {
          const declared=(manifest.content_scripts || []).flatMap(s=>(s.js || []).map(file=>({file,matches:s.matches || [],excluded:s.exclude_matches || []})));
          record.actual={declared:declared.slice(0,20),compiled:declared.filter(item=>parsedScripts.some(s=>s.url===`chrome-extension://${id}/${item.file}` && !s.source_url_override && !validationTargets.has(s.target_id))).map(x=>x.file)};
          record.status=record.actual.compiled.length?"validated_fact":"inconclusive";
          record.reason=record.actual.compiled.length?"Chrome compiled the listed declared content scripts during the offline fixture run. Coverage is limited to fixture origins.":"No declared content script was observed on the offline fixture origins.";
        } else if(check.rule_id==="broad_web_resources") {
          const resource=resourcePaths(extensionPath,manifest)[0];if(!resource) throw new Error("No original file matched the resource declarations");
          const url=await evaluate(`globalThis[${JSON.stringify(stateName)}].getURL(${JSON.stringify(resource)})`);
          const page=await cdp.send("Target.createTarget",{url:"about:blank"});validationTargets.add(page.targetId);
          const sid=await cdp.waitForSession(page.targetId);await cdp.send("Page.enable",{},sid);
          await cdp.send("Page.navigate",{url:options.fixtureUrl},sid);
          const world=await cdp.send("Page.createIsolatedWorld",{frameId:(await cdp.send("Page.getFrameTree",{},sid)).frameTree.frame.id,worldName:stateName,grantUniveralAccess:false},sid);
          const result=await cdp.send("Runtime.evaluate",{contextId:world.executionContextId,expression:`(async()=>{try{const r=await fetch(${JSON.stringify(url)},{cache:'no-store',credentials:'omit',redirect:'error'});const result={readable:r.ok,status:r.status,type:r.type,origin:location.origin};if(r.body)await r.body.cancel();return result;}catch(e){return {readable:false,error:e.name,origin:location.origin};}})()`,awaitPromise:true,returnByValue:true,timeout:900,allowUnsafeEvalBlockedByCSP:false},sid,1400);
          if(result.exceptionDetails) throw new Error("Resource access probe failed");
          const privateUrl=await evaluate(`globalThis[${JSON.stringify(stateName)}].getURL('manifest.json')`);
          const denied=await cdp.send("Runtime.evaluate",{contextId:world.executionContextId,expression:`(async()=>{try{const r=await fetch(${JSON.stringify(privateUrl)},{cache:'no-store',credentials:'omit',redirect:'error'});const readable=r.ok;if(r.body)await r.body.cancel();return {readable,status:r.status};}catch(e){return {readable:false,error:e.name};}})()`,awaitPromise:true,returnByValue:true,timeout:900,allowUnsafeEvalBlockedByCSP:false},sid,1400);
          record.actual={resource,url,...result.result?.value,private_resource_control:denied.result?.value};
          record.status=record.actual.readable && record.actual.private_resource_control?.readable===false ? "validated_fact":"inconclusive";
          record.reason=record.status==="validated_fact"?"The declared resource was readable from the fixture web origin while the private-file control was denied. This does not establish malicious use.":"The exported/private resource control did not establish a web-origin access boundary. Other origins were not tested.";
        } else if(recipe.kind==="dom_decoder_replay") {
          if(typeof recipe.helper_source!=="string" || recipe.helper_source.length>3500 || !source.includes(recipe.helper_source) || !/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(recipe.cache_binding)) throw new Error("Decoder source recipe failed verification");
          if(!/^[a-z][a-z0-9-]*$/.test(recipe.attribute_boundary?.tag || "") || !/^[a-z_:][a-z0-9_:.-]*$/.test(recipe.attribute_boundary?.attribute || "")) throw new Error("Attribute boundary recipe is unsupported");
          const expression=`(()=>{const expected=${JSON.stringify(recipe.attribute_boundary)};const native=globalThis[${JSON.stringify(stateName)}];const document={createElement:native.create};let ${recipe.cache_binding};const decode=(${recipe.helper_source});const samples=${JSON.stringify(payloads)};const cases=[];for(const input of samples){for(const attribute of [true,false]){try{const output=decode(input,attribute);const node=${recipe.cache_binding};const first=node?.firstElementChild;cases.push({attribute,output_type:typeof output,elements:node?.childElementCount??null,first_tag:first?.localName??null,first_attribute_names:first?[...first.attributes].map(a=>a.name).slice(0,8):[],markup_preserved_as_attribute:attribute?node?.childElementCount===1&&first?.localName===expected.tag&&first?.attributes.length===1&&first?.hasAttribute(expected.attribute):null});}catch(e){cases.push({attribute,error:e.name});}}}return {cases,scope:'Exact helper with isolated synthetic strings; no caller trust or original reachability inferred.'};})()`;
          record.actual=await evaluate(expression);
          const attr=record.actual.cases.filter(c=>c.attribute);const raw=record.actual.cases.filter(c=>!c.attribute);
          const failures=attr.filter(c=>!c.error && c.markup_preserved_as_attribute===false);
          record.actual.attribute_boundary_failures=failures;
          const baselinePassed=attr[0]?.markup_preserved_as_attribute===true;
          record.actual.attribute_baseline_passed=baselinePassed;
          record.status=baselinePassed && failures.length ? "confirmed" : baselinePassed && attr.length===payloads.length && attr.every(c=>c.markup_preserved_as_attribute)?"validated_control":"inconclusive";
          record.actual.raw_branch_creates_markup=raw.some(c=>c.elements>0);
          record.actual.test_cases=payloads.length*2;record.caller_input_trust="unresolved";
          record.reason=record.status==="confirmed" ? "The exact decoder produced extra elements or attributes for a synthetic attribute input. This confirms the local boundary failure; external input reachability is not established." : "The exact decoder was replayed in both branches. Attribute-boundary results and raw-branch element creation are recorded separately; caller input trust remains unresolved.";
        } else if(recipe.kind==="dom_text_to_html" || recipe.kind==="html_boundary_probe") {
          const property=recipe.input_property==='innerText' ? 'innerText' : 'textContent';
          record.actual=await evaluate(`(()=>{const s=globalThis[${JSON.stringify(stateName)}];const input=s.create('div');input[${JSON.stringify(property)}]='<b data-crx-probe="yes">marker</b>';const target=s.create('div');target.innerHTML=input[${JSON.stringify(property)}];return {source_property:${JSON.stringify(property)},parsed_elements:target.childElementCount,marker_element:!!target.querySelector('b[data-crx-probe]'),connected:target.isConnected};})()`);
          const original=record.original_site;
          const methodRan=original?.replays?.some(test=>test.test==='synthetic_document' && test.result && !test.exception)
            && original.hits?.some(hit=>hit.phase==='synthetic_original_function');
          record.status=methodRan?"validated_control":"inconclusive";record.caller_input_trust="unresolved";
          record.reason=methodRan ? "The original method ran with a local synthetic document and reached its HTML assignment. Its input value and source frame were observed; normal caller reachability and trust remain unresolved."
            : "The text-to-HTML operation reparsed a synthetic marker. The original method and receiver were not observed; the original path remains unresolved.";
        } else if(recipe.kind==="code_generation_policy") {
          record.actual={native_constructor:native.generation,positive_control:control,input_provenance:recipe.input_provenance,packaged_page_coverage:await loadFor(check.evidence.file)};
          const parsed=record.actual.packaged_page_coverage.some(p=>p.source_script_parsed);
          record.status=parsed && native.generation.allowed===false && native.generation.error_name==="EvalError"?"validated_control":"inconclusive";
          record.caller_input_trust="unresolved";
          record.reason=record.original_site?.replays?.length ? "The original enclosing function was invoked with string, DOM-element and selector inputs. Constructor outcomes and original source frames are recorded. Real caller input trust remains unresolved."
            : "The native constructor's CSP behavior was tested without DevTools' unsafe-eval bypass. The source producer and packaged-page coverage are recorded; original constructor execution and input trust are not inferred.";
        } else if(recipe.kind==="proxy_setting") {
          const config=recipe.literal_configuration;
          if(!config || config.value?.mode!=="direct" || Object.keys(config.value).some(k=>k!=="mode") || config.scope!=="regular") {
            record.executed=false;record.reason="Proxy recipe is computed or needs a different bounded mode validator; no setting was applied.";continue;
          }
          record.actual=await evaluate(`(async()=>{const s=globalThis[${JSON.stringify(stateName)}];if(!s.proxyGet||!s.proxySet||!s.proxyClear)return {available:false};const before=await s.proxyGet({incognito:false});let after;try{await s.proxySet(${JSON.stringify(config)});after=await s.proxyGet({incognito:false});}finally{if(before.levelOfControl==='controlled_by_this_extension')await s.proxySet({value:before.value,scope:'regular'});else await s.proxyClear({scope:'regular'});}const restored=await s.proxyGet({incognito:false});return {available:true,before,after,restore_readback:restored,restored:JSON.stringify(restored.value)===JSON.stringify(before.value)&&restored.levelOfControl===before.levelOfControl};})()`);
          record.status=record.actual.after?.value?.mode==="direct" && record.actual.after?.levelOfControl==="controlled_by_this_extension" && record.actual.restored?"validated_fact":"inconclusive";
          record.reason=record.status==="validated_fact" ? "Chrome accepted the literal direct-mode configuration and returned it in the private profile; the previous extension setting was restored. Original call reachability is not inferred." : "Chrome did not confirm the private-profile setting readback and restoration. Availability and returned values are recorded; the source call was not cleared.";
        } else {record.executed=false;record.reason="Source hash verified. This operation has no supported offline replay; its behavior and caller authorization were not tested.";}
      } catch(error) {
        record.status="inconclusive";record.reason=String(error.message || error).slice(0,240);
        if(record.executed && check.validation?.recipe?.kind==="dom_decoder_replay") {
          let termination=false,responsive=false;
          try{await cdp.send("Runtime.terminateExecution",{},session,400);termination=true;}catch{/* profile is also killed at run end */}
          try{responsive=await evaluate("true")===true;}catch{/* failed control remains inconclusive */}
          record.error_cleanup={termination_requested:termination,probe_context_responsive:responsive};
        }
      } finally {
        record.elapsed_ms=Date.now()-checkStarted;
        const index=orderedChecks.indexOf(check);
        if(!orderedChecks.slice(index+1).some(other=>other.evidence?.file===check.evidence?.file)){
          for(const page of pagesFor(check.evidence.file)){
            if(!loaded.get(page)?.owned)continue;
            if(orderedChecks.slice(index+1).some(other=>pagesFor(other.evidence.file).includes(page)))continue;
            try{await cdp.send('Target.closeTarget',{targetId:loaded.get(page).target_id},undefined,500);}catch{}
            loaded.delete(page);
          }
        }
      }
    }
    return {model_version:MODEL,archive_sha256:plan.archive_sha256 || null,checks:results,controls,instrumentation,scheduling:{strategy:"manifest_then_parsed_scripts",requested:plan.checks.length,attempted:results.filter(check=>check.attempted).length,verified_source_reads:verifiedSources.size,page_catalogs:pageCatalog.size,deadline_ms:14000,deadline_reached:results.some(check=>!check.attempted)},
      method:"Sandboxed AST recipes plus real Chrome control and payload tests",network_policy:"Existing network namespace unchanged; no target-domain connection permitted."};
  } finally {
    try{fs.unlinkSync(path.join(extensionPath,pageName));}catch{/* outer private workspace is also discarded */}
    for(const targetId of validationTargets){try{await cdp.send('Target.closeTarget',{targetId},undefined,500);}catch{/* entire Chrome scope is stopped at run end */}}
  }
}
module.exports={run,readPlan,checkedSource,callerResourcePages,callerExtensionPages,permissiveScriptSources,verifyFlowRecipe,flowValue,flowCases};
