const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

function backgroundContext(chrome) {
  const event={addListener(){}};
  chrome.runtime.onInstalled=event;chrome.runtime.onStartup=event;
  chrome.runtime.getManifest=()=>({version:'0.2.0.14'});
  chrome.management={onEnabled:event,onDisabled:event};
  return {chrome,importScripts(){},extensionUpgrade:{packagedId:'iolpdellfmojghkcgmdfanleeoaohefa'},
    crypto:{randomUUID:()=> '12345678-1234-1234-1234-123456789abc'},Date};
}

async function scenario(nativeResponse, mode = "static", keepArchive = false) {
  let listener;
  let onNativeMessage;
  let onDisconnect;
  let posted;
  let opened;
  let disconnected = false;
  let answered;
  const port = {
    onMessage: { addListener(fn) { onNativeMessage = fn; } },
    onDisconnect: { addListener(fn) { onDisconnect = fn; } },
    postMessage(message) { posted = message; },
    disconnect() { disconnected = true; }
  };
  const chrome = {
    runtime: {
      onMessage: { addListener(fn) { listener = fn; } },
      connectNative() { return port; },
      getURL(path) { return `chrome-extension://local/${path}`; },
      lastError: null
    },
    tabs: { async create(tab) { opened = tab.url; } }
  };
  vm.runInNewContext(fs.readFileSync("extension/background.js", "utf8"),backgroundContext(chrome));
  assert.equal(listener({ type: "analyze_item", mode, keep_archive:keepArchive, item: { id: "mgijmajocgfcbeboacabfgobmjgjcoja", name: "Sample" }, browser_version: "158.0" }, null, value => { answered = value; }), true);
  assert.equal(posted.operation, mode === "dynamic" ? "dynamic_analyze_and_save" : "analyze_and_save");
  assert.equal(posted.data.item.name, "Sample");
  assert.equal(posted.data.keep_archive,keepArchive);
  onNativeMessage(nativeResponse);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(disconnected, true);
  onDisconnect();
  if (nativeResponse.ok && (!keepArchive || nativeResponse.result?.archive_retained === true)) {
    assert.equal(answered.ok, true);
    assert.match(opened, /report\.html\?id=12345678/);
  } else {
    assert.equal(answered.ok, false);
    assert.equal(opened, undefined);
  }
}

Promise.all([scenario({ok:true,result:{archive_retained:true}},"dynamic",true), scenario({ok:true},"static",true), scenario({ ok: true }), scenario({ ok: false, error: "archive unavailable" }),
  scenario({ok:true}, "dynamic"), scenario({ok:false,error:"containment unavailable"}, "dynamic")])
  .catch(error => { console.error(error); process.exitCode = 1; });

async function healthScenario() {
  let listener, onMessage, onDisconnect, posted, connects=0, answers=0;
  const states=[];
  const port={onMessage:{addListener(fn){onMessage=fn;}},onDisconnect:{addListener(fn){onDisconnect=fn;}},
    postMessage(value){posted=value;},disconnect(){onDisconnect();}};
  const chrome={runtime:{onMessage:{addListener(fn){listener=fn;}},connectNative(){connects++;return port;},lastError:null},
    storage:{local:{async set(value){states.push(value.last_health_check);}}},
    tabs:{create(){throw new Error('Diagnostics must not open scan results');}}};
  vm.runInNewContext(fs.readFileSync('extension/background.js','utf8'),backgroundContext(chrome));
  assert.equal(listener({type:'run_health_check',mode:'arbitrary-command'},null,()=>{}),false);
  assert.equal(connects,0);
  assert.equal(listener({type:'run_health_check',mode:'deep'},null,()=>{answers++;throw new Error('Options tab closed');}),true);
  assert.equal(posted.operation,'health_check');assert.equal(posted.data.mode,'deep');
  let busy;
  assert.equal(listener({type:'run_health_check',mode:'quick'},null,value=>{busy=value;}),false);
  assert.equal(busy.ok,false);assert.equal(connects,1);
  onMessage({ok:true,result:{mode:'deep',overall:'ready'}});
  onDisconnect();
  assert.equal(answers,1);
  assert.equal(states.at(-1).state,'complete');
  assert.equal(states.at(-1).result.overall,'ready');
  assert.equal(states.at(-1).extension_version,'0.2.0.14');
  assert.equal(states.filter(item=>item.state==='complete').length,1);
  assert.equal(listener({type:'run_health_check',mode:'quick'},null,()=>{}),true);
  chrome.runtime.lastError={message:'Host not found'};onDisconnect();
  assert.equal(states.at(-1).state,'failed');assert.equal(states.at(-1).error,'Host not found');
}
healthScenario().catch(error=>{console.error(error);process.exitCode=1;});

async function savedScenario(mode,validProof=true){
 let listener,onMessage,posted,opened,reply;
 const newId='12345678-1234-1234-1234-123456789abc',source='11111111-1111-1111-1111-111111111111';
 const port={onMessage:{addListener(fn){onMessage=fn}},onDisconnect:{addListener(){}},postMessage(v){posted=v},disconnect(){}};
 const chrome={runtime:{onMessage:{addListener(fn){listener=fn}},connectNative(){return port},getURL:s=>s},tabs:{async create(v){opened=v.url}}};
 vm.runInNewContext(fs.readFileSync('extension/background.js','utf8'),backgroundContext(chrome));
 assert.equal(listener({type:'analyze_saved_archive',source_report_id:source,mode,name:'Saved test'},null,v=>{reply=v}),true);
 assert.equal(posted.operation,'analyze_saved_crx_and_save');assert.equal(posted.data.source_report_id,source);assert.equal(posted.data.report_id,newId);assert.equal(posted.data.mode,mode);
 assert.deepEqual(Object.keys(posted).sort(),['data','operation','request_id']);assert.deepEqual(Object.keys(posted.data).sort(),['mode','report_id','source_report_id']);
 onMessage({ok:true,result:validProof?{id:newId,source_report_id:source,archive_source:'saved_archive',new_archive_download:false}:{id:newId,new_archive_download:true}});
 await new Promise(r=>setImmediate(r));assert.equal(reply.ok,validProof);assert.equal(Boolean(opened),validProof);
 let invalid;assert.equal(listener({type:'analyze_saved_archive',source_report_id:'../outside',mode},null,v=>{invalid=v}),false);assert.equal(invalid.ok,false);
}
Promise.all([savedScenario('static'),savedScenario('dynamic'),savedScenario('static',false)]).catch(error=>{console.error(error);process.exitCode=1});
