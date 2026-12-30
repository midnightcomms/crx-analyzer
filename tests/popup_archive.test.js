const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
async function check(supported){
 const nodes=new Map(),messages=[],native=[],events=new Map();
 const node=id=>{if(!nodes.has(id))nodes.set(id,{id,checked:false,disabled:false,value:'store',textContent:'',addEventListener(type,fn){events.set(id+':'+type,fn)},setAttribute(){},replaceChildren(){}});return nodes.get(id)};
 const chrome={runtime:{id:'self',getURL:s=>s,async sendMessage(message){messages.push(message);return {ok:true}}},management:{async getAll(){return [{type:'extension',id:'a'.repeat(32),name:'Test'}]}},tabs:{async create(){}},storage:{local:{async get(){return {}},async set(){}},onChanged:{addListener(){}}}};
 const context={chrome,document:{querySelector:node,querySelectorAll:()=>[],body:{dataset:{}}},navigator:{userAgent:'Chrome/159.0'},crypto:{randomUUID:()=> 'a'.repeat(32)},Date,console,async hostMessage(operation,data){native.push({operation,...data});if(operation==='ping')return {protocol_version:2,capabilities:supported?['retain_crx_archive']:[]};if(operation==='dynamic_status')return {available:true};return {imported:true,keep_archive:true}}};
 vm.createContext(context);vm.runInContext(fs.readFileSync('extension/popup.js','utf8'),context);
 await new Promise(r=>setImmediate(r));assert.equal(node('#keep-archive').disabled,!supported);assert.equal(node('#keep-archive').checked,false);
 if(!supported)return;
 await vm.runInContext('checkAnalysis({id:"test",name:"Test"},"static")',context);assert.equal(messages.at(-1).keep_archive,false);
 node('#keep-archive').checked=true;
 await vm.runInContext('checkAnalysis({id:"test",name:"Test"},"dynamic")',context);assert.equal(messages.at(-1).keep_archive,true);
 await events.get('#batch:click')();assert.equal(native.find(r=>r.operation==='start_batch').data.keep_archive,true);
 await events.get('#catalog-batch:click')();assert.equal(native.find(r=>r.operation==='start_catalog_batch').data.keep_archive,true);
}
Promise.all([check(true),check(false)]).then(()=>console.log('Popup archive choice, capability and batch propagation passed')).catch(error=>{console.error(error);process.exitCode=1});
