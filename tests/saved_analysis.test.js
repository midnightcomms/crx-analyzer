const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
class Element{
 constructor(tag){this.tag=tag;this.children=[];this.dataset={};this.events={};this.disabled=false;this.value='static';}
 append(...children){this.children.push(...children)}setAttribute(){}addEventListener(type,fn){this.events[type]=fn}get options(){return this.children}
 find(tag){return this.children.find(c=>c.tag===tag)||this.children.map(c=>c.find?.(tag)).find(Boolean)}
}
const tick=()=>new Promise(r=>setImmediate(r));
async function scenario({available=true,browser=true,supported=true,fail=false}={}){
 const requests=[],messages=[];let settle;
 const context={window:{},document:{createElement:tag=>new Element(tag)},async hostMessage(operation,data){requests.push({operation,data});if(operation==='ping')return {capabilities:supported?['analyze_saved_crx_and_save']:[]};if(operation==='saved_archive_status')return {available,download_allowed:false,reason:'Saved archive missing. No download was attempted.'};if(operation==='dynamic_status')return {available:browser};throw new Error('Unexpected operation')},chrome:{runtime:{sendMessage(m){messages.push(m);return new Promise(r=>{settle=r})}}}};
 vm.createContext(context);vm.runInContext(fs.readFileSync('extension/saved-analysis.js','utf8'),context);
 const id='a'.repeat(32),a=context.window.savedArchiveAnalysis.create({id,name:'Test'}),b=context.window.savedArchiveAnalysis.create({id,name:'Test'});
 await tick();await tick();const button=a.find('button'),mode=a.find('select');
 assert.equal(button.disabled,!available||!supported);assert.equal(requests.filter(r=>r.operation==='ping').length,1);
 if(!available||!supported){assert.equal(messages.length,0);return;}
 assert.equal(mode.options[1].disabled,!browser);assert.equal(mode.value,browser?'dynamic':'static');mode.value='static';
 const active=button.events.click();assert.equal(button.disabled,true);assert.equal(b.find('button').disabled,true);assert.equal(messages[0].type,'analyze_saved_archive');assert.equal(messages[0].mode,'static');assert.equal(messages[0].source_report_id,id);
 await b.find('button').events.click();assert.equal(messages.length,1);
 settle(fail?{ok:false,error:'Corrupt saved archive; no download'}:{ok:true,id:'new'});await active;
 assert.equal(button.disabled,false);assert.equal(b.find('button').disabled,false);
 assert.ok(a.children.at(-1).textContent.includes(fail?'Corrupt saved archive':'This report is unchanged'));
 assert.ok(requests.every(r=>['ping','saved_archive_status','dynamic_status'].includes(r.operation)));
}
Promise.all([scenario(),scenario({browser:false}),scenario({available:false}),scenario({supported:false}),scenario({fail:true})]).then(()=>console.log('Saved archive UI: shared state, both modes, missing archives and failed runs passed')).catch(error=>{console.error(error);process.exitCode=1});
