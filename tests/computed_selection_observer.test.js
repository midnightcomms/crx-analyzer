'use strict';
const assert=require('node:assert/strict');
const {createHash}=require('node:crypto');
const {create}=require('../tools/offline_callsite_observer.js');
(async()=>{
 const source='function sink(value){box.innerHTML=value;} function route(){owner[key](value);}';
 const sha=createHash('sha256').update(source).digest('hex');
 const selection={start:{line:0,column:59},end:{line:0,column:69}};
 const check={rule_id:'html_sink',evidence:{file:'renamed.js',line:1,column:22},validation:{analyzed_text_sha256:sha,source_context:{source_site:{start:{line:0,column:21},end:{line:0,column:40}},function:{start:{line:0,column:0},end:{line:0,column:41}},input_expression:'value'},caller_trust:{routes:{computed_selection_recipes:[{model_version:'computed-selection-monitor-v1',source_site:selection,owner_expression:'owner',key_expression:'key'}]}}}};
 for(const variant of ['data','accessor','proxy','object-key','wrong-hash']){
  const observer=create({checks:[check]},()=>source);const commands=[];let selected;
  let resumed;const finished=new Promise(resolve=>{resumed=resolve;});
  async function send(method,params){
   commands.push({method,params});
   if(method==='Debugger.setBreakpointByUrl'){const breakpointId='break'+params.columnNumber;if(params.columnNumber===59)selected=breakpointId;return {breakpointId};}
   if(method==='Debugger.evaluateOnCallFrame'){
    assert.equal(params.throwOnSideEffect,true);
    if(params.expression==='key')return {result:variant==='object-key'?{type:'object',objectId:'key'}:{type:'string',value:'run'}};
    if(params.expression==='owner')return {result:{type:'object',subtype:variant==='proxy'?'proxy':undefined,objectId:'owner'}};
    assert.fail('Unexpected evaluation: '+params.expression);
   }
   if(method==='Runtime.getProperties')return {result:[{name:'run',isOwn:true,...(variant==='accessor'?{get:{type:'function',objectId:'getter'}}:{value:{type:'function',objectId:'callback'}})}]};
   if(method==='Debugger.resume')resumed();
   return {};
  }
  await observer.attach(send,'session');
  await observer.attach(send,'session');
  observer.scriptParsed({sessionId:'session',params:{url:'chrome-extension://'+'a'.repeat(32)+'/renamed.js',scriptId:'script',hash:variant==='wrong-hash'?'wrong':sha}});
  observer.paused(send,{sessionId:'session',params:{hitBreakpoints:[selected],callFrames:[{callFrameId:'frame',location:{scriptId:'script',lineNumber:0,columnNumber:59}}]}},'target');
  await finished;
  const record=observer.finish().checks[0];
  if(variant==='data'){
   assert.equal(record.selection_observations.length,1);assert.equal(record.selection_observations[0].selected.value_type,'function');assert.equal(record.selection_observations[0].property,'run');
   assert.equal(record.selection_breakpoint_installs,1,'Repeated attachment must not duplicate a logical monitor');
  }else{
   assert.equal(record.selection_observations.length,0);
   const expected={accessor:'accessor_refused',proxy:'owner_inspection_refused','object-key':'key_inspection_refused'}[variant];
   if(expected)assert(record.selection_attempts.some(a=>a.status===expected));
  }
  if(variant==='wrong-hash')assert(!commands.some(c=>c.method==='Debugger.evaluateOnCallFrame'));
  else assert(commands.some(c=>c.method==='Runtime.releaseObjectGroup'));
  assert(!commands.some(c=>c.method==='Runtime.callFunctionOn'),'A selection snapshot must not invoke a callback or getter');
  await observer.stopRoutes(send);
  assert(commands.some(c=>c.method==='Debugger.removeBreakpoint'&&c.params.breakpointId===selected),'Rejected monitors may retire immediately; all selection monitors must be removed by stopRoutes');
  observer.stop();
 }
 const captured=structuredClone(check);captured.validation.caller_trust.routes.computed_selection_recipes=[];
 captured.validation.source_context.capture={start:{line:0,column:0},end:{line:0,column:20},expression:'sink'};
 const reuse=create({checks:[captured]},()=>source);let captureId,finish;let evaluations=0;
 async function captureSend(method,params,sid){
  if(method==='Debugger.setBreakpointByUrl'){const breakpointId='capture'+sid+params.columnNumber;if(params.columnNumber===0)captureId=breakpointId;return {breakpointId};}
  if(method==='Debugger.evaluateOnCallFrame'){evaluations++;return {result:{type:'function',objectId:'original'}};}
  if(method==='Runtime.getProperties')return {internalProperties:[{name:'[[FunctionLocation]]',value:{value:{scriptId:'script',lineNumber:0,columnNumber:1}}}]};
  if(method==='Debugger.resume')finish();
  return {};
 }
 for(const sid of ['baseline','ordinary']){
  await reuse.attach(captureSend,sid);reuse.scriptParsed({sessionId:sid,params:{url:'chrome-extension://'+'a'.repeat(32)+'/renamed.js',scriptId:'script',hash:sha}});
  if(sid==='ordinary')await reuse.beginCallerProbe({id:'probe'});
  const done=new Promise(resolve=>{finish=resolve;});reuse.paused(captureSend,{sessionId:sid,params:{hitBreakpoints:[captureId],callFrames:[{callFrameId:'frame',location:{scriptId:'script',lineNumber:0,columnNumber:5}}]}},'target');await done;
 }
 assert.equal(evaluations,1,'Ordinary probes must reuse an already verified original function');
 assert.equal(reuse.finish().checks[0].captures,1);
 console.log('Computed selection observer controls passed');
})().catch(error=>{console.error(error);process.exitCode=1;});
