"use strict";
// Trusted CDP controller. Never loaded into the host browser or Node-evaluated
// with extension source. All evaluation occurs in the existing offline Chrome.
const {createHash,randomBytes}=require('node:crypto');
const hash=(s,encoding='utf8')=>createHash('sha256').update(s,encoding).digest('hex');
const key=c=>`${c.rule_id}:${c.evidence.file}:${c.evidence.line}:${c.evidence.column}`;
const escape=s=>s.replace(/[.*+?^${}()|[\]\\]/g,'\\$&');
const safe=/^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|\[(?:[A-Za-z_$][\w$]*|\d+)\])*$/;
const inside=(p,range)=>p && range && (p.lineNumber>range.start.line || p.lineNumber===range.start.line && p.columnNumber>=range.start.column)
 && (p.lineNumber<range.end.line || p.lineNumber===range.end.line && p.columnNumber<=range.end.column);
const wait=ms=>new Promise(r=>setTimeout(r,ms));
function guardValue(value){
 if(!value)return null;
 const result={value_type:value.type,value_subtype:value.subtype||null};
 if(value.type==='undefined')return {...result,truthy:false};
 if(value.type==='object')return {...result,truthy:value.subtype!=='null'};
 if(value.type==='function'||value.type==='symbol')return {...result,truthy:true};
 if(value.type==='boolean')return {...result,primitive_value:value.value,truthy:value.value};
 if(value.type==='string'&&typeof value.value==='string')return {...result,string_length:value.value.length,truthy:value.value.length>0};
 if(value.type==='number'){
  if(typeof value.value==='number')return {...result,number_value:value.value,truthy:!!value.value};
  if(['NaN','-0','Infinity','-Infinity'].includes(value.unserializableValue))return {...result,number_token:value.unserializableValue,truthy:!['NaN','-0'].includes(value.unserializableValue)};
 }
 return null;
}
async function guardProperty(send,owner,sid,property){
 let current=owner;
 for(let depth=0;depth<4;depth++){
  if(current?.subtype==='proxy'||!current?.objectId)return {unavailable:'proxy_or_unknown_prototype'};
  const properties=await send('Runtime.getProperties',{objectId:current.objectId,ownProperties:true},sid,160);
  if(properties.exceptionDetails)return {unavailable:'descriptor_inspection_refused'};
  const descriptor=(properties.result||[]).find(p=>p.name===property&&p.isOwn===true);
  if(descriptor){
   if(descriptor.get||descriptor.set)return {unavailable:'accessor_refused'};
   const value=guardValue(descriptor.value);if(!value)return {unavailable:'unsupported_property_value'};
   const measured={...value,lookup_kind:depth===0?'own_data':'prototype_data',lookup_depth:depth,prototype_chain_complete:false};
   Object.defineProperty(measured,'remoteValue',{value:descriptor.value});return measured;
  }
  const prototype=(properties.internalProperties||[]).find(p=>p.name==='[[Prototype]]')?.value;
  if(prototype?.subtype==='null')return {...guardValue({type:'undefined'}),lookup_kind:'absent',lookup_depth:depth,prototype_chain_complete:true,lookup_method:'explicit_null_prototype'};
  if(!prototype?.objectId){
   // CDP can omit [[Prototype]] for a terminal object. Do not infer null
   // from that omission: ask its native inherited-descriptor query as well.
   const complete=await send('Runtime.getProperties',{objectId:current.objectId,ownProperties:false},sid,160);
   if(complete.exceptionDetails||!Array.isArray(complete.result))return {unavailable:'inherited_descriptor_query_refused'};
   if(complete.result.some(p=>p.name===property))return {unavailable:'untraced_inherited_property'};
   if((complete.internalProperties||[]).some(p=>p.name==='[[Prototype]]'&&p.value?.objectId))return {unavailable:'prototype_changed_during_inspection'};
   return {...guardValue({type:'undefined'}),lookup_kind:'absent',lookup_depth:depth,prototype_chain_complete:true,inherited_descriptors_checked:true,lookup_method:'native_inherited_descriptors'};
  }
  current=prototype;
 }
 return {unavailable:'prototype_depth_limit'};
}
function create(plan,sourceFor,expectedId,additionalSourceFor=null){
 const entries=[];const breaks=new Map();const scripts=new Map();let pauses=0;let phase='baseline';let stopped=false;let routesStopped=false;let activeProbe=null;const phasePauses=new Map();const callerFilePauses=new Map();const callerFilesLimited=new Set();
 const handlerChecks=(plan.caller_probes||[]).filter(probe=>probe.handler).slice(0,20).map(probe=>({rule_id:'message_handler',evidence:{file:probe.file,line:probe.handler.start.line+1,column:probe.handler.start.column+1},validation:{analyzed_text_sha256:probe.source_sha256,source_context:{source_site:probe.handler,function:probe.handler,sample_expressions:[probe.event_parameter+'.origin',...(probe.fields||[]).filter(p=>p.length).slice(0,3).map(p=>probe.event_parameter+'.data.'+p.join('.'))]}}}));
 const locations=new Map();const fileHashes=new Map();const captureWaitedFiles=new Set();const suspendedEntries=new Map();
 const supportingHashes=new Map();let supportingBytes=0;
 for(const check of [...plan.checks,...handlerChecks]){
  if(!['html_sink','dynamic_code','message_handler'].includes(check.rule_id))continue;
  const context=check.validation?.source_context;
  const record={model_version:'original-callsite-v1',check_key:key(check),source_sha256:check.validation.analyzed_text_sha256,
   breakpoint_installs:0,site_breakpoint_installs:0,route_breakpoint_installs:0,guard_breakpoint_installs:0,guard_breakpoint_hits:0,guard_attempts:[],predicate_breakpoint_installs:0,predicate_observations:[],selection_breakpoint_installs:0,selection_observations:[],selection_attempts:[],producer_breakpoint_installs:0,producer_observations:[],producer_attempts:[],entry_breakpoint_installs:0,entry_observations:[],write_breakpoint_installs:0,write_observations:[],owner_matches:[],verified_scripts:0,hits:[],captures:0,replays:[],caller_witnesses:[],caller_witness_attempts:[],route_observations:[],guard_observations:[],rejected_locations:0};
  const routes=(check.validation?.caller_trust?.routes?.runtime_edges||[]).slice(0,4);
  const guards=(check.validation?.caller_trust?.routes?.guard_recipes||[]).slice(0,2);
  const predicates=(check.validation?.caller_trust?.routes?.predicate_recipes||[]).slice(0,2);
  const writes=(check.validation?.caller_trust?.routes?.property_write_recipes||[]).slice(0,2);
  const selections=(check.validation?.caller_trust?.routes?.computed_selection_recipes||[]).slice(0,2);
  const producers=(check.validation?.caller_trust?.routes?.producer_value_recipes||[]).slice(0,2);
  const pathEntries=(check.validation?.caller_trust?.routes?.caller_entry_recipes||[]).slice(0,4);
  const entry={check,context,record,routes,pathEntries,entryAttempts:new Map(),guards,predicates,writes,selections,producers,producerAttempts:0,selectionAttempts:0,guardAttempts:new Map(),predicateAttempts:0,routeAttempts:0,captureAttempts:new Map(),writeRefs:[],ownerGroups:[],writeAttempts:0,captures:[],hashes:[]};entries.push(entry);
  if(!context?.source_site){record.unavailable='No source-bound AST positions were prepared.';continue;}
  try{const cacheKey=check.evidence.file+':'+check.validation.analyzed_text_sha256;if(!fileHashes.has(cacheKey)){const source=sourceFor(check);fileHashes.set(cacheKey,[hash(source),hash(source,'utf16le')]);}entry.hashes=fileHashes.get(cacheKey);}
  catch(error){record.unavailable=String(error.message).slice(0,180);}
 }
 async function attach(send,sid){
  const deadline=Date.now()+1200;
  for(const entry of entries){
   if(stopped)return;
   if(entry.record.unavailable||entry.check.rule_id==='message_handler')continue;
   const ranges=[['site',entry.context.source_site],['capture',entry.context.capture],...(!routesStopped?entry.routes.map(route=>['route',route.source_site,route]):[]),...(!routesStopped?entry.guards.map(guard=>['guard',guard.source_site,guard]):[]),...(!routesStopped?entry.predicates.map(predicate=>['predicate',predicate.source_site,predicate]):[]),...(!routesStopped?entry.writes.map(write=>['write',write.source_site,write]):[]),...(!routesStopped?entry.selections.map(selection=>['selection',selection.source_site,selection]):[])].filter(([,range])=>range?.start);
   if(!routesStopped)ranges.push(...entry.pathEntries.map(route=>['entry',route.source_site,route]));
   if(!routesStopped)ranges.push(...entry.producers.map(route=>['producer',route.source_site,route]));
   for(const [kind,range,route]of ranges){
    if(kind==='entry'&&((entry.entryAttempts.get(route)||{})[phase]||0)>=1)continue;
    if(stopped || Date.now()>deadline){entry.record.install_error='Breakpoint setup reached its per-context budget.';return;}
    try{
     const id=expectedId?escape(expectedId):'[a-p]{32}';
     const locationKey=`${sid}:${entry.check.evidence.file}:${range.start.line}:${range.start.column}`;
     const result=locations.has(locationKey)?{breakpointId:locations.get(locationKey)}:await send('Debugger.setBreakpointByUrl',{urlRegex:`^chrome-extension://${id}/${escape(entry.check.evidence.file)}$`,lineNumber:range.start.line,columnNumber:range.start.column},sid,700);
     locations.set(locationKey,result.breakpointId);const breakKey=`${sid}:${result.breakpointId}`;if(!breaks.has(breakKey))breaks.set(breakKey,[]);const matches=breaks.get(breakKey);if(matches.some(m=>m.entry===entry&&m.kind===kind&&m.range===range&&m.route===route))continue;matches.push({entry,kind,range,route});entry.record.breakpoint_installs++;if(kind==='site')entry.record.site_breakpoint_installs++;if(kind==='route')entry.record.route_breakpoint_installs++;if(kind==='guard')entry.record.guard_breakpoint_installs++;if(kind==='predicate')entry.record.predicate_breakpoint_installs++;if(kind==='write')entry.record.write_breakpoint_installs++;if(kind==='selection')entry.record.selection_breakpoint_installs++;if(kind==='producer')entry.record.producer_breakpoint_installs++;if(kind==='entry')entry.record.entry_breakpoint_installs++;
    }catch(error){entry.record.install_error=String(error.message).slice(0,120);}
   }
  }
 }
 async function functionOrigin(send,value,sid){
  if(value?.type!=='function'||value.subtype==='proxy'||!value.objectId)return null;
  const properties=await send('Runtime.getProperties',{objectId:value.objectId,ownProperties:true},sid,120);
  if(properties.exceptionDetails)return null;
  const internal=properties.internalProperties||[];
  if(internal.some(p=>['[[TargetFunction]]','[[BoundTargetFunction]]','[[ProxyTarget]]'].includes(p.name)))return null;
  const location=internal.find(p=>p.name==='[[FunctionLocation]]')?.value?.value;
  const script=location&&scripts.get(`${sid}:${location.scriptId}`);
  if(!script||script.overridden||!script.source_sha256||!script.archive_verified&&!script.verified.length)return null;
  return {model_version:'native-function-location-v1',extension_id:expectedId,file:script.file,source_sha256:script.source_sha256,location:{line:location.lineNumber,column:location.columnNumber}};
 }
 function scriptParsed(message){
  const p=message.params;let file;
  try{const u=new URL(p.url);if(u.protocol!=='chrome-extension:' || expectedId && u.hostname!==expectedId)return;file=decodeURIComponent(u.pathname.slice(1));}catch{return;}
  const matches=entries.filter(e=>e.check.evidence.file===file && !e.record.unavailable);
  const verified=matches.filter(e=>!p.hasSourceURL && e.hashes.includes(String(p.hash).toLowerCase()));
  let supporting=null;
  if(!verified.length&&!p.hasSourceURL&&additionalSourceFor){
   if(!supportingHashes.has(file)&&supportingHashes.size<100){
    try{const source=additionalSourceFor(file);const size=Buffer.byteLength(source,'utf8');if(size>10*1024*1024||supportingBytes+size>64*1024*1024)throw new Error('Supporting source hash budget reached');supportingBytes+=size;supportingHashes.set(file,[hash(source),hash(source,'utf16le')]);}
    catch{supportingHashes.set(file,null);}
   }
   const hashes=supportingHashes.get(file);if(hashes?.includes(String(p.hash).toLowerCase()))supporting=hashes[0];
  }
  if(scripts.size<500)scripts.set(`${message.sessionId}:${p.scriptId}`,{verified,archive_verified:!!supporting,file,url:p.url,source_sha256:verified[0]?.check.validation.analyzed_text_sha256||supporting,contextId:p.executionContextId,overridden:!!p.hasSourceURL});
  for(const e of matches){if(verified.includes(e))e.record.verified_scripts++;else e.record.browser_hash_unverified=true;}
 }
 function breakpointResolved(message){
  const matches=breaks.get(`${message.sessionId}:${message.params.breakpointId}`)||[];
  for(const match of matches.filter(match=>['predicate','write'].includes(match.kind))){
   const field=match.kind==='write'?'write_resolutions':'predicate_resolutions';
   if(!match.entry.record[field])match.entry.record[field]=[];
   if(match.entry.record[field].length<4)match.entry.record[field].push({location:message.params.location,inside_prepared_range:inside(message.params.location,match.range)});
  }
 }
 function paused(send,message,targetId){
  const sid=message.sessionId;const matched=(message.params.hitBreakpoints||[]).flatMap(id=>breaks.get(`${sid}:${id}`)||[]);
  if(!matched.length)return false;
  const frame=message.params.callFrames?.[0];const script=frame && scripts.get(`${sid}:${frame.location.scriptId}`);
  const valid=matched.filter(m=>frame && script?.verified.includes(m.entry) && inside(frame.location,m.range));
  for(const m of matched)if(!valid.includes(m)){m.entry.record.rejected_locations++;if(['guard','write'].includes(m.kind)){m.entry.record[m.kind==='write'?'rejected_write_location':'rejected_guard_location']={actual:frame?.location,requested:m.range};}}
  const resume=()=>send('Debugger.resume',{},sid,400).catch(()=>{});
  if(matched.length&&!valid.length){
   const removals=[];for(const id of message.params.hitBreakpoints||[]){const k=`${sid}:${id}`;if(!breaks.has(k))continue;breaks.delete(k);for(const [location,value]of locations)if(location.startsWith(sid+':')&&value===id)locations.delete(location);removals.push(send('Debugger.removeBreakpoint',{breakpointId:id},sid,100).catch(()=>{}));}
   for(const m of matched)m.entry.record.rejected_breakpoint_retired=true;
   Promise.all(removals).finally(resume);return true;
  }
  const needed=({entry,kind,route})=>{
   if(phase==='ordinary_caller_probe'&&!['capture','site'].includes(kind)&&(callerFilePauses.get(entry.check.evidence.file)||0)>=8){callerFilesLimited.add(entry.check.evidence.file);return false;}
   if(kind==='entry'){const attempts=entry.entryAttempts.get(route)||{};return !routesStopped&&['baseline','ordinary_caller_probe'].includes(phase)&&(attempts[phase]||0)<1&&Object.values(attempts).reduce((n,v)=>n+v,0)<2;}
   if(kind==='producer')return !routesStopped&&entry.producerAttempts<4;
   if(kind==='selection')return !routesStopped&&entry.selectionAttempts<4;
   if(kind==='guard')return !routesStopped&&entry.record.guard_observations.length<4&&(entry.guardAttempts.get(route)||0)<4;
   if(kind==='predicate')return !routesStopped&&entry.predicateAttempts<4;
   if(kind==='route')return !routesStopped&&entry.routeAttempts<8;
   if(kind==='write')return !routesStopped&&entry.writeAttempts<2;
   if(kind==='capture')return !(phase==='ordinary_caller_probe'&&entry.captures.length>0)&&!entry.captures.some(c=>c.sid===sid)&&(entry.captureAttempts.get(sid)||0)<4;
   return true;
  };
  const retire=async()=>{
   for(const id of message.params.hitBreakpoints||[]){const k=`${sid}:${id}`,matches=breaks.get(k);if(matches?.length&&matches.every(m=>!needed(m))){
    if(!routesStopped&&matches.every(m=>m.kind==='entry')&&matches.some(m=>Object.values(m.entry.entryAttempts.get(m.route)||{}).reduce((n,v)=>n+v,0)<2))suspendedEntries.set(k,{sid,send,matches});
    breaks.delete(k);for(const [location,value]of locations)if(location.startsWith(sid+':')&&value===id)locations.delete(location);await send('Debugger.removeBreakpoint',{breakpointId:id},sid,100).catch(()=>{});
   }}
  };
  if(stopped){resume();return true;}
  const actionable=valid.filter(m=>needed(m)&&(['capture','site'].includes(m.kind)||['baseline','ordinary_caller_probe'].includes(phase)));
  if(!actionable.length){resume();retire();return true;}
  const phaseCount=(phasePauses.get(phase)||0)+1;phasePauses.set(phase,phaseCount);if(!valid.length || ++pauses>200 || phase==='ordinary_caller_probe'&&phaseCount>60){
   stopped=true;suspendedEntries.clear();const removals=[...breaks.keys()].map(k=>{const colon=k.indexOf(':');return send('Debugger.removeBreakpoint',{breakpointId:k.slice(colon+1)},k.slice(0,colon),100).catch(()=>{});});breaks.clear();locations.clear();Promise.all(removals).finally(resume);return true;
  }
  if(phase==='ordinary_caller_probe'&&actionable.some(m=>!['capture','site'].includes(m.kind)))callerFilePauses.set(script.file,(callerFilePauses.get(script.file)||0)+1);
  const timer=setTimeout(resume,550);
  const pauseDeadline=Date.now()+500;
  (async()=>{
   for(const {entry,kind,route}of actionable){
    if(Date.now()>pauseDeadline)break;
    if(kind==='entry'){
     const attempts=entry.entryAttempts.get(route)||{};attempts[phase]=(attempts[phase]||0)+1;entry.entryAttempts.set(route,attempts);
     if(routesStopped||!['baseline','ordinary_caller_probe'].includes(phase)||route.model_version!=='caller-entry-monitor-v1'||!inside(frame.functionLocation,route.function_header)){entry.record.entry_location_rejected=(entry.record.entry_location_rejected||0)+1;continue;}
     if(entry.record.entry_observations.length<8)entry.record.entry_observations.push({model_version:'caller-entry-observation-v1',phase,probe_id:activeProbe?.id||null,source_sha256:entry.check.validation.analyzed_text_sha256,role:route.role,call_depth:route.call_depth??null,source_site:route.source_site,function_header:route.function_header,function_range:route.function_range,call_site:route.call_site,setup_site:route.setup_site??null,location:frame.location,function_location:frame.functionLocation});
    }else if(kind==='producer'){
     if(routesStopped||!['baseline','ordinary_caller_probe'].includes(phase)||entry.producerAttempts>=4||route.model_version!=='producer-value-monitor-v1'||!/^[A-Za-z_$][\w$]*$/.test(route.result_expression||'')||!inside(frame.functionLocation,route.function_header))continue;
     entry.producerAttempts++;
     const attempt=status=>{if(entry.record.producer_attempts.length<4)entry.record.producer_attempts.push({status,phase,source_site:route.source_site,result_expression:route.result_expression});};
     const group=`crx_producer_${randomBytes(6).toString('hex')}`;
     try{
      const got=await send('Debugger.evaluateOnCallFrame',{callFrameId:frame.callFrameId,expression:route.result_expression,objectGroup:group,throwOnSideEffect:true,silent:true},sid,100);
      if(got.exceptionDetails||got.result?.subtype==='proxy'){attempt('value_inspection_refused');continue;}
      const value=guardValue(got.result);if(!value){attempt('value_type_unsupported');continue;}
      const path=Array.isArray(route.property_path)?route.property_path:[];const chain=[];let current=got.result,status=path.length?'complete':'not_requested';const deadline=Date.now()+160;
      for(const component of path){
       if(Date.now()>deadline||chain.length>=8){status='projection_budget';break;}
       if(typeof component!=='string'||component==='[*]'||component==='[computed]'){status='projection_key_unresolved';break;}
       if(!current?.objectId){status='primitive_before_projection';break;}
       if(current.subtype==='proxy'){status='proxy_refused';break;}
       const measured=await guardProperty(send,current,sid,component);if(measured.unavailable){status=measured.unavailable;break;}
       chain.push({property:component,state:{...measured}});current=measured.remoteValue;
      }
      entry.record.producer_observations.push({model_version:'producer-value-observation-v1',phase,source_sha256:entry.check.validation.analyzed_text_sha256,location:frame.location,function_location:frame.functionLocation,function_header:route.function_header,source_site:route.source_site,producer_site:route.producer_site,producer_expression:route.producer_expression,result_expression:route.result_expression,value,property_path:path,property_chain:chain,projection_status:status,side_effect_check:true,owner_is_proxy:false,accessors_invoked:false,scope:'Already-assigned local snapshot; the producer is not called by the monitor.'});
      attempt('local_value_observed');
     }catch{attempt('inspection_did_not_complete');}finally{await send('Runtime.releaseObjectGroup',{objectGroup:group},sid,80).catch(()=>{});}
    }else if(kind==='selection'){
     const plain=/^[A-Za-z_$][\w$]*$/;
     if(routesStopped||!['baseline','ordinary_caller_probe'].includes(phase)||entry.selectionAttempts>=4||route.model_version!=='computed-selection-monitor-v1'||!plain.test(route.owner_expression||'')||!plain.test(route.key_expression||''))continue;
     entry.selectionAttempts++;
     const attempt=status=>{if(entry.record.selection_attempts.length<4)entry.record.selection_attempts.push({status,phase,source_site:route.source_site,owner_expression:route.owner_expression,key_expression:route.key_expression});};
     const group=`crx_selection_${randomBytes(6).toString('hex')}`;
     try{
      const key=await send('Debugger.evaluateOnCallFrame',{callFrameId:frame.callFrameId,expression:route.key_expression,objectGroup:group,throwOnSideEffect:true,silent:true,returnByValue:true},sid,100);
      const raw=key.result;
      if(key.exceptionDetails||!raw||!(raw.type==='string'&&typeof raw.value==='string'&&raw.value.length<=80||raw.type==='number'&&Number.isSafeInteger(raw.value))){attempt('key_inspection_refused');continue;}
      const property=String(raw.value);
      const owner=await send('Debugger.evaluateOnCallFrame',{callFrameId:frame.callFrameId,expression:route.owner_expression,objectGroup:group,throwOnSideEffect:true,silent:true},sid,100);
      if(owner.exceptionDetails||!owner.result?.objectId||owner.result.subtype==='proxy'){attempt('owner_inspection_refused');continue;}
      const selected=await guardProperty(send,owner.result,sid,property);
      if(selected.unavailable){attempt(selected.unavailable);continue;}
      const propertyPath=Array.isArray(route.property_path)?route.property_path:[];
      const propertyChain=[];let current=selected.remoteValue;let projectionStatus=propertyPath.length?'complete':'not_requested';
      const projectionDeadline=Date.now()+160;
      for(const component of propertyPath){
       if(Date.now()>projectionDeadline||propertyChain.length>=8){projectionStatus='projection_budget';break;}
       if(typeof component!=='string'||component==='[*]'||component==='[computed]'){projectionStatus='projection_key_unresolved';break;}
       if(current?.subtype==='proxy'){projectionStatus='proxy_refused';break;}
       if(!current?.objectId){projectionStatus='primitive_before_projection';break;}
       const measured=await guardProperty(send,current,sid,component);
       if(measured.unavailable){projectionStatus=measured.unavailable;break;}
       propertyChain.push({property:component,state:{...measured}});current=measured.remoteValue;
      }
      let callbackTarget=null;
      if(selected.value_type==='function'&&selected.remoteValue?.objectId&&selected.remoteValue.subtype!=='proxy'){
       const props=await send('Runtime.getProperties',{objectId:selected.remoteValue.objectId,ownProperties:true},sid,100);
       const location=(props.internalProperties||[]).find(p=>p.name==='[[FunctionLocation]]')?.value?.value;
       const target=location&&scripts.get(`${sid}:${location.scriptId}`);
       if(target?.verified.includes(entry))callbackTarget={function_location:location,source_sha256:target.source_sha256,matches_original_function:inside(location,entry.context.function)};
      }
      entry.record.selection_observations.push({model_version:'computed-selection-observation-v1',phase,session_id:sid,pause_id:pauses,source_sha256:entry.check.validation.analyzed_text_sha256,location:frame.location,source_site:route.source_site,owner_expression:route.owner_expression,key_expression:route.key_expression,key_type:raw.type,key_value:raw.value,property,selected:{...selected},property_path:propertyPath,property_chain:propertyChain,projection_status:projectionStatus,callback_target:callbackTarget,owner_is_proxy:false,accessors_invoked:false,side_effect_check:true,scope:'Passive key, data-property path and callback-reference snapshots. Read execution, callback invocation and input authorization remain open.'});
      attempt('native_selection_observed');
     }finally{await send('Runtime.releaseObjectGroup',{objectGroup:group},sid,100).catch(()=>{});}
    }else if(kind==='write'){
     if(routesStopped||!['baseline','ordinary_caller_probe'].includes(phase)||entry.writeAttempts>=2||route.model_version!=='property-write-monitor-v1'||!/^[A-Za-z_$][\w$]*$/.test(route.owner_expression||'')||typeof route.property!=='string')continue;
     entry.writeAttempts++;
     const attempt=status=>{entry.record.write_attempts??=[];if(entry.record.write_attempts.length<4)entry.record.write_attempts.push({status,phase,property:route.property,source_site:route.source_site});};
     const group=`crx_owner_${randomBytes(6).toString('hex')}`;
     entry.ownerGroups.push({sid,group});
     const got=await send('Debugger.evaluateOnCallFrame',{callFrameId:frame.callFrameId,expression:route.owner_expression,objectGroup:group,throwOnSideEffect:true,silent:true},sid,160);
     if(got.exceptionDetails||got.result?.type!=='object'||!got.result.objectId||got.result.subtype==='proxy'){attempt('owner_inspection_refused');continue;}
     const before=await guardProperty(send,got.result,sid,route.property);if(before.unavailable){attempt(before.unavailable);continue;}
     let nativeNode=null;
     if(/^[A-Za-z_$][\w$]*$/.test(route.value_owner_expression||'')){
      const rhs=await send('Debugger.evaluateOnCallFrame',{callFrameId:frame.callFrameId,expression:route.value_owner_expression,objectGroup:group,throwOnSideEffect:true,silent:true},sid,100);
      if(!rhs.exceptionDetails&&rhs.result?.subtype==='node'&&rhs.result.objectId){
       try{const info=await send('DOM.describeNode',{objectId:rhs.result.objectId,depth:0},sid,100);if(info.node)nativeNode={node_type:info.node.nodeType,node_name:info.node.nodeName,child_count:info.node.childNodeCount??null};}catch{}
      }
     }
     const index=entry.record.write_observations.length;
     entry.record.write_observations.push({model_version:'property-write-observation-v1',phase,session_id:sid,source_sha256:entry.check.validation.analyzed_text_sha256,location:frame.location,source_site:route.source_site,owner_expression:route.owner_expression,property:route.property,value_expression:route.value_expression,assignment_site:route.assignment_site||route.source_site,observation_timing:route.observation_timing||"within_assignment_range",property_snapshot:{...before,own_data_property:before.lookup_kind==='own_data'},owner_is_proxy:false,accessors_invoked:false,side_effect_check:true,native_value_owner:nativeNode,scope:'Paused within a candidate assignment statement. The property snapshot may be before or after the assignment; its execution and input authorization are not established.'});
     entry.writeRefs.push({sid,objectId:got.result.objectId,group,index,property:route.property});
    }else if(kind==='predicate'){
     if(routesStopped||!['baseline','ordinary_caller_probe'].includes(phase)||entry.record.predicate_observations.length>=2||route.model_version!=='caller-predicate-v1'||!/^[A-Za-z_$][\w$]*$/.test(route.expression||'')||typeof route.condition!=='string'||route.condition.length>200||typeof route.required_truthy!=='boolean'||route.condition.replace(/\s/g,'')!==`(${route.required_truthy?'':'!'}${route.expression})`)continue;
     entry.predicateAttempts++;
     const measured=await send('Debugger.evaluateOnCallFrame',{callFrameId:frame.callFrameId,expression:route.expression,throwOnSideEffect:true,silent:true},sid,160);
     const value=!measured.exceptionDetails&&guardValue(measured.result);if(!value)continue;
     const outcome=await send('Debugger.evaluateOnCallFrame',{callFrameId:frame.callFrameId,expression:`!!${route.condition}`,throwOnSideEffect:true,silent:true,returnByValue:true},sid,160);
     if(outcome.exceptionDetails||typeof outcome.result?.value!=='boolean')continue;
     entry.record.predicate_observations.push({model_version:'caller-predicate-observation-v1',phase,source_sha256:entry.check.validation.analyzed_text_sha256,location:frame.location,source_site:route.source_site,call_site:route.call_site,expression:route.expression,condition:route.condition,required_truthy:route.required_truthy,lexical_binding:true,side_effect_check:true,...value,condition_satisfied:outcome.result.value});
    }else if(kind==='guard'){
     if(routesStopped||!['baseline','ordinary_caller_probe'].includes(phase)||entry.record.guard_observations.length>=4||!safe.test(route.owner_expression||'')||typeof route.property!=='string'||route.model_version!=='caller-guard-v1'||route.pure_conjunction!==true)continue;
     entry.record.guard_breakpoint_hits++;
     entry.guardAttempts.set(route,(entry.guardAttempts.get(route)||0)+1);
     const attempt=(status,valueType)=>{const record={phase,status,source_site:route.source_site,owner_expression:route.owner_expression,property:route.property,value_type:valueType||null};if(entry.record.guard_attempts.some(a=>a.status===status&&a.phase===phase&&a.source_site.start.line===route.source_site.start.line&&a.source_site.start.column===route.source_site.start.column))return;if(entry.record.guard_attempts.length<4)entry.record.guard_attempts.push(record);else entry.record.guard_attempts_truncated=true;};
     const owner=await send('Debugger.evaluateOnCallFrame',{callFrameId:frame.callFrameId,expression:route.owner_expression,throwOnSideEffect:true,silent:true},sid,180);
     if(owner.exceptionDetails||!owner.result?.objectId||owner.result.subtype==='proxy'){attempt('owner_inspection_refused');continue;}
     const measured=await guardProperty(send,owner.result,sid,route.property);
     if(measured.unavailable){attempt(measured.unavailable);continue;}
     if(typeof route.condition!=='string'||route.condition.length>200){attempt('condition_not_prepared');continue;}
     const condition=await send('Debugger.evaluateOnCallFrame',{callFrameId:frame.callFrameId,expression:`!!${route.condition}`,throwOnSideEffect:true,silent:true,returnByValue:true},sid,160);
     if(condition.exceptionDetails||typeof condition.result?.value!=='boolean'){attempt('condition_inspection_refused');continue;}
     let functionSource=null;try{functionSource=await functionOrigin(send,measured.remoteValue,sid);}catch{/* Missing provenance never changes the measured guard. */}
     entry.record.guard_observations.push({model_version:'caller-guard-observation-v2',phase,session_id:sid,source_sha256:entry.check.validation.analyzed_text_sha256,location:frame.location,source_site:route.source_site,call_site:route.call_site,owner_expression:route.owner_expression,property:route.property,condition:route.condition,condition_satisfied:condition.result.value,required:'falsy',pure_conjunction:true,own_data_property:measured.lookup_kind==='own_data',owner_is_proxy:false,accessors_invoked:false,...measured,clause_satisfied:!measured.truthy,...(functionSource?{value_function_source:functionSource}:{})});
     for(const write of entry.writeRefs.filter(write=>write.sid===sid)){
      if(entry.record.owner_matches.length>=2)break;
      const equal=await send('Runtime.callFunctionOn',{objectId:owner.result.objectId,functionDeclaration:'function(other){"use strict";return this === other;}',arguments:[{objectId:write.objectId}],returnByValue:true,throwOnSideEffect:true,silent:true},sid,100);
      if(equal.exceptionDetails||equal.result?.value!==true)continue;
      const current=await guardProperty(send,owner.result,sid,write.property);if(current.unavailable)continue;
      entry.record.owner_matches.push({model_version:'property-owner-match-v1',phase,session_id:sid,source_sha256:entry.check.validation.analyzed_text_sha256,write_index:write.index,guard_index:entry.record.guard_observations.length-1,property:write.property,same_object:true,comparison:'native_reference_equality',side_effect_check:true,owner_is_proxy:false,accessors_invoked:false,current:{...current,own_data_property:current.lookup_kind==='own_data'}});
     }
     attempt('native_property_observed',measured.value_subtype||measured.value_type);
    }else if(kind==='route'){
     if(routesStopped||!['baseline','ordinary_caller_probe'].includes(phase)||entry.record.route_observations.length>=8||typeof route?.expression!=='string'||route.expression.length>1000)continue;
     entry.routeAttempts++;
     const got=await send('Debugger.evaluateOnCallFrame',{callFrameId:frame.callFrameId,expression:route.expression,throwOnSideEffect:true,silent:true},sid,200);
     if(got.exceptionDetails||got.result?.type!=='function'||!got.result.objectId)continue;
     const properties=await send('Runtime.getProperties',{objectId:got.result.objectId,ownProperties:true},sid,250);
     const location=(properties.internalProperties||[]).find(p=>p.name==='[[FunctionLocation]]')?.value?.value;
     const target=location&&scripts.get(`${sid}:${location.scriptId}`);
     if(target?.verified.includes(entry)&&inside(location,entry.context.function))entry.record.route_observations.push({model_version:'caller-route-observation-v1',kind:route.kind,phase,target_id:targetId,session_id:sid,source_sha256:entry.check.validation.analyzed_text_sha256,expression:route.expression,source_site:route.source_site,location:frame.location,function_location:location,function_source_sha256:target.source_sha256,function_source_matched:true});
    }else if(kind==='capture'){
     const expression=entry.context.capture?.expression;
     if(!safe.test(expression||'') || entry.captures.some(c=>c.sid===sid))continue;
     entry.captureAttempts.set(sid,(entry.captureAttempts.get(sid)||0)+1);
     const got=await send('Debugger.evaluateOnCallFrame',{callFrameId:frame.callFrameId,expression,throwOnSideEffect:true,silent:true},sid,350);
     if(got.exceptionDetails || got.result?.type!=='function' || !got.result.objectId){entry.record.capture_unavailable='Original function reference was unavailable at this binding.';continue;}
     const properties=await send('Runtime.getProperties',{objectId:got.result.objectId,ownProperties:true},sid,300);
     const location=(properties.internalProperties||[]).find(p=>p.name==='[[FunctionLocation]]')?.value?.value;
     const functionScript=location && scripts.get(`${sid}:${location.scriptId}`);
     if(!functionScript?.verified.includes(entry) || !inside(location,entry.context.function)){
      entry.record.capture_unavailable='The bound function did not match the original AST function location.';continue;
     }
     const name=`__crx_original_${randomBytes(10).toString('hex')}`;
     await send('Runtime.callFunctionOn',{objectId:got.result.objectId,functionDeclaration:'function(key){globalThis[key]=this;}',arguments:[{value:name}],returnByValue:true},sid,350);
     entry.captures.push({sid,contextId:script.contextId,name,target_id:targetId});entry.record.captures++;
     entry.record.function_location=location;entry.record.function_identity_verified=true;
    }else if(entry.record.hits.filter(h=>h.phase===phase).length<4){
     const hit={phase,target_id:targetId,location:frame.location,samples:[],stack:(message.params.callFrames||[]).slice(0,8).map(f=>{const source=scripts.get(`${sid}:${f.location.scriptId}`);return {function:f.functionName,location:f.location,url:f.url||source?.url||'',file:source?.file,source_sha256:source?.source_sha256,verified:!!source?.verified.length||source?.archive_verified===true};})};
     entry.record.hits.push(hit);
     for(const expression of [...new Set([entry.context.input_expression,...(entry.context.sample_expressions||[]).filter(e=>safe.test(e))].filter(e=>typeof e==='string'&&e.length<=1000))].slice(0,5)){
      try{
       const options={callFrameId:frame.callFrameId,returnByValue:true,throwOnSideEffect:true,silent:true};
       const type=await send('Debugger.evaluateOnCallFrame',{...options,expression:`typeof (${expression})`},sid,200);
       if(type.exceptionDetails){hit.samples.push({expression,unavailable:'Side-effect-free inspection was rejected.'});continue;}
       if(type.result?.value!=='string'){hit.samples.push({expression,type:type.result?.value||'unknown'});continue;}
       const length=await send('Debugger.evaluateOnCallFrame',{...options,expression:`(${expression}).length`},sid,200);
       if(length.exceptionDetails||!Number.isInteger(length.result?.value)||length.result.value>2048){hit.samples.push({expression,type:'string',length:length.result?.value,unavailable:'Raw value exceeds the inspection limit or could not be read.'});continue;}
       const result=await send('Debugger.evaluateOnCallFrame',{...options,expression},sid,200);const value=result.result?.value;
       if(result.exceptionDetails||typeof value!=='string'||value.length>2048||Buffer.from(value,'utf8').toString('utf8')!==value){hit.samples.push({expression,unavailable:'Raw primitive inspection was rejected.'});continue;}
       const sample={expression,type:'string',length:value.length,prefix:value.slice(0,160),value_sha256:hash(value)};hit.samples.push(sample);
       if(activeProbe && entry.check.rule_id!=='message_handler' && expression===entry.context.input_expression && value.includes(activeProbe.marker) && hit.stack.length && hit.stack.every(frame=>frame.verified) && entry.record.caller_witnesses.length<4){
        entry.record.caller_witnesses.push({model_version:'real-caller-witness-v1',probe_id:activeProbe.id,source_sha256:entry.check.validation.analyzed_text_sha256,location:frame.location,phase,expression,value,value_sha256:hash(value),stack:hit.stack});
       }
       else if(activeProbe&&entry.check.rule_id!=='message_handler'&&expression===entry.context.input_expression&&value.includes(activeProbe.marker)&&entry.record.caller_witness_attempts.length<4){
        entry.record.caller_witness_attempts.push({model_version:'caller-witness-attempt-v1',probe_id:activeProbe.id,phase,source_sha256:entry.check.validation.analyzed_text_sha256,location:frame.location,reason:'caller_stack_unverified',unverified_files:hit.stack.filter(frame=>!frame.verified).map(frame=>frame.file||frame.url).slice(0,8)});
       }
      }catch{hit.samples.push({expression,unavailable:'Inspection did not complete.'});}
     }
    }
   }
  })().catch(error=>{for(const {entry}of valid)entry.record.inspection_error=String(error.message).slice(0,120);})
   .finally(async()=>{await retire();clearTimeout(timer);resume();});
  return true;
 }
 async function replay(send,check){
  const entry=entries.find(e=>key(e.check)===key(check));if(!entry)return null;
  if(entry.record.replays.length)return entry.record;
  if(!entry.captures.length&&!entry.context?.capture?.start){entry.record.replay_unavailable='No supported function binding was prepared for replay. Original sink and caller observations are retained.';return entry.record;}
  if(!entry.captures.length){
   const file=entry.check.evidence.file;
   entry.record.capture_wait_shared=captureWaitedFiles.has(file);
   if(!captureWaitedFiles.has(file)){
    captureWaitedFiles.add(file);
    for(let i=0;i<8 && !entry.captures.length;i++)await wait(35);
   }
  }
  const capture=entry.captures.at(-1);
  if(!capture){entry.record.replay_unavailable='The original function binding was not reached on the local entry points.';return entry.record;}
  phase='synthetic_original_function';
  const recipe=check.validation.recipe;const name=JSON.stringify(capture.name);
  const template='<span title="&quot;">offline &amp; {{ 7 + 5 }}</span>';
  let cases=[];
  if(recipe.kind==='code_generation_policy')cases=[['literal_template',`globalThis[${name}](${JSON.stringify(template)})`],
   ['DOM_element_template',`(()=>{const e=document.createElement('div');e.innerHTML=${JSON.stringify(template)};return globalThis[${name}](e);})()`],
   ['DOM_selector_template',`(()=>{const e=document.createElement('div');e.id=${JSON.stringify(capture.name+'_template')};e.innerHTML=${JSON.stringify(template)};document.documentElement.appendChild(e);try{return globalThis[${name}]('#'+e.id);}finally{e.remove();}})()`]];
  else if(recipe.kind==='dom_decoder_replay')cases=[['encoded_text',`globalThis[${name}]('&lt;b&gt;marker&lt;/b&gt;',false)`],
   ['quoted_attribute',`globalThis[${name}](${JSON.stringify('" data-crx-probe="yes')},true)`],['raw_markup',`globalThis[${name}]('<b>marker</b>',false)`]];
  else if(recipe.kind==='dom_text_to_html')cases=[['synthetic_document',`(()=>{const d=document.implementation.createHTMLDocument('offline');const n=d.createElement('noscript');n.innerText='<a href="https://fixture.example.test/marker">marker</a>';d.body.appendChild(n);return globalThis[${name}](d,{});})()`]];
  for(const [test,call]of cases){
   try{
    const result=await send('Runtime.evaluate',{contextId:capture.contextId,expression:`(()=>{const r=${call};return {returned_type:typeof r,value:typeof r==='string'?r.slice(0,220):null};})()`,returnByValue:true,awaitPromise:false,timeout:1100,allowUnsafeEvalBlockedByCSP:false},capture.sid,1700);
    const exception=result.exceptionDetails;
    entry.record.replays.push({test,mode:'synthetic_original_function',target_id:capture.target_id,
     result:exception?null:result.result?.value,
     exception:exception?{name:exception.exception?.className||null,message:String(exception.exception?.description||exception.text).slice(0,250),
      stack:(exception.stackTrace?.callFrames||[]).slice(0,5).map(f=>({url:f.url,line:f.lineNumber,column:f.columnNumber,function:f.functionName}))}:null});
   }catch(error){entry.record.replays.push({test,unavailable:String(error.message).slice(0,160)});try{await send('Runtime.terminateExecution',{},capture.sid,400);}catch{}}
  }
  phase='validation';return entry.record;
 }
 function result(check){const entry=entries.find(e=>key(e.check)===key(check));return entry?.record||null;}
 async function stopRoutes(send){
  routesStopped=true;
  suspendedEntries.clear();
  const removals=[];
  for(const [id,matches]of breaks){
   const remaining=matches.filter(m=>!['route','guard','predicate','write','selection','producer','entry'].includes(m.kind));if(remaining.length){breaks.set(id,remaining);continue;}
   const colon=id.indexOf(':');removals.push(send('Debugger.removeBreakpoint',{breakpointId:id.slice(colon+1)},id.slice(0,colon),200).catch(()=>{}));breaks.delete(id);
  }
  await Promise.all(removals);
  for(const entry of entries){
   await Promise.all(entry.ownerGroups.map(ref=>send('Runtime.releaseObjectGroup',{objectGroup:ref.group},ref.sid,100).catch(()=>{})));entry.writeRefs=[];entry.ownerGroups=[];
  }
 }
 function finish(){return {model_version:'original-callsite-v1',entry_sampling:{per_recipe:2,baseline:1,ordinary_caller_probe:1},checks:entries.filter(e=>e.check.rule_id!=='message_handler').map(e=>({...e.record,original_call_observed:e.record.hits.some(h=>h.phase==='baseline'),
  scope:'Breakpoints inspect original, hash-matched code. Forced calls use local synthetic inputs and do not establish real caller trust.'})),handler_observations:entries.filter(e=>e.check.rule_id==='message_handler').map(e=>e.record),pause_limit_reached:pauses>200,caller_probe_pause_limit_reached:(phasePauses.get('ordinary_caller_probe')||0)>60,caller_diagnostic_sampling:{per_file_limit:8,files:[...callerFilePauses].map(([file,inspections])=>({file,inspections,limit_reached:callerFilesLimited.has(file)})),scope:'Caller diagnostics share the existing 60 inspected-pause budget. Per-file sampling reserves work for later files; original sink and function-capture breakpoints remain eligible.'}};}
 async function beginCallerProbe(probe){
  activeProbe=probe;phase='ordinary_caller_probe';if(stopped||routesStopped)return;
  const waiting=[...suspendedEntries];suspendedEntries.clear();
  await Promise.all(waiting.map(async([,item])=>{
   const matches=item.matches.filter(m=>((m.entry.entryAttempts.get(m.route)||{})[phase]||0)<1&&(callerFilePauses.get(m.entry.check.evidence.file)||0)<8);if(!matches.length)return;
   const first=matches[0],file=first.entry.check.evidence.file,range=first.range;
   try{const id=expectedId?escape(expectedId):'[a-p]{32}';const result=await item.send('Debugger.setBreakpointByUrl',{urlRegex:`^chrome-extension://${id}/${escape(file)}$`,lineNumber:range.start.line,columnNumber:range.start.column},item.sid,150);if(stopped||routesStopped){await item.send('Debugger.removeBreakpoint',{breakpointId:result.breakpointId},item.sid,100).catch(()=>{});return;}breaks.set(`${item.sid}:${result.breakpointId}`,matches);locations.set(`${item.sid}:${file}:${range.start.line}:${range.start.column}`,result.breakpointId);}
   catch(error){for(const m of matches)m.entry.record.entry_rearm_error=String(error.message).slice(0,120);}
  }));
 }
 return {attach,scriptParsed,breakpointResolved,paused,replay,result,finish,stopRoutes,stop:()=>{stopped=true;suspendedEntries.clear();},beginCallerProbe,endCallerProbe:()=>{activeProbe=null;phase='validation';},setPhase:value=>{phase=value;}};
}
module.exports={create,inside};
