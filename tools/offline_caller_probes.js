'use strict';
const {randomBytes}=require('node:crypto');
const wait=ms=>new Promise(r=>setTimeout(r,ms));
const forbidden=new Set(['__proto__','prototype','constructor']);
function setPath(root,path,value){
 if(!path.length || path.length>4 || path.some(p=>typeof p!=='string'||!/^[A-Za-z_$][\w$]*$/.test(p)||forbidden.has(p)))return;
 let object=root;for(const name of path.slice(0,-1)){if(!object[name]||typeof object[name]!=='object')object[name]=Object.create(null);object=object[name];}object[path.at(-1)]=value;
}
function payloads(plan,marker,sourceFiles=null){
 const payloads=[];
 for(const probe of (plan.caller_probes||[]).filter(probe=>probe.model_version!=='page-query-input-v1'&&(!sourceFiles||sourceFiles.includes(probe.file))).slice(0,20)){
  const payload=Object.create(null);for(const field of probe.fields||[])setPath(payload,field,marker);
  for(const constraint of probe.constraints||[])if(typeof constraint.value==='string'&&constraint.value.length<=100)setPath(payload,constraint.path,constraint.value);
  payloads.push({payload,source_file:probe.file,control:'derived_shape',source_template:probe});
  const first=probe.constraints?.[0];if(first){const negative=JSON.parse(JSON.stringify(payload));setPath(negative,first.path,'crx_negative_'+marker);payloads.push({payload:negative,source_file:probe.file,control:'wrong_discriminator',source_template:probe});}
  if((probe.fields||[]).some(field=>!field.length))payloads.push({payload:marker,source_file:probe.file,control:'string_message',source_template:probe});
  if(payloads.length>=12)break;
 }
 return payloads.slice(0,12);
}
function publicTemplates(visible){
 const result=[];
 function leaves(object,path=[],out=[]){if(path.length>4||out.length>=12||!object||typeof object!=='object')return out;for(const[key,value]of Object.entries(object)){if(forbidden.has(key)||!/^[A-Za-z_$][\w$]*$/.test(key))continue;const next=[...path,key];if(value&&typeof value==='object')leaves(value,next,out);else if(typeof value==='string')out.push(next);if(out.length>=12)break;}return out;}
 for(const packet of visible.slice(0,4)){
  let data=packet.data,json=false;if(typeof data==='string'){try{data=JSON.parse(data);json=true;}catch{continue;}}
  for(const field of leaves(data)){
   if(result.length>=20)break;const base=JSON.parse(JSON.stringify(data));setPath(base,field,'placeholder');
   result.push({payload:base,control:'public_message_field',encoding:json?'json':'object',public_base:true,field});
  }
 }
 return result;
}
function messageValue(template,marker){
 if(template.public_base){let value=JSON.parse(JSON.stringify(template.payload));setPath(value,template.field,marker);return template.encoding==='json'?JSON.stringify(value):value;}
 if(template.source_template){const fresh=payloads({caller_probes:[template.source_template]},marker).find(item=>item.control===template.control);if(fresh)return fresh.payload;}
 throw new Error('Caller message has no matching source template');
}
function selectMessageTemplates(plan,visible,sourceFiles=null,limit=20){
 const derived=payloads(plan,'placeholder',sourceFiles),publicInputs=publicTemplates(visible),selected=[];
 const at=(object,path)=>{for(const key of path){if(!object||typeof object!=='object'||!Object.hasOwn(object,key))return undefined;object=object[key];}return object;};
 for(const candidate of derived){
  if(candidate.control!=='derived_shape')continue;
  const source=candidate.source_template;
  // Preserve correlation fields already sent to this web page. Only a field
  // read by this source handler may replace its normal source-derived input.
  const observed=publicInputs.find(input=>(source.fields||[]).some(path=>JSON.stringify(path)===JSON.stringify(input.field))&&
   !(source.constraints||[]).some(constraint=>JSON.stringify(constraint.path)===JSON.stringify(input.field))&&
   !(source.comparison_fields||[]).some(path=>JSON.stringify(path)===JSON.stringify(input.field))&&
   (source.constraints||[]).every(constraint=>at(input.payload,constraint.path)===constraint.value));
  if(observed){
   const positive={...observed,source_file:source.file,control:'source_matched_public_message'};selected.push(positive);
   const first=source.constraints?.[0];
   if(first){const negative={...positive,payload:JSON.parse(JSON.stringify(positive.payload)),control:'wrong_discriminator'};setPath(negative.payload,first.path,'crx_negative_public');selected.push(negative);}
  }else selected.push(...derived.filter(input=>input.source_template===source));
  if(selected.length>=limit)break;
 }
 // Unmatched public messages remain candidates, never authorization evidence.
 return selected.concat(publicInputs).slice(0,limit);
}
function queryValue(query,marker,origin){
 if(query.input_kind==='text')return {value:`${origin}/caller-input/${marker}`,control:'source_text'};
 const value={value:marker,text:marker,title:marker,body:marker,message:marker,html:marker,template:marker};
 for(const field of (query.candidate_fields||[]).slice(0,12)){
  if(typeof field.name!=='string'||!/^[A-Za-z_$][\w$]*$/.test(field.name)||forbidden.has(field.name))continue;
  value[field.name]=field.value_kind==='timer_delay'?30000:marker;
 }
 return {value:JSON.stringify(value),control:query.input_kind==='json'?'source_json_object':'candidate_json_object'};
}
async function nativeControls(cdp,session){
 const document=await cdp.send('DOM.getDocument',{depth:0},session,500);
 const found=await cdp.send('DOM.querySelectorAll',{nodeId:document.root.nodeId,selector:'input,textarea,button,[role="button"],a[href]'},session,500);
 const controls=[];
 for(const nodeId of (found.nodeIds||[]).slice(0,16)){
  if(controls.length>=3)break;
  try{
   const described=await cdp.send('DOM.describeNode',{nodeId},session,350);const node=described.node;const attrs=Object.create(null);
   for(let i=0;i<(node.attributes||[]).length;i+=2)attrs[node.attributes[i]]=node.attributes[i+1];
   const tag=String(node.localName||'').toLowerCase();const type=(attrs.type||'text').toLowerCase();
   if('disabled'in attrs||'readonly'in attrs||attrs['aria-disabled']==='true'||tag==='input'&&!['text','search','url','checkbox','radio','button','submit'].includes(type))continue;
   const text=tag==='textarea'||tag==='input'&&['text','search','url'].includes(type);
   const box=await cdp.send('DOM.getBoxModel',{nodeId},session,350);const q=box.model.content;
   const x=(q[0]+q[2]+q[4]+q[6])/4,y=(q[1]+q[3]+q[5]+q[7])/4;
   if(!Number.isFinite(x)||!Number.isFinite(y)||x<0||y<0||box.model.width<=0||box.model.height<=0)continue;
   controls.push({nodeId,tag,type,text,x,y,label:String(attrs['aria-label']||attrs.name||attrs.id||tag).slice(0,100)});
  }catch{}
 }
 return controls.sort((a,b)=>Number(b.text)-Number(a.text));
}
async function run(cdp,options){
 const {observer,plan,pageSession,fixtureUrl,servedMarker,resourcePages=[],extensionPages=[],extensionId}=options;const origin=new URL(fixtureUrl).origin;
 if(new URL(fixtureUrl).hostname!=='127.0.0.1')throw new Error('Caller probe requires the private loopback fixture');
 const probes=[];const uiCoverage=[];let uiActions=0;let deliveredMessages=0;let cleanupStopped=false;const deadline=Date.now()+4800;
 const publicKey='__crx_public_'+randomBytes(10).toString('hex');
 const bootstrap=`(()=>{const messages=[];Object.defineProperty(globalThis,${JSON.stringify(publicKey)},{value:messages});window.addEventListener('message',event=>{if(messages.length>=8)return;try{const data=event.data;if(typeof data==='string'){if(data.length<=2048)messages.push({data,encoding:'string'});}else if(data&&typeof data==='object'){const encoded=JSON.stringify(data);if(encoded.length<=4096)messages.push({data:JSON.parse(encoded),encoding:'object'});}}catch{}});})()`;
 await cdp.send('Page.addScriptToEvaluateOnNewDocument',{source:bootstrap},pageSession,700);
 async function verify(session=pageSession){const tree=await cdp.send('Page.getFrameTree',{},session,700);return new URL(tree.frameTree.frame.url).origin===origin;}
 async function publicMessages(session){
  try{const received=await cdp.send('Runtime.evaluate',{expression:`JSON.stringify(globalThis[${JSON.stringify(publicKey)}]||[])`,returnByValue:true,timeout:400,allowUnsafeEvalBlockedByCSP:false},session,700);if(typeof received.result?.value==='string'&&received.result.value.length<=40000){const values=JSON.parse(received.result.value);if(Array.isArray(values))return values;}}catch{}
  return [];
 }
 async function verifyResource(url,frameId,parentSession){
  const parent=await cdp.send('Page.getFrameTree',{},parentSession,500);
  const sameProcess=(parent.frameTree.childFrames||[]).find(child=>child.frame.url===url);
  if(sameProcess)return {session:parentSession,frame:sameProcess.frame};
  const targets=await cdp.send('Target.getTargets',{},undefined,500);
  for(const target of (targets.targetInfos||[]).filter(t=>t.url===url&&['iframe','page'].includes(t.type)).slice(0,6)){
   try{
    const session=await cdp.waitForSession(target.targetId);const child=await cdp.send('Page.getFrameTree',{},session,400);
    if(child.frameTree.frame.url!==url)continue;
    const owner=await cdp.send('DOM.getFrameOwner',{frameId:child.frameTree.frame.id},parentSession,400);
    const node=await cdp.send('DOM.describeNode',{backendNodeId:owner.backendNodeId},parentSession,400);
    const attrs=node.node.attributes||[];const index=attrs.indexOf('id');
    if(index>=0&&attrs[index+1]===frameId)return {session,frame:child.frameTree.frame};
   }catch{}
  }
  return null;
 }
 async function exerciseUI(page){
  if(Date.now()>=deadline||uiActions>=12)return;
  const coverage={kind:page.kind,path:page.path||null,target_url:page.url,document_verified:false,selected_controls:0};uiCoverage.push(coverage);
  try{
   const tree=await cdp.send('Page.getFrameTree',{},page.session,400);const current=tree.frameTree.frame.url;
   const address=new URL(current);const expected=page.kind==='page_ui'?address.origin===origin:address.protocol==='chrome-extension:'&&address.hostname===extensionId;
   if(!expected){coverage.unavailable='Document is outside the expected fixture or extension origin';return;}
   coverage.document_verified=true;
   const controls=await nativeControls(cdp,page.session);
   coverage.selected_controls=controls.length;
   if(!controls.length){coverage.unavailable='No controls selected within the DOM sample';return;}
   const probe={id:randomBytes(8).toString('hex'),marker:'crx_caller_'+randomBytes(16).toString('hex'),mode:page.kind==='page_ui'?'ordinary_page_event':'ordinary_extension_event',kind:page.kind,origin,target_url:current,path:page.path,control:'native_ui_sequence',actions:[],executed:false,origin_verified:false};
   probes.push(probe);await observer.beginCallerProbe(probe);
   try{
    for(const control of controls){
     if(Date.now()>=deadline||uiActions>=12)break;uiActions++;
     const action={kind:control.text?'native_text_input':'native_click',element:{tag:control.tag,type:control.type,label:control.label},executed:false};probe.actions.push(action);
     try{
      if(control.text){
       await cdp.send('DOM.focus',{nodeId:control.nodeId},page.session,400);
       await cdp.send('Input.dispatchKeyEvent',{type:'keyDown',key:'a',code:'KeyA',modifiers:2},page.session,400);
       await cdp.send('Input.dispatchKeyEvent',{type:'keyUp',key:'a',code:'KeyA',modifiers:2},page.session,400);
       await cdp.send('Input.insertText',{text:probe.marker},page.session,400);
      }else {
       await cdp.send('DOM.scrollIntoViewIfNeeded',{nodeId:control.nodeId},page.session,350);
       action.scrolled_into_view=true;
       const box=await cdp.send('DOM.getBoxModel',{nodeId:control.nodeId},page.session,350);const q=box.model.content;
       const x=(q[0]+q[2]+q[4]+q[6])/4,y=(q[1]+q[3]+q[5]+q[7])/4;
       const metrics=await cdp.send('Page.getLayoutMetrics',{},page.session,350);const viewport=metrics.cssVisualViewport;
       if(!viewport||!Number.isFinite(x)||!Number.isFinite(y)||x<0||y<0||x>=viewport.clientWidth||y>=viewport.clientHeight)throw new Error('Control is outside the visible viewport');
       for(const type of ['mousePressed','mouseReleased'])await cdp.send('Input.dispatchMouseEvent',{type,x,y,button:'left',clickCount:1},page.session,400);
      }
      action.executed=true;await wait(65);
     }catch(error){action.unavailable=String(error.message).slice(0,160);}
    }
    probe.executed=probe.actions.some(action=>action.executed);
    const after=await cdp.send('Page.getFrameTree',{},page.session,400);const final=new URL(after.frameTree.frame.url);
    probe.origin_verified=page.kind==='page_ui'?final.origin===origin:final.protocol==='chrome-extension:'&&final.hostname===extensionId;
    probe.final_url=after.frameTree.frame.url;
   }catch(error){probe.unavailable=String(error.message).slice(0,160);}finally{observer.endCallerProbe();}
  }catch(error){coverage.unavailable=String(error.message).slice(0,160);}
 }
 async function deliverMessage(index,template,frame=null){
  if(Date.now()>=deadline||deliveredMessages>=20)return;deliveredMessages++;
  const probe={id:randomBytes(8).toString('hex'),marker:'crx_caller_'+randomBytes(16).toString('hex'),mode:'ordinary_page_event',kind:'page_message',origin,executed:false,origin_verified:false,control:template.control,source_file:template.source_file};
  probes.push(probe);await observer.beginCallerProbe(probe);
  try{
   const senderSession=frame?.parentSession||pageSession;
   probe.origin_verified=await verify(senderSession);if(!probe.origin_verified)throw new Error('Page left the private fixture origin');
   const payload=messageValue(template,probe.marker);
   probe.delivery=frame?'iframe.postMessage':'window.postMessage';probe.public_field=template.field||null;if(frame)probe.target_url=frame.url;
   const targetOrigin=frame?`${new URL(frame.url).protocol}//${new URL(frame.url).hostname}`:origin;
   const expression=frame?`document.getElementById(${JSON.stringify(frame.frameId)}).contentWindow.postMessage(${JSON.stringify(payload)},${JSON.stringify(targetOrigin)})`:`window.postMessage(${JSON.stringify(payload)},${JSON.stringify(origin)})`;
   const result=await cdp.send('Runtime.evaluate',{expression,returnByValue:true,timeout:500,allowUnsafeEvalBlockedByCSP:false},senderSession,900);
   if(result.exceptionDetails)throw new Error('Page message dispatch failed');probe.executed=true;await wait(90);probe.origin_verified=probe.origin_verified&&await verify(senderSession);
  }catch(error){probe.unavailable=String(error.message).slice(0,160);}finally{observer.endCallerProbe();}
 }
 const dom={id:randomBytes(8).toString('hex'),marker:'crx_caller_'+randomBytes(16).toString('hex'),mode:'ordinary_page_event',kind:'page_dom',origin,executed:false,origin_verified:false};
 probes.push(dom);await observer.beginCallerProbe(dom);
 try{
  const navigation=await cdp.send('Page.navigate',{url:fixtureUrl+'caller-probe?marker='+dom.marker},pageSession,900);
  dom.document_load_observed=await cdp.waitForDocumentLoad(pageSession,{id:navigation.frameId,loaderId:navigation.loaderId},Math.min(700,Math.max(0,deadline-Date.now())));await wait(Math.min(160,Math.max(0,deadline-Date.now())));
  dom.executed=servedMarker(dom.marker);dom.origin_verified=await verify();
 }catch(error){dom.unavailable=String(error.message).slice(0,160);}finally{observer.endCallerProbe();}
 await exerciseUI({session:pageSession,url:fixtureUrl,kind:'page_ui'});
 if(/^[a-p]{32}$/.test(extensionId||''))for(const path of resourcePages.slice(0,6)){
  if(cleanupStopped)break;
  if(Date.now()>deadline||typeof path!=='string'||path.length>256||/[\\?#:]/.test(path)||path.split('/').some(p=>!p||p==='.'||p==='..'))continue;
  const resource={id:randomBytes(8).toString('hex'),marker:'crx_caller_'+randomBytes(16).toString('hex'),mode:'ordinary_page_event',kind:'page_resource_iframe',origin,path,executed:false,origin_verified:false};
  const frameId='crx_frame_'+resource.id;const address=new URL(`chrome-extension://${extensionId}/`+path.split('/').map(encodeURIComponent).join('/'));
  const directory=path.slice(0,path.lastIndexOf('/')+1);
  const pageFiles=plan.resource_query_pages?.[path];
  const queryPlans=(plan.caller_probes||[]).filter(p=>p.model_version==='page-query-input-v1'&&typeof p.file==='string'&&(pageFiles ? pageFiles.includes(p.file) : directory ? p.file.startsWith(directory) : !p.file.includes('/'))&&typeof p.parameter==='string'&&p.parameter.length<=64).slice(0,4);
  resource.query_inputs=[];
  for(const query of queryPlans){
   const input=queryValue(query,resource.marker,origin);
   address.searchParams.set(query.parameter,input.value);
   resource.query_inputs.push({parameter:query.parameter,source_file:query.file,source_sha256:query.source_sha256,control:input.control});
  }
  const url=address.href;resource.target_url=url;probes.push(resource);await observer.beginCallerProbe(resource);
  let holder;
  try{
   holder=await cdp.send('Target.createTarget',{url:'about:blank'},undefined,700);
   const parentSession=await cdp.waitForSession(holder.targetId);
   await cdp.send('Page.addScriptToEvaluateOnNewDocument',{source:bootstrap},parentSession,500);
   await cdp.send('Page.navigate',{url:fixtureUrl+'caller-holder?id='+resource.id},parentSession,700);
   resource.independent_holder=true;
   resource.origin_verified=await verify(parentSession);if(!resource.origin_verified)throw new Error('Holder left the private fixture origin');
   const holderTree=await cdp.send('Page.getFrameTree',{},parentSession,400);
   resource.holder_load_observed=await cdp.waitForDocumentLoad(parentSession,holderTree.frameTree.frame,150);
   const result=await cdp.send('Runtime.evaluate',{expression:`(()=>{const frame=document.createElement('iframe');frame.id=${JSON.stringify(frameId)};frame.src=${JSON.stringify(url)};document.body.appendChild(frame);})()`,returnByValue:true,timeout:500,allowUnsafeEvalBlockedByCSP:false},parentSession,900);
   if(result.exceptionDetails)throw new Error('Resource iframe insertion failed');await wait(80);
   let document;
   for(let attempt=0;attempt<3&&Date.now()<deadline;attempt++){document=await verifyResource(url,frameId,parentSession);if(document)break;await wait(70);}
   resource.executed=!!document;
   if(document)resource.document_load_observed=await cdp.waitForDocumentLoad(document.session,document.frame,Math.min(400,Math.max(0,deadline-Date.now())));
   resource.origin_verified=resource.origin_verified&&await verify(parentSession);
   if(resource.executed){
    const frame={frameId,url,path,parentSession,session:document.session,frame:document.frame};
    const relatedFiles=pageFiles||[...new Set((plan.caller_probes||[]).map(probe=>probe.file).filter(file=>typeof file==='string'&&(directory?file.startsWith(directory):!file.includes('/'))))];
    const visible=await publicMessages(parentSession);resource.public_messages_observed=visible.length;
    const seeds=selectMessageTemplates(plan,visible,relatedFiles,2);
    resource.message_templates_selected=seeds.length;resource.source_files_considered=relatedFiles;
    for(let index=0;index<seeds.length;index++)await deliverMessage(index,seeds[index],frame);
    await exerciseUI({...frame,kind:'extension_ui'});
   }else resource.unavailable='Chrome did not expose this resource on the private page';

  }catch(error){resource.unavailable=String(error.message).slice(0,160);}finally{
   observer.endCallerProbe();
   if(holder){
    try{const closed=await cdp.send('Target.closeTarget',{targetId:holder.targetId},undefined,500);resource.holder_closed=closed.success===true;}catch{}
    if(!resource.holder_closed)try{const targets=await cdp.send('Target.getTargets',{},undefined,500);if(Array.isArray(targets.targetInfos)&&!targets.targetInfos.some(t=>t.targetId===holder.targetId)){resource.holder_closed=true;resource.holder_absence_verified=true;}}catch{}
    if(!resource.holder_closed){resource.holder_cleanup_unavailable=true;cleanupStopped=true;}
   }
  }
 }
 for(const page of extensionPages.slice(0,2))await exerciseUI({...page,kind:'extension_ui'});
 // Each message has a fresh marker, absent from the DOM and previous messages.
 const visible=await publicMessages(pageSession);
 const templates=selectMessageTemplates(plan,visible,null,20);

 for(let index=0;index<templates.length&&Date.now()<deadline&&deliveredMessages<20;index++)await deliverMessage(index,templates[index]);

 return {model_version:'ordinary-caller-probes-v1',probes,source_templates:(plan.caller_probes||[]).length,
  public_messages_observed:visible.length,deadline_reached:Date.now()>=deadline,resource_cleanup_stopped:cleanupStopped,ui_actions_attempted:uiActions,ui_page_coverage:uiCoverage,ui_limits:{dom_candidates_per_page:16,selected_controls_per_page:3,actions:12,phase_ms:4800,retained_resource_holders:1},scope:'Private web-page DOM, source-guided resource URLs, real postMessage and native text/click events. Packaged UI events are separate from web-page input provenance. Chrome enforces origin policy; no target helper is invoked.'};
}
module.exports={run,payloads,queryValue,nativeControls,publicTemplates,messageValue,selectMessageTemplates};
