"use strict";
// Trusted native controls. No archive expression, function or credential is used.
const {createHash}=require("node:crypto");
function verifyRecipe(source,recipe,rule) {
  const specs={main_world_api:["main_world","scripting.executeScript"],auth_required_api:["traffic_control","webRequest.onAuthRequired.addListener"]};
  const spec=specs[recipe?.kind],range=recipe?.source_range,bytes=Buffer.from(source,"utf8");
  if(!spec||spec[0]!==rule||recipe.api!==spec[1]||!Array.isArray(range)||range.length!==2||!range.every(Number.isSafeInteger)||range[0]<0||range[1]<=range[0]||range[1]>bytes.length)throw new Error("Invalid native API source recipe");
  const callee=recipe.callee;
  if(typeof callee!=="string"||!new RegExp("^(?:(?:globalThis|window|self)\\.)?(?:chrome|browser)\\."+spec[1].replaceAll(".","\\.")+"$").test(callee))throw new Error("Unresolved native API namespace");
  const call=bytes.subarray(range[0],range[1]);
  if(createHash("sha256").update(call).digest("hex")!==recipe.source_call_sha256||!call.toString("utf8").startsWith(callee))throw new Error("Native API call range or hash mismatch");
  if(recipe.kind==="main_world_api"&&recipe.world!=="MAIN")throw new Error("MAIN option was not established");
  return {source_hash_verified:true,source_call_sha256:recipe.source_call_sha256};
}
function fixtureAddress(raw,nonce,route) {
  const url=new URL(raw);
  if(url.protocol!=="http:"||url.hostname!=="127.0.0.1"||!url.port||url.username||url.password||!/^[0-9a-f]{32}$/.test(nonce)||!["main","auth"].includes(route))throw new Error("Native API control requires the private loopback fixture");
  return url.origin+"/__crx_native_"+route+"/"+nonce;
}
async function mainWorldControl(s,tabId,url,key) {
  const result={model_version:"native-api-control-v1",api:"scripting.executeScript",extension_origin:location.origin,
    fixture_url:url,fixture_only:true,availability_checked:true,api_available:!!s.scriptingExecute,
    native_api_attempted:false,original_call_executed:false,caller_authorization_tested:false,source_arguments_evaluated:false,
    positive_control:false,negative_control:false,marker_cleanup_verified:false};
  if(!s.scriptingExecute)return result;
  const execute=(world,func,args=[])=>s.scriptingExecute({target:{tabId},world,func,args});
  const first=rows=>rows?.length===1?rows[0].result:undefined;
  try {
    result.native_api_attempted=true;
    const before=first(await execute("ISOLATED",()=>location.href));
    if(before!==url)throw new Error("Native injection target did not match the owned fixture");
    const main=first(await execute("MAIN",(k,v)=>{globalThis[k]=v;return {url:location.href,value:globalThis[k]};},[key,"main"]));
    const isolated=first(await execute("ISOLATED",k=>Object.hasOwn(globalThis,k),[key]));
    await execute("ISOLATED",(k,v)=>{globalThis[k]=v;return true;},[key,"isolated"]);
    const retained=first(await execute("MAIN",k=>globalThis[k],[key]));
    let invalidTargetDenied=false;
    try{await s.scriptingExecute({target:{tabId:-1},world:"MAIN",func:()=>true});}catch{invalidTargetDenied=true;}
    result.main_marker_observed=main?.url===url&&main.value==="main";
    result.isolated_world_cannot_read_main=isolated===false;
    result.isolated_write_did_not_change_main=retained==="main";
    result.invalid_target_denied=invalidTargetDenied;
    result.positive_control=result.main_marker_observed;
    result.negative_control=result.isolated_world_cannot_read_main&&result.isolated_write_did_not_change_main&&invalidTargetDenied;
  } catch(error){result.error=String(error.message||error).slice(0,200);}
  finally {
    try{
      const clean=[];
      for(const world of ["MAIN","ISOLATED"])clean.push(first(await execute(world,k=>{delete globalThis[k];return !Object.hasOwn(globalThis,k);},[key])));
      result.marker_cleanup_verified=clean.every(value=>value===true);
    }catch{}
  }
  return result;
}
async function authRequiredControl(s,url,nonce) {
  const result={model_version:"native-api-control-v1",api:"webRequest.onAuthRequired.addListener",extension_origin:location.origin,
    fixture_url:url,fixture_only:true,availability_checked:true,api_available:!!(s.authAdd&&s.authRemove&&s.authHas),
    native_api_attempted:false,original_call_executed:false,caller_authorization_tested:false,source_arguments_evaluated:false,
    positive_control:false,negative_control:false,cleanup_verified:false,synthetic_credentials_used:false};
  if(!result.api_available){result.cleanup_verified=true;return result;}
  const listeners=[],events=[],filter={urls:["http://127.0.0.1/*"]};
  const remove=listener=>{try{s.authRemove(listener);}catch{}};
  const add=(listener,f,extra)=>{listeners.push(listener);s.authAdd(listener,f,extra);return s.authHas(listener);};
  try {
    result.native_api_attempted=true;
    const observer=()=>{};
    result.observer_registered=add(observer,filter,[]);
    remove(observer);result.observer_removed=!s.authHas(observer);
    for(const [name,f,extra]of [["invalid_filter_denied",{urls:42},[]],["invalid_options_denied",filter,["not_an_extra_info_value"]]]){
      const denied=()=>{};
      try{add(denied,f,extra);result[name]=false;}catch{result[name]=true;}finally{remove(denied);}
    }
    const canceledUrl=url+"?cancel=1";
    const handler=(details,callback)=>{
      if(details.url!==url&&details.url!==canceledUrl)return;
      const realm="crx_local_"+nonce+(details.url===canceledUrl?"_cancel":"");
      if(details.isProxy||details.challenger?.host!=="127.0.0.1"||details.realm!==realm){if(typeof callback==="function")callback({cancel:true});return;}
      events.push({request:details.url===url?"credentials":"cancel",scheme:details.scheme,host:details.challenger.host});
      if(typeof callback==="function"){
        if(details.url===canceledUrl){result.cancel_callback_invoked=true;callback({cancel:true});}
        else{result.synthetic_credentials_used=true;callback({authCredentials:{username:"crx_"+nonce,password:"crx_local_only"}});}
      }
    };
    try{
      result.async_listener_registered=add(handler,filter,["asyncBlocking"]);
      if(result.async_listener_registered&&s.fetch&&s.AbortController){
        const fetchCase=async address=>{
          const controller=new s.AbortController(),timer=s.setTimeout(()=>controller.abort(),300);
          try{const response=await s.fetch(address,{credentials:"include",cache:"no-store",signal:controller.signal});return {status:response.status,body:(await response.text()).slice(0,100)};}
          catch(error){return {error:String(error.message||error).slice(0,160)};}finally{s.clearTimeout(timer);}
        };
        result.credential_request=await fetchCase(url);
        result.cancel_request=await fetchCase(canceledUrl);
      }
    }catch(error){result.async_registration_error=String(error.message||error).slice(0,200);}
    result.challenge_events=events;
    result.challenge_response_confirmed=result.credential_request?.status===200&&result.credential_request?.body==="crx_local_auth_ok:"+nonce&&events.some(event=>event.request==="credentials");
    result.cancellation_confirmed=result.cancel_callback_invoked===true&&(!!result.cancel_request?.error||result.cancel_request?.status===401)&&events.some(event=>event.request==="cancel");
    result.positive_control=result.observer_registered===true&&result.observer_removed===true;
    result.negative_control=result.invalid_filter_denied===true&&result.invalid_options_denied===true;
  }catch(error){result.error=String(error.message||error).slice(0,200);}
  finally{
    for(const listener of listeners)remove(listener);
    result.cleanup_verified=listeners.every(listener=>!s.authHas(listener));
  }
  return result;
}
module.exports={verifyRecipe,fixtureAddress,mainWorldControl,authRequiredControl};
