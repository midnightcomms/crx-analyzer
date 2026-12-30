const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync(require('node:path').join(__dirname, '../extension/upgrade.js'), 'utf8');
const oldId = 'lfjkjihnfdfmkjpedohcfncaplbkckch', newId = 'iolpdellfmojghkcgmdfanleeoaohefa';
function fixture({rejectLease=false, invalidReady=false, denied=false, enabled=true, caller=newId}={}) {
  const old={id:oldId,name:'CRX Local Analyzer (prototype)',installType:'development',type:'extension',enabled,mayDisable:true};
  const installed={id:newId,name:'CRX Local Analyzer',installType:'sideload',type:'extension',enabled:true};
  const changes=[],calls=[];let closed=false;
  const chrome={runtime:{id:caller},management:{
    getAll:async()=>[old,installed], get:async id=>{assert.equal(id,oldId);return old;},
    setEnabled:async(id,value)=>{changes.push([id,value]);if(denied)throw Error('Chrome denied this change');old.enabled=value;}
  },storage:{local:{set:async value=>{assert(value.installation_handover.prototype_disabled);}}}};
  const context={chrome,Date};vm.createContext(context);vm.runInContext(source,context);
  const open=()=>({message:async op=>{calls.push(op);if(rejectLease)throw Error('Analysis is running');
    return {extension_id:newId,legacy_extension_id:oldId,library_readable:!invalidReady,report_count:56,expires_at_ms:Date.now()+30000};},close:()=>{closed=true;}});
  return {api:context.extensionUpgrade,old,installed,open,changes,calls,get closed(){return closed;}};
}
function recoveryFixture({caller=newId,installType='development',keys=[],invalidReady=false,failedTab=false}={}) {
  const calls=[];let closed=false;
  const chrome={runtime:{id:caller},management:{
    getSelf:async()=>({id:caller,name:'CRX Local Analyzer',installType}),
    uninstallSelf:async options=>{assert.equal(options.showConfirmDialog,false);calls.push('uninstallSelf');}
  },storage:{local:{getKeys:async()=>keys}},tabs:{create:async options=>{
    assert.equal(options.url,'file:///usr/lib/crx-local-analyzer/setup-ui/chrome-restart.html');
    if(failedTab)throw Error('Could not open instructions');calls.push('instructions');
  }}};
  const context={chrome,Date};vm.createContext(context);vm.runInContext(source,context);
  const open=()=>({message:async op=>{calls.push(op);return{extension_id:newId,library_readable:!invalidReady,
    report_count:56,expires_at_ms:Date.now()+30000};},close:()=>{closed=true;}});
  return {api:context.extensionUpgrade,open,calls,get closed(){return closed;}};
}
(async()=>{
  let f=fixture();assert(f.api.legacy(f.old));assert(f.api.packaged(f.installed));
  assert(!f.api.legacy({...f.old,id:'a'.repeat(32)}));
  assert(!f.api.legacy({...f.old,name:'Unrelated app'}));
  assert(!f.api.legacy({...f.old,installType:'admin'}));
  assert(f.api.packaged({...f.installed,installType:'admin'}));
  assert(!f.api.packaged({...f.installed,installType:'admin',id:'a'.repeat(32)}));
  assert(!f.api.packaged({...f.installed,installType:'admin',name:'Unrelated extension'}));
  let result=await f.api.finish(f.open);assert.equal(result.report_count,56);
  assert.deepEqual(f.changes,[[oldId,false]]);assert.deepEqual(f.calls,['begin_extension_handover','finish_extension_handover']);assert(f.closed);
  for (const options of [{rejectLease:true},{invalidReady:true}]) {
    f=fixture(options);await assert.rejects(f.api.finish(f.open));assert.equal(f.changes.length,0);assert(f.closed);assert(f.old.enabled);
  }
  f=fixture({denied:true});await assert.rejects(f.api.finish(f.open),/Chrome denied/);assert(f.closed);assert(f.old.enabled);
  f=fixture({enabled:false});assert((await f.api.finish(f.open)).already_complete);assert.equal(f.calls.length,0);
  f=fixture({caller:oldId});await assert.rejects(f.api.finish(f.open),/installed version/);assert.equal(f.changes.length,0);
  f=fixture();f.old.mayDisable=false;await assert.rejects(f.api.finish(f.open));assert.equal(f.changes.length,0);
  let recovery=recoveryFixture();await recovery.api.finishRecovery(recovery.open);
  assert.deepEqual(recovery.calls,['begin_extension_handover','instructions','finish_extension_handover','uninstallSelf']);assert(recovery.closed);
  for(const options of [{caller:oldId},{installType:'sideload'},{keys:['01234567-89ab-cdef-0123-456789abcdef']}]) {
    recovery=recoveryFixture(options);await assert.rejects(recovery.api.finishRecovery(recovery.open));assert.equal(recovery.calls.length,0);
  }
  for(const options of [{invalidReady:true},{failedTab:true}]) {
    recovery=recoveryFixture(options);await assert.rejects(recovery.api.finishRecovery(recovery.open));
    assert(!recovery.calls.includes('uninstallSelf'));assert(recovery.closed);
  }
  console.log('Upgrade checks passed: fixed identities, native readiness, busy guard, cancellation, idempotence and data preservation.');
})().catch(error=>{console.error(error);process.exitCode=1;});
