'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const {webcrypto}=require('node:crypto');
const {createHash}=require('node:crypto');
const {gzipSync}=require('node:zlib');
(async()=>{
 const context=vm.createContext({document:{querySelector:()=>({})},location:{protocol:'chrome-extension:',hostname:'test',search:''},window:{},URLSearchParams,TextEncoder,TextDecoder,DecompressionStream,Blob,Uint8Array,atob,btoa,crypto:webcrypto,structuredClone});
 vm.runInContext(fs.readFileSync(require.resolve('../extension/report.js'),'utf8'),context);
 const restore=vm.runInContext('expandSourceEvidence',context);
 const fixture=JSON.parse(fs.readFileSync(require.resolve('./fixtures/source-evidence-reference.json'),'utf8'));
 const restored=structuredClone(fixture.packed);await restore(restored);assert.deepEqual(JSON.parse(JSON.stringify(restored)),fixture.expanded);
 const compressed=JSON.parse(fs.readFileSync(require.resolve('./fixtures/source-evidence-gzip.json'),'utf8'));
 const inflated=structuredClone(compressed.packed);await restore(inflated);assert.deepEqual(JSON.parse(JSON.stringify(inflated)),compressed.expanded);
 const rows=[{gaps:['unresolved_receiver'],ownership:{sources:[{kind:'caller_parameter'}]},trace_id:'a'.repeat(64)}];
 const raw=Buffer.from(JSON.stringify(rows)),key=createHash('sha256').update(raw).digest('hex');
 const ledger=structuredClone(compressed.packed);ledger.analysis.source_evidence_pool[key]={model_version:'source-evidence-gzip-v1',uncompressed_bytes:raw.length,data:gzipSync(raw).toString('base64')};ledger.analysis.owasp_data_flow=[{file:'renamed.js',inputs:{model_version:'source-evidence-ref-v1',sha256:key}}];
 const good=structuredClone(ledger);await restore(good);assert.deepEqual(JSON.parse(JSON.stringify(good.analysis.owasp_data_flow[0].inputs)),rows);
 const shared=structuredClone(ledger);shared.analysis.reference_audits=JSON.parse('{"__proto__":'+JSON.stringify({model_version:'source-evidence-ref-v1',sha256:key})+'}');const prototype=Object.getPrototypeOf(shared.analysis.reference_audits);await restore(shared);assert.equal(Object.getPrototypeOf(shared.analysis.reference_audits),prototype);assert(Object.hasOwn(shared.analysis.reference_audits,'__proto__'));assert.deepEqual(JSON.parse(JSON.stringify(shared.analysis.reference_audits.__proto__)),rows);
 ledger.analysis.source_evidence_pool[key].data='damaged';const unchanged=structuredClone(ledger);await assert.rejects(restore(ledger),/source evidence/i);assert.deepEqual(ledger,unchanged);
 for(const [field,replacement]of [['data','bad!'],['uncompressed_bytes',1],['uncompressed_bytes',850001]]){
  const value=structuredClone(compressed.packed);const key=Object.keys(value.analysis.source_evidence_pool)[0];value.analysis.source_evidence_pool[key][field]=replacement;const before=structuredClone(value);await assert.rejects(restore(value),/source evidence/i);assert.deepEqual(value,before);
 }
 for(const mode of ['changed','missing','bad-pool','extra-field']){
  const value=structuredClone(fixture.packed);const key=Object.keys(value.analysis.source_evidence_pool)[0];
  if(mode==='changed')value.analysis.source_evidence_pool[key].scope='tampered';
  if(mode==='missing')delete value.analysis.source_evidence_pool[key];
  if(mode==='bad-pool')value.analysis.source_evidence_pool=[];
  if(mode==='extra-field')value.analysis.code_observations[0].validation.caller_trust.routes.input_control.computed_selections[0].extra=true;
  const before=structuredClone(value);await assert.rejects(restore(value),/source evidence/);assert.deepEqual(value,before,'Failed expansion must be atomic');
 }
 const legacy={analysis:{code_observations:[{rule_id:'legacy'}]}};await restore(legacy);assert.deepEqual(legacy,{analysis:{code_observations:[{rule_id:'legacy'}]}});
 console.log('Source evidence viewer reconstruction and refusal controls passed');
})().catch(error=>{console.error(error);process.exitCode=1;});
