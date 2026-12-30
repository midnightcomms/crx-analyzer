'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {webcrypto} = require('node:crypto');

const context = vm.createContext({
  document:{querySelector:()=>({})},
  location:{protocol:'chrome-extension:',hostname:'test',search:''},window:{},
  URLSearchParams,TextEncoder,TextDecoder,DecompressionStream,Blob,Uint8Array,
  atob,btoa,crypto:webcrypto,structuredClone
});
vm.runInContext(fs.readFileSync(require.resolve('../extension/report.js'),'utf8'),context);
const status = vm.runInContext('reportCheckStatus',context);
const input = vm.runInContext('reportInputStatus',context);
const contributor = vm.runInContext('reportContributorStatus',context);
const check = (state,extra={}) => ({validation:{status:state,test_status:'tested',...extra}});

assert.equal(status(check('confirmed')).result,'Issue confirmed');
assert.equal(status(check('confirmed',{test_status:'unable_to_test'})).result,'Not tested');
assert.equal(status(check('resolved_input')).result,'Input checked');
assert.equal(status(check('validated_fact')).result,'Setting checked');
assert.equal(status(check('validated_control')).result,'Behavior tested');
assert.equal(status(check('validated_control',{data_flow:{}})).result,'Sample input tested');
for (const state of ['inconclusive','awaiting_runtime','unverified','future_status'])
  assert.equal(status(check(state)).result,'Result unclear');
assert.equal(status({}).result,'Not tested');

const unresolved = check('validated_control',{
  caller_validation:{status:'unresolved'},
  followup:{original_function_tested:true,constructor_blocked_at_original_site:true}
});
assert.equal(status(unresolved).result,'Result unclear');
assert.equal(status(unresolved).test,'Completed with sample inputs');
assert.match(status(unresolved).explanation,/Chrome blocked/);
assert.match(status(unresolved).explanation,/could not determine who supplies/);
assert.equal(input({status:'bounded_input'}).label,'Text and numbers only');
assert.match(input({status:'bounded_input'}).explanation,/does not identify every caller/);
assert.equal(input({status:'page_controlled'}).label,'Web page input confirmed');
assert.match(input({status:'unresolved',path_execution:{false_guards:2,source_site_hits:0}}).explanation,/condition was false/);
assert.match(input({status:'unresolved',path_execution:{startup_source_site_hits:2,ordinary_source_site_hits:0}}).explanation,/ran at startup/);
assert.doesNotMatch(input({status:'unresolved',runtime_attempts:{status:'tested'}}).explanation,/did not reach/,
  'Missing reachability data must not turn into a negative observation');
assert.equal(contributor({test_status:'tested'}),'Test completed · result unclear');
assert.equal(contributor({checks:[{outcome:'validated_fact',test_status:'tested'}]}),'Setting checked');
assert.equal(contributor({checks:[{outcome:'validated_control',test_status:'tested',caller_input_status:'unresolved',followup:{original_function_tested:true}}]}),'Result unclear · 1 of 1 check');
assert.equal(contributor({checks:[{outcome:'validated_fact',test_status:'tested'},{outcome:'inconclusive',test_status:'unable_to_test'}]}),'1 of 2 checks completed · 1 not tested');

// Synthetic saved evidence covers mixed states without publishing a captured
// extension report or depending on local report files.
const observations = [
  ...Array.from({length:4},()=>check('validated_fact')),
  ...Array.from({length:23},()=>check('resolved_input')),
  ...Array.from({length:13},()=>check('validated_control',{
    caller_validation:{status:'unresolved'},
    followup:{original_function_tested:true,constructor_blocked_at_original_site:true}
  }))
];
const report = {result:{
  analysis:{code_observations:observations},
  security_assessment:{score:31,contributors:[
    {checks:[{outcome:'validated_fact',test_status:'tested'}]},
    {checks:[{outcome:'resolved_input',test_status:'tested'}]},
    {checks:[{outcome:'validated_control',test_status:'tested',caller_input_status:'unresolved',followup:{original_function_tested:true}}]},
    {checks:[{outcome:'validated_fact',test_status:'tested'},{outcome:'inconclusive',test_status:'unable_to_test'}]}
  ]}
}};
const before = JSON.stringify(report);
const counts = {};
for (const observation of report.result.analysis.code_observations) {
  const state = status(observation);
  counts[state.result] = (counts[state.result]||0)+1;
  if (observation.validation.caller_validation?.status === 'unresolved') {
    assert.equal(state.result,'Result unclear');
    assert.equal(input(observation.validation.caller_validation).label,'Unknown');
  }
}
assert.deepEqual(counts,{'Setting checked':4,'Input checked':23,'Result unclear':13});
for (const item of report.result.security_assessment.contributors) {
  const label = contributor(item);
  assert.doesNotMatch(label,/still open|fixed input|passed|safe/i);
  if (item.checks.some(c=>c.caller_input_status === 'unresolved')) assert.match(label,/Result unclear/);
}
assert.equal(JSON.stringify(report),before,'Status rendering must not change saved evidence or scores');
console.log('Report status wording: completion, unknown input, partial coverage and saved-report checks passed');
