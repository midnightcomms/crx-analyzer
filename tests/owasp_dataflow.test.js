"use strict";
const assert=require('node:assert/strict');
const {verifyFlowRecipe,flowValue,flowCases}=require('../tools/offline_security_validators.js');
const source='document.cookie';
const value={op:'source',range:[0,source.length],kind:'document_cookie',shape:'cookie_string'};
const recipe={model_version:'owasp-data-flow-v1',gaps:[],value,sink:{kind:'request_body',range:[0,source.length],details:{method:'POST'}}};
assert.equal(verifyFlowRecipe(source,recipe,'sensitive_network').code_evaluated,false);
assert.equal(flowValue(value,'private_marker'),'crx_fixture=private_marker');
for(const mutate of [
 r=>r.gaps.push('unresolved_return'),r=>r.value.range=[0,1000],r=>r.value.op='call',
 r=>r.value={op:'property',range:[0,source.length],key:'constructor',inputs:[value]},
 r=>r.sink.kind='request_options_unknown',
]){const r=JSON.parse(JSON.stringify(recipe));mutate(r);assert.throws(()=>verifyFlowRecipe(source,r,'sensitive_network'));}
const literal={op:'literal',range:[0,1],value:'globalThis.shouldNeverRun=true'};
assert.equal(flowValue(literal,'marker'),literal.value);assert.equal(globalThis.shouldNeverRun,undefined);
assert.throws(()=>flowValue({op:'unknown'},'marker'));
const branch={op:'alternatives',range:[0,1],inputs:[value,{op:'literal',range:[0,1],value:'public'}]};
const computed={op:'computed_object',range:[0,1],inputs:[{op:'literal',range:[0,1],value:'renamed'},branch]};
assert.equal(verifyFlowRecipe(source,{...recipe,value:computed},'sensitive_network').code_evaluated,false);
assert.deepEqual(flowCases(computed,'secret'),[{value:{renamed:'crx_fixture=secret'},clean:{renamed:'crx_fixture=public_fixture'}},{value:{renamed:'public'},clean:{renamed:'public'}}]);
assert.throws(()=>flowValue(branch,'marker'));
const overflow={op:'array',range:[0,1],inputs:Array.from({length:5},()=>structuredClone(branch))};
assert.throws(()=>flowCases(overflow,'marker'),/combination limit/);
assert.throws(()=>flowValue({...computed,inputs:[{op:'literal',value:'__proto__'},value]},'marker'),/computed key/);
assert.throws(()=>verifyFlowRecipe(source,{...recipe,value:{op:'binary',range:[0,1],operator:'eval',inputs:[value,value]}},'sensitive_network'));
console.log('Data-flow IR bounds, unknowns and inert-data controls passed');
