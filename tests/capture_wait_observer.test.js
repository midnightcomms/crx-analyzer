'use strict';
const assert=require('node:assert/strict');
const observer=require('../tools/offline_callsite_observer.js');
const checks=['shared.js','shared.js','other.js'].map((file,i)=>({rule_id:'html_sink',evidence:{file,line:1,column:i+1},validation:{analyzed_text_sha256:'a'.repeat(64),source_context:{source_site:{start:{line:0,column:0},end:{line:0,column:10}},capture:{start:{line:0,column:0},end:{line:0,column:1},expression:'callback'}},recipe:{kind:'html_boundary_probe'}}}));
(async()=>{
 const probe=observer.create({checks},()=>'',null);
 const records=[];
 for(const check of checks)records.push(await probe.replay(async()=>{throw new Error('Unreached functions must not be invoked');},check));
 assert.equal(records[0].capture_wait_shared,false);
 assert.equal(records[1].capture_wait_shared,true);
 assert.equal(records[2].capture_wait_shared,false);
 assert(records.every(r=>r.captures===0&&r.replays.length===0&&r.replay_unavailable));
 const unsupported={...checks[0],evidence:{file:'unsupported.js',line:1,column:1},validation:{...checks[0].validation,source_context:{source_site:checks[0].validation.source_context.source_site}}};
 const absent=observer.create({checks:[unsupported]},()=>'',null);const record=await absent.replay(async()=>{throw new Error('Unsupported binding must not be called');},unsupported);assert.equal(record.capture_wait_shared,undefined);assert.match(record.replay_unavailable,/No supported function binding/);
 console.log('Capture waits are shared by source file; unreached functions stay untested.');
})();
