'use strict';
const assert=require('node:assert/strict');
const {createHash}=require('node:crypto');
const {create}=require('../tools/offline_callsite_observer.js');
(async()=>{
 const source='function f(x){return new Function(x);} const ready=true;';
 const checks=Array.from({length:12},(_,i)=>({rule_id:'dynamic_code',evidence:{file:`module-${i}.js`,line:1,column:1},validation:{analyzed_text_sha256:createHash('sha256').update(source).digest('hex'),source_context:{source_site:{start:{line:0,column:21},end:{line:0,column:36}},capture:{expression:'f',start:{line:0,column:38},end:{line:0,column:55}}}}}));
 const observer=create({checks},()=>source);let calls=0;const started=Date.now();
 await observer.attach(async()=>{calls++;await new Promise(r=>setTimeout(r,700));throw new Error('unresponsive inspector');},'test-session');
 assert(calls<=2 && Date.now()-started<2500,'Slow sessions must not accumulate per-breakpoint timeouts');
 observer.stop();await observer.attach(async()=>{throw new Error('stopped observer sent a command');},'stopped-session');
 console.log('Call-site setup budget and shutdown checks passed');
})().catch(error=>{console.error(error);process.exitCode=1;});
