"use strict";
const assert=require('node:assert/strict');
const {permissiveScriptSources}=require('../tools/offline_security_validators.js');
for(const policy of [
  "script-src 'self'; style-src 'unsafe-inline' https://styles.example.test",
  "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'",
  "default-src https://cdn.example.test; script-src 'self'",
  "script-src 'self'; script-src 'unsafe-eval'",
  "script-src 'nonce-unsafe-eval' 'sha256-unsafe-inline'",
])assert.equal(permissiveScriptSources(policy).length,0,policy);
for(const policy of [
  "script-src 'self' 'unsafe-eval'", "default-src https://cdn.example.test",
  "script-src 'self'; script-src-elem https://cdn.example.test", "SCRIPT-SRC data:",
  "script-src *", "script-src 'unsafe-eval'; script-src 'self'",
])assert.ok(permissiveScriptSources(policy).length,policy);
console.log('Guidance policy positive and negative controls passed');
