"use strict";
const assert=require('node:assert/strict');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {createHash}=require('node:crypto');
const {callerExtensionPages}=require('../tools/offline_security_validators.js');
const root=fs.mkdtempSync(path.join(os.tmpdir(),'crx-linked-pages-'));
try{
 fs.mkdirSync(path.join(root,'scripts'));fs.mkdirSync(path.join(root,'screens'));
 const source='function show(value){box.innerHTML=value;}';
 fs.writeFileSync(path.join(root,'scripts','renamed.js'),source);
 fs.writeFileSync(path.join(root,'screens','details.html'),'<script src="../scripts/renamed.js"></script>');
 fs.writeFileSync(path.join(root,'ignored.html'),'<script src="https://remote.invalid/renamed.js"></script>');
 const check={evidence:{file:'scripts/renamed.js'},validation:{analyzed_text_sha256:createHash('sha256').update(source).digest('hex')}};
 const r=callerExtensionPages(root,{checks:[check,check]});assert.deepEqual(r.pages,['screens/details.html']);assert.equal(r.limited,false);
 assert.deepEqual(callerExtensionPages(root,{checks:[check]},['screens/details.html']).pages,[]);
 const changed=callerExtensionPages(root,{checks:[{...check,validation:{analyzed_text_sha256:'0'.repeat(64)}}]});assert.deepEqual(changed.pages,[]);assert.equal(changed.unavailable.length,1);
 const escaped=callerExtensionPages(root,{checks:[{evidence:{file:'../outside.js'}}]});assert.deepEqual(escaped.pages,[]);assert.equal(escaped.unavailable.length,1);
 console.log('Source-linked packaged pages: exact hashes, relative URLs, deduplication and path refusal passed.');
}finally{fs.rmSync(root,{recursive:true,force:true});}
