'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');const os=require('node:os');const path=require('node:path');
const {callerResourcePages}=require('../tools/offline_security_validators.js');
const root=fs.mkdtempSync(path.join(os.tmpdir(),'crx-resource-page-'));
try{
 fs.writeFileSync(path.join(root,'public.html'),'<script src="assets/input.js"></script>');
 fs.writeFileSync(path.join(root,'private.html'),'<script src="assets/input.js"></script>');
 const plan={checks:[{evidence:{file:'assets/input.js'},validation:{caller_trust:{routes:{caller_entry_recipes:[{}]}}}}]};
 assert.deepEqual(callerResourcePages(root,{web_accessible_resources:[{resources:['public.html']}]},plan),['public.html']);
 assert.deepEqual(plan.resource_query_pages['public.html'],['assets/input.js']);
 console.log('Direct caller resource selection and private-page exclusion passed');
}finally{fs.rmSync(root,{recursive:true,force:true});}
