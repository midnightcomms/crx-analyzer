"use strict";
// Browser sessions own top-level targets. Document sessions attach descendants
// only; attaching service workers again creates competing debugger owners.
const rootFilter=['page','iframe','service_worker','background_page','worker','shared_worker','other'].map(type=>({type,exclude:false})).concat({exclude:true});
const childFilter=['iframe','worker','shared_worker'].map(type=>({type,exclude:false})).concat({exclude:true});
function claim(sessions,targetId,sessionId){if(sessions.has(targetId))return false;sessions.set(targetId,sessionId);return true;}
function release(sessions,sessionId){for(const [targetId,current]of sessions)if(current===sessionId){sessions.delete(targetId);return targetId;}return null;}
function startupPage(targets){const pages=(targets||[]).filter(target=>target.type==='page'&&target.url==='about:blank'&&typeof target.targetId==='string');return pages.length===1?pages[0].targetId:null;}
module.exports={rootFilter,childFilter,claim,release,startupPage};
