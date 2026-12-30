(()=>{
 const panel=document.querySelector('#analysis-progress');if(!panel||typeof chrome==='undefined'||!chrome.runtime?.sendNativeMessage)return;
 let busy=false,supported=false;const session=openHostSession();
 const elapsed=ms=>{const seconds=Math.max(0,Math.floor(ms/1000));return seconds<60?`${seconds}s`:`${Math.floor(seconds/60)}m ${seconds%60}s`;};
 async function refresh(){if(busy||!supported)return;busy=true;try{
  const result=await session.message('list_scans');const jobs=result.items.filter(j=>['running','cancelling','interrupted'].includes(j.state)||Date.now()-j.updated_at_ms<600000).slice(0,5);panel.hidden=!jobs.length;panel.replaceChildren();
  const title=document.createElement('h2');title.textContent='Analysis activity';panel.append(title);
  for(const job of jobs){const row=document.createElement('article');row.className='scan-job';const name=document.createElement('strong');name.textContent=job.name;const status=document.createElement('p');status.className='note';status.textContent=`${job.message} · ${elapsed(job.elapsed_ms)}`;row.append(name,status);
   if(['running','cancelling'].includes(job.state)){const cancel=document.createElement('button');cancel.type='button';cancel.className='secondary';cancel.textContent=job.state==='cancelling'?'Stopping…':'Cancel scan';cancel.disabled=!job.cancellable||job.state==='cancelling';cancel.addEventListener('click',async()=>{cancel.disabled=true;try{await session.message('cancel_analysis',{data:{id:job.id}});busy=false;await refresh();}catch(error){status.textContent=error.message;}});row.append(cancel);}
   if(job.state==='complete'){const link=document.createElement('a');link.textContent='Open saved report';link.href=`report.html?id=${encodeURIComponent(job.id)}`;link.target='_blank';link.rel='noopener';row.append(link);}panel.append(row);
  }
 }catch(error){panel.hidden=false;panel.textContent=error.message;}finally{busy=false;}}
 session.message('ping').then(result=>{supported=result.capabilities?.includes('analysis_progress');refresh();}).catch(()=>{});
 const timer=setInterval(()=>{if(!document.hidden)refresh()},1000);window.addEventListener('pagehide',()=>{clearInterval(timer);session.close();});
})();
