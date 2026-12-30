/* Saved-archive actions share status and running state across both report views. */
window.savedArchiveAnalysis=(()=>{
  const entries=new Map();
  function stateFor(id){
    if(!entries.has(id)){
      const state={busy:false,controls:[]};
      state.ready=hostMessage('ping').then(async host=>{
        if(!host.capabilities?.includes('analyze_saved_crx_and_save'))throw new Error('Update the local analyzer to reanalyze saved CRX archives.');
        const [archive,browser]=await Promise.allSettled([hostMessage('saved_archive_status',{data:{id}}),hostMessage('dynamic_status')]);
        if(archive.status!=='fulfilled')throw archive.reason;
        if(!archive.value.available)throw new Error(archive.value.reason||'No saved CRX archive is available. Select Keep CRX archive before a Store scan to keep a copy.');
        if(archive.value.download_allowed!==false)throw new Error('The host did not confirm offline archive access.');
        state.browser=browser.status==='fulfilled'&&browser.value.available===true;
        state.available=true;
      }).catch(error=>{state.reason=error.message||String(error);});
      entries.set(id,state);
    }
    return entries.get(id);
  }
  function create({id,name}){
    const section=document.createElement('section');section.className='saved-archive-actions';
    const heading=document.createElement('h3');heading.textContent='Analyze the saved version';
    const copy=document.createElement('p');copy.className='note';copy.textContent='Uses the saved CRX, runs offline and creates a new report.';
    const row=document.createElement('div');row.className='saved-archive-row';
    const label=document.createElement('label');label.textContent='Analysis';
    const mode=document.createElement('select');mode.setAttribute('aria-label','Saved archive analysis mode');mode.disabled=true;
    for(const [value,text]of [['static','Code only'],['dynamic','Code + offline Chrome']]){const option=document.createElement('option');option.value=value;option.textContent=text;mode.append(option);}
    label.append(mode);
    const button=document.createElement('button');button.type='button';button.textContent='Reanalyze saved CRX';button.dataset.action='reanalyze-saved-crx';button.disabled=true;
    const status=document.createElement('p');status.className='note';status.setAttribute('role','status');status.textContent='Checking saved archive…';
    row.append(label,button);section.append(heading,copy,row,status);
    const state=stateFor(id);state.controls.push({mode,button,status});
    const update=()=>{for(const control of state.controls){control.mode.disabled=!state.available||state.busy;control.button.disabled=!state.available||state.busy;}};
    state.ready.then(()=>{
      if(state.available){mode.options[1].disabled=!state.browser;mode.value=state.browser?'dynamic':'static';status.textContent=state.browser?'Saved archive ready.':'Saved archive ready. Only code checks are available; see System health for Chrome.';}
      else status.textContent=state.reason;
      update();
    });
    button.addEventListener('click',async()=>{
      if(!state.available||state.busy)return;
      state.busy=true;update();
      for(const control of state.controls)control.status.textContent='Analyzing the saved CRX offline… A new report will open when complete.';
      let message;
      try{
        const response=await chrome.runtime.sendMessage({type:'analyze_saved_archive',source_report_id:id,mode:mode.value,name});
        if(!response?.ok)throw new Error(response?.error||'Saved archive analysis failed.');
        message='New report saved and opened. This report is unchanged.';
      }catch(error){message=error.message||String(error);}
      finally{state.busy=false;for(const control of state.controls)control.status.textContent=message;update();}
    });
    return section;
  }
  return {create};
})();
