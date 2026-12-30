(() => {
  const panel = document.querySelector('#extension-upgrade');
  if (!panel) return;
  const text = panel.querySelector('[data-upgrade-copy]');
  const action = panel.querySelector('[data-upgrade-action]');
  const options = document.body.classList.contains('app-page');
  let state;
  let recovery=false;
  async function refresh() {
    try {
      const own=await chrome.management.getSelf();
      recovery=chrome.runtime.id===extensionUpgrade.packagedId && own.installType==='development';
      if(recovery){
        panel.hidden=false;panel.querySelector('h2').textContent='Finish Chrome recovery';
        text.textContent='This is the temporary recovery copy. Finish checks the local analyzer and saved reports, then removes this copy. Exit Chrome completely and reopen it to install the package-managed copy. Saved reports stay in the local library; view settings for this temporary copy may reset.';
        action.textContent='Finish Chrome recovery';return;
      }
      state = await extensionUpgrade.inspect();
      panel.hidden = !state.eligible || (!state.old.enabled && !options);
      if (panel.hidden) return;
      if (state.role === 'prototype') {
        text.textContent = 'The installed version is ready to take over. Finish the update there to turn off this prototype. Your saved reports stay on this device.';
        action.textContent = 'Open installed version';
      } else if (!state.old.enabled) {
        text.textContent = 'The installed version is active and the prototype is off. Saved reports use the same local library. The prototype’s Chrome settings and any older Chrome-stored reports are kept with that copy.';
        action.hidden = true;
      } else {
        text.textContent = options
          ? 'Both copies are enabled. Finish update checks the installed analyzer and saved report library, then turns off the prototype in this Chrome profile. The old copy and its Chrome data are kept; nothing is uninstalled.'
          : 'The old prototype is still enabled. Finish the update to use the installed version and turn off the old copy.';
        action.textContent = 'Finish update';
      }
    } catch (error) {
      panel.hidden = false; text.textContent = error.message; action.hidden = true;
    }
  }
  action.addEventListener('click', async () => {
    if(recovery){
      action.disabled=true;
      try{await extensionUpgrade.finishRecovery(openHostSession);}
      catch(error){text.textContent=error.message;action.disabled=false;}
      return;
    }
    if (state?.role === 'prototype' || !options) {
      await chrome.tabs.create({url: `chrome-extension://${extensionUpgrade.packagedId}/options.html#finish-update`});
      return;
    }
    action.disabled = true;
    text.textContent = 'Checking the installed analyzer and saved reports…';
    try {
      const result = await extensionUpgrade.finish(openHostSession);
      await refresh();
      if (!result.already_complete) text.textContent = `Update complete. The prototype is off. All ${result.report_count} saved reports are available in the installed version. The old copy and its Chrome data are kept.`;
    } catch (error) {
      text.textContent = `${error.message} The prototype has not been removed.`;
      action.disabled = false;
    }
  });
  refresh();
})();
