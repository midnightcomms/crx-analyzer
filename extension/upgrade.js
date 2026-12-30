// The signed Linux package has its own stable identity. Only the known
// prototype can be retired, through Chrome's management API after a click.
globalThis.extensionUpgrade = (() => {
  const legacyId = 'lfjkjihnfdfmkjpedohcfncaplbkckch';
  const packagedId = 'iolpdellfmojghkcgmdfanleeoaohefa';
  function legacy(info) {
    return info?.id === legacyId && info.type === 'extension' &&
      info.installType === 'development' && info.name === 'CRX Local Analyzer (prototype)';
  }
  function packaged(info) {
    return info?.id === packagedId && info.type === 'extension' &&
      ['sideload', 'normal', 'admin'].includes(info.installType) && info.name === 'CRX Local Analyzer';
  }
  async function inspect() {
    const all = await chrome.management.getAll();
    const old = all.find(info => info.id === legacyId);
    const installed = all.find(info => info.id === packagedId);
    return {role: chrome.runtime.id === packagedId ? 'packaged' : chrome.runtime.id === legacyId ? 'prototype' : 'unknown',
      old, installed, eligible: legacy(old) && packaged(installed) && installed.enabled && old.mayDisable};
  }
  async function finish(openSession) {
    if (chrome.runtime.id !== packagedId) throw new Error('Open Finish update in the installed version.');
    const before = await inspect();
    if (!before.eligible) throw new Error('The expected prototype and installed version are not both available.');
    if (!before.old.enabled) return {already_complete: true};
    const session = openSession();
    try {
      const ready = await session.message('begin_extension_handover');
      if (ready.extension_id !== packagedId || ready.legacy_extension_id !== legacyId ||
          ready.library_readable !== true || !Number.isSafeInteger(ready.report_count) || ready.report_count < 0 ||
          ready.expires_at_ms <= Date.now()) throw new Error('The installed analyzer did not confirm that it is ready.');
      // Recheck identities immediately before changing this one known extension.
      const current = await inspect();
      if (!current.eligible) throw new Error('The extension installation changed. Check it and try again.');
      await chrome.management.setEnabled(legacyId, false);
      const after = await chrome.management.get(legacyId);
      if (after.enabled) throw new Error('Chrome left the prototype enabled.');
      const result = {completed_at_ms: Date.now(), legacy_extension_id: legacyId,
        extension_id: packagedId, report_count: ready.report_count, prototype_disabled: true};
      await chrome.storage.local.set({installation_handover: result}).catch(() => {});
      await session.message('finish_extension_handover').catch(() => {});
      return result;
    } finally { session.close(); }
  }
  async function finishRecovery(openSession) {
    const own=await chrome.management.getSelf();
    if (chrome.runtime.id!==packagedId || own.installType!=='development' || own.name!=='CRX Local Analyzer')
      throw new Error('Chrome recovery is available only in the temporary packaged source copy.');
    const keys=await chrome.storage.local.getKeys();
    if(keys.some(key=>/^[0-9a-f-]{36}$/.test(key)))
      throw new Error('Import older Chrome-stored reports from Options before finishing recovery.');
    const session=openSession();
    try {
      const ready=await session.message('begin_extension_handover');
      if(ready.extension_id!==packagedId || ready.library_readable!==true ||
          !Number.isSafeInteger(ready.report_count) || ready.report_count<0 ||
          !Number.isSafeInteger(ready.expires_at_ms) || ready.expires_at_ms<=Date.now())
        throw new Error('The installed analyzer did not confirm report access.');
      await chrome.tabs.create({url:'file:///usr/lib/crx-local-analyzer/setup-ui/chrome-restart.html'});
      await session.message('finish_extension_handover');
      await chrome.management.uninstallSelf({showConfirmDialog:false});
    } finally {session.close();}
  }
  return {legacyId, packagedId, legacy, packaged, inspect, finish, finishRecovery};
})();
