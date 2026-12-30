"""Real Options and report controls, all data in a disposable Chrome profile."""
from pathlib import Path
import argparse,asyncio,json,os,signal,subprocess,tempfile,time,urllib.request
import websockets
from chrome_ui_smoke import CDP,wait_for,screenshot,EXTENSION_ID,EXTENSION
from library_tools_linux import Native,seed,snapshot
ROOT=Path(__file__).resolve().parents[1]
async def check(port,home,host,report_id,report,output):
 version=json.load(urllib.request.urlopen(f'http://127.0.0.1:{port}/json/version'))
 async with websockets.connect(version['webSocketDebuggerUrl'],origin='http://localhost',max_size=16*1024*1024)as sock:
  browser=CDP(sock);loaded=await browser.call('Extensions.loadUnpacked',{'path':str(EXTENSION)});assert loaded['id']==EXTENSION_ID
  target=await browser.call('Target.createTarget',{'url':f'chrome-extension://{EXTENSION_ID}/options.html'})
  for _ in range(100):
   pages=json.load(urllib.request.urlopen(f'http://127.0.0.1:{port}/json/list'));page=next((p for p in pages if p.get('id')==target['targetId']),None)
   if page:break
   await asyncio.sleep(.05)
  native=Native(home,host);baseline=snapshot(home);crx=home/'.local/share/crx-local-analyzer'/report['result']['archive_storage']['relative_path'];original=crx.read_bytes()
  async with websockets.connect(page['webSocketDebuggerUrl'],origin='http://localhost',max_size=16*1024*1024)as ws:
   cdp=CDP(ws)
   await wait_for(cdp,"document.querySelector('#storage-items')?.children.length",lambda n:n and n>=1)
   await cdp.evaluate("document.querySelector('#backup-create').click()")
   await wait_for(cdp,"document.querySelector('#backup-status').textContent",lambda s:s and 'Saved 1 report and 1 CRX'in s,attempts=600)
   backups=list((home/'.local/share/crx-local-analyzer/backups').glob('*.crxbackup'));assert len(backups)==1
   await cdp.call('DOM.enable');doc=await cdp.call('DOM.getDocument');node=await cdp.call('DOM.querySelector',{'nodeId':doc['root']['nodeId'],'selector':'#restore-file'});await cdp.call('DOM.setFileInputFiles',{'nodeId':node['nodeId'],'files':[str(backups[0])]})
   await cdp.evaluate("document.querySelector('#restore-preview').click()")
   await wait_for(cdp,"document.querySelector('#restore-plan').hidden",lambda value:value is False,attempts=1200)
   assert await cdp.evaluate("document.querySelector('#restore-summary').textContent.includes('Already saved: 1')")
   await cdp.evaluate("document.querySelector('#library-backup').scrollIntoView({block:'start'})");await screenshot(cdp,output,'backup-restore-preview')
   await cdp.evaluate("document.querySelector('#restore-apply').click()")
   await wait_for(cdp,"document.querySelector('#restore-status').textContent",lambda s:s and 'Existing reports and archives were kept'in s,attempts=600)
   assert snapshot(home)==baseline and crx.read_bytes()==original
   # Cleanup preview + a cancelled confirmation preserve the backup. The confirmed
   # action removes only the test backup, while reports and saved CRXs stay intact.
   await cdp.evaluate("[...document.querySelectorAll('.storage-item')].find(e=>e.querySelector('code').textContent.startsWith('backup')).querySelector('button').click()")
   await wait_for(cdp,"document.querySelector('#storage-plan').hidden",lambda value:value is False)
   await cdp.evaluate("window.confirm=()=>false;document.querySelector('#storage-remove').click()")
   assert backups[0].exists()
   await cdp.evaluate("window.confirm=()=>true;document.querySelector('#storage-remove').click()")
   await wait_for(cdp,"document.querySelector('#storage-plan').hidden",lambda value:value is True)
   assert not backups[0].exists()and crx.read_bytes()==original and snapshot(home)==baseline
   await cdp.evaluate("document.querySelector('#archive-limit').value='1';document.querySelector('#storage-policy').click()")
   await wait_for(cdp,"document.querySelector('#storage-status').textContent",lambda s:s and 'limit saved'in s)
   await cdp.call('Emulation.setDeviceMetricsOverride',{'width':390,'height':844,'deviceScaleFactor':1,'mobile':False})
   assert await cdp.evaluate('document.documentElement.scrollWidth<=innerWidth+1')
   await cdp.evaluate("document.querySelector('#library-storage').scrollIntoView({block:'start'})");await screenshot(cdp,output,'storage-narrow')
   await cdp.call('Emulation.setDeviceMetricsOverride',{'width':1440,'height':1080,'deviceScaleFactor':1,'mobile':False})
   await cdp.call('Page.navigate',{'url':f'chrome-extension://{EXTENSION_ID}/report.html?id={report_id}&view=standard'})
   visible="[...document.querySelectorAll('.saved-archive-actions')].find(e=>e.offsetParent!==null)"
   await wait_for(cdp,"document.querySelectorAll('[data-action=reanalyze-saved-crx]').length",lambda n:n==2)
   await wait_for(cdp,visible+".querySelector('button').disabled",lambda value:value is False)
   await cdp.evaluate(visible+".querySelector('select').value='dynamic';"+visible+".querySelector('button').click()")
   await wait_for(cdp,"document.querySelector('#analysis-progress').textContent",lambda s:s and 'offline Chrome'in s,attempts=600)
   await cdp.evaluate("document.querySelector('#analysis-progress').scrollIntoView({block:'center'})");await screenshot(cdp,output,'live-scan-progress')
   await cdp.evaluate("document.querySelector('#analysis-progress .scan-job button').click()")
   await wait_for(cdp,"chrome.storage.local.get('last_analysis').then(v=>v.last_analysis?.state)",lambda s:s=='cancelled',attempts=600)
   assert snapshot(home)==baseline and crx.read_bytes()==original
   await wait_for(cdp,"document.querySelector('#analysis-progress').textContent",lambda s:s and 'Analysis cancelled'in s)
  native.close()
 return {'passed':True,'network_downloads':0,'real_backup_create_and_restore_preview':True,'restore_preserves_existing_report_and_archive':True,'cleanup_cancel_and_confirm_passed':True,'storage_limit_control_passed':True,'narrow_options_layout_passed':True,'real_chrome_scan_progress_and_cancel_passed':True,'normal_browser_profile_used':False}

def main():
 p=argparse.ArgumentParser();p.add_argument('--archive',type=Path,required=True);p.add_argument('--id',required=True);p.add_argument('--output',type=Path,required=True);args=p.parse_args();args.output.mkdir(parents=True,exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='crx-library-tools-ui-')as temporary:
  home=Path(temporary)/'home';host=ROOT/'target/release/crx-local-host';report_id,report,_=seed(home,host,args.archive,args.id)
  profile=home/'profile';d=profile/'NativeMessagingHosts';d.mkdir(parents=True);(d/'org.crx_local_analyzer.host.json').write_text(json.dumps({'name':'org.crx_local_analyzer.host','description':'Private library acceptance','path':str(host),'type':'stdio','allowed_origins':[f'chrome-extension://{EXTENSION_ID}/']}))
  chrome=subprocess.Popen(['google-chrome','--headless=new','--enable-unsafe-extension-debugging','--disable-background-networking','--no-first-run','--no-default-browser-check','--remote-debugging-port=0','--remote-debugging-address=127.0.0.1','--remote-allow-origins=http://localhost','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1',f'--user-data-dir={profile}','about:blank'],env={**os.environ,'HOME':str(home),'XDG_CONFIG_HOME':str(home/'.config')},stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
  try:
   port=profile/'DevToolsActivePort'
   for _ in range(100):
    if port.exists():break
    assert chrome.poll()is None;time.sleep(.1)
   assert port.exists();result=asyncio.run(check(int(port.read_text().splitlines()[0]),home,host,report_id,report,args.output));(args.output/'acceptance.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result))
  finally:
   try:os.killpg(chrome.pid,signal.SIGTERM)
   except ProcessLookupError:pass
   try:chrome.wait(timeout=5)
   except subprocess.TimeoutExpired:os.killpg(chrome.pid,signal.SIGKILL);chrome.wait()
if __name__=='__main__':main()
