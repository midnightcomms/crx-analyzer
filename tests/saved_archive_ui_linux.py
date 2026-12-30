"""Real extension report actions, using a local CRX in a disposable profile."""
from pathlib import Path
import argparse,asyncio,hashlib,json,os,signal,sqlite3,subprocess,sys,tempfile,time,urllib.request
import websockets
from chrome_ui_smoke import CDP,wait_for,screenshot,EXTENSION_ID,EXTENSION
from saved_archive_rerun_linux import run
ROOT=Path(__file__).resolve().parents[1]

def records(home):
 with sqlite3.connect(home/'.local/share/crx-local-analyzer/reports.sqlite3')as db:return {i:t for i,t in db.execute('SELECT id,report_json FROM reports')}
async def check(port,source,home,output):
 version=json.load(urllib.request.urlopen(f'http://127.0.0.1:{port}/json/version'))
 async with websockets.connect(version['webSocketDebuggerUrl'],origin='http://localhost',max_size=16*1024*1024)as socket:
  browser=CDP(socket);loaded=await browser.call('Extensions.loadUnpacked',{'path':str(EXTENSION)});assert loaded['id']==EXTENSION_ID
  parent=await browser.call('Target.createTarget',{'url':f'chrome-extension://{EXTENSION_ID}/report.html?id={source}&view=standard'})
  for _ in range(100):
   pages=json.load(urllib.request.urlopen(f'http://127.0.0.1:{port}/json/list'));page=next((p for p in pages if p.get('id')==parent['targetId']),None)
   if page:break
   await asyncio.sleep(.05)
  assert page
  baseline=records(home);source_text=baseline[source];completed=[]
  async with websockets.connect(page['webSocketDebuggerUrl'],origin='http://localhost',max_size=16*1024*1024)as page_socket:
   cdp=CDP(page_socket)
   await wait_for(cdp,"document.querySelectorAll('[data-action=reanalyze-saved-crx]').length",lambda n:n==2)
   await wait_for(cdp,"[...document.querySelectorAll('[data-action=reanalyze-saved-crx]')].every(b=>!b.disabled)",bool)
   visible="[...document.querySelectorAll('.saved-archive-actions')].find(e=>e.offsetParent!==null)"
   for view,mode in [('standard','static'),('advanced','dynamic')]:
    if view=='advanced':await cdp.evaluate("document.querySelector('[data-report-view=advanced]').click()")
    assert await cdp.evaluate('document.body.dataset.reportMode')==view
    assert await cdp.evaluate(visible+".querySelector('select').options[1].disabled")is False
    await cdp.evaluate(visible+f".querySelector('select').value='{mode}'")
    await cdp.call('Emulation.setDeviceMetricsOverride',{'width':390,'height':844,'deviceScaleFactor':1,'mobile':False})
    assert await cdp.evaluate('document.documentElement.scrollWidth<=innerWidth+1')
    await cdp.evaluate(visible+'.scrollIntoView({block:"center"})');await screenshot(cdp,output,'saved-crx-'+view)
    await cdp.call('Emulation.setDeviceMetricsOverride',{'width':1440,'height':1080,'deviceScaleFactor':1,'mobile':False})
    before=records(home)
    await cdp.evaluate(visible+".querySelector('button').click()")
    await wait_for(cdp,visible+".querySelector('[role=status]').textContent",lambda value:value and 'New report saved and opened'in value,attempts=2400)
    after=records(home);added=set(after)-set(before);assert len(added)==1
    new_id=added.pop();report=json.loads(after[new_id]);assert report['analysis_rerun']['source_report_id']==source and report['analysis_rerun']['new_archive_download']is False
    assert report['kind']==('dynamic_analysis'if mode=='dynamic'else'static_analysis')
    assert after[source]==source_text and all(after[k]==v for k,v in baseline.items())
    targets=await browser.call('Target.getTargets');assert any(t['url'].endswith('report.html?id='+new_id)for t in targets['targetInfos'])
    completed.append({'view':view,'mode':mode,'saved_new_report':True,'opened_new_tab':True,'old_reports_unchanged':True})
   source_report=json.loads(source_text);saved=home/'.local/share/crx-local-analyzer'/source_report['result']['archive_storage']['relative_path'];held=saved.with_suffix('.held');saved.rename(held)
   try:
    await cdp.call('Page.reload');await wait_for(cdp,"[...document.querySelectorAll('.saved-archive-actions [role=status]')].some(e=>e.textContent.includes('missing'))",bool)
    assert await cdp.evaluate("[...document.querySelectorAll('[data-action=reanalyze-saved-crx]')].every(b=>b.disabled)")
   finally:held.rename(saved)
  return {'passed':True,'archive_downloads':0,'real_background_to_native_actions':completed,'missing_archive_disables_action':True,'narrow_layout_passed':True,'original_report_preserved':True,'normal_browser_profile_used':False}

def main():
 parser=argparse.ArgumentParser();parser.add_argument('--archive',type=Path,required=True);parser.add_argument('--id',required=True);parser.add_argument('--output',type=Path,required=True);args=parser.parse_args();args.output.mkdir(parents=True,exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='crx-saved-rerun-ui-')as temporary:
  home=Path(temporary);host=ROOT/'target/release/crx-local-host';seed=run(home,host,args.archive,args.id);source=seed['reports'][0]['id']
  profile=home/'profile';manifest=profile/'NativeMessagingHosts';manifest.mkdir(parents=True);(manifest/'org.crx_local_analyzer.host.json').write_text(json.dumps({'name':'org.crx_local_analyzer.host','description':'Saved rerun test host','path':str(host),'type':'stdio','allowed_origins':[f'chrome-extension://{EXTENSION_ID}/']}))
  chrome=subprocess.Popen(['google-chrome','--headless=new','--enable-unsafe-extension-debugging','--disable-background-networking','--no-first-run','--no-default-browser-check','--remote-debugging-port=0','--remote-debugging-address=127.0.0.1','--remote-allow-origins=http://localhost','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1',f'--user-data-dir={profile}','about:blank'],env={**os.environ,'HOME':str(home),'XDG_CONFIG_HOME':str(home/'.config')},stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
  try:
   portfile=profile/'DevToolsActivePort'
   for _ in range(100):
    if portfile.exists():break
    assert chrome.poll()is None,'Chrome exited';time.sleep(.1)
   assert portfile.exists();result=asyncio.run(check(int(portfile.read_text().splitlines()[0]),source,home,args.output))
   (args.output/'acceptance.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result))
  finally:
   try:os.killpg(chrome.pid,signal.SIGTERM)
   except ProcessLookupError:pass
   try:chrome.wait(timeout=5)
   except subprocess.TimeoutExpired:os.killpg(chrome.pid,signal.SIGKILL);chrome.wait()
if __name__=='__main__':main()
