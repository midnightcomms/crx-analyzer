"""Opt-in live Store popup checks in a disposable Chrome profile."""
from pathlib import Path
import argparse,asyncio,json,os,signal,subprocess,tempfile,time,urllib.request
import websockets
from chrome_ui_smoke import CDP,wait_for,screenshot,EXTENSION_ID,EXTENSION
ROOT=Path(__file__).resolve().parents[1]
ID='aapbdbdomjkkjkaonfhkkikfgjllcleb'
async def check(port,output):
 version=json.load(urllib.request.urlopen(f'http://127.0.0.1:{port}/json/version'))
 async with websockets.connect(version['webSocketDebuggerUrl'],origin='http://localhost',max_size=16*1024*1024)as ws:
  browser=CDP(ws);loaded=await browser.call('Extensions.loadUnpacked',{'path':str(EXTENSION)});assert loaded['id']==EXTENSION_ID;target=await browser.call('Target.createTarget',{'url':f'chrome-extension://{EXTENSION_ID}/popup.html'})
 for _ in range(100):
  pages=json.load(urllib.request.urlopen(f'http://127.0.0.1:{port}/json/list'));page=next((p for p in pages if p['id']==target['targetId']),None)
  if page:break
  await asyncio.sleep(.05)
 async with websockets.connect(page['webSocketDebuggerUrl'],origin='http://localhost',max_size=16*1024*1024)as ws:
  cdp=CDP(ws);await wait_for(cdp,"document.querySelector('#simple-status')?.textContent",lambda s:s and 'Connecting'not in s,attempts=600)
  manifest=await cdp.evaluate('chrome.runtime.getManifest()');assert manifest['icons']['128']=='icons/crx-analyzer-128.png'and manifest['action']['default_icon']['16']=='icons/crx-analyzer-16.png'
  await wait_for(cdp,"document.querySelector('.popup-brand img').naturalWidth",lambda n:n==48)
  assert await cdp.evaluate("document.querySelector('link[rel=icon]').getAttribute('href')")=='icons/crx-analyzer-32.png'
  assert await cdp.evaluate("document.querySelector('#lookup-source').value")=='store'
  for query in ['Google Translate',ID,ID.upper(),f'https://chromewebstore.google.com/detail/name/{ID}']:
   await cdp.evaluate("document.querySelector('#query').value="+json.dumps(query)+";document.querySelector('#lookup-form').requestSubmit()")
   await wait_for(cdp,"document.querySelector('#simple-status')?.textContent",lambda s:s and 'Chrome Web Store result'in s,attempts=600)
   assert await cdp.evaluate("[...document.querySelectorAll('.popup-item-id')].some(e=>e.textContent.includes('"+ID+"'))")
   assert await cdp.evaluate("[...document.querySelectorAll('#items>li')].every(e=>e.textContent.includes('Chrome Web Store'))")
  await cdp.call('Emulation.setDeviceMetricsOverride',{'width':460,'height':900,'deviceScaleFactor':2,'mobile':False})
  assert await cdp.evaluate('document.documentElement.scrollWidth<=innerWidth+1')
  await screenshot(cdp,output,'popup-live-store-and-icon')
  # The Store error must remain visible instead of silently using local records.
  await cdp.evaluate("document.querySelector('#query').value='"+'a'*32+"';document.querySelector('#lookup-form').requestSubmit()")
  await wait_for(cdp,"document.querySelector('#simple-status')?.textContent",lambda s:s and 'could not be verified'in s,attempts=600)
  assert await cdp.evaluate("document.querySelector('#items').textContent")=='No matching extensions.'
  await cdp.evaluate("document.querySelector('#lookup-source').value='local';document.querySelector('#lookup-source').dispatchEvent(new Event('change'));document.querySelector('#query').value='"+ID+"';document.querySelector('#lookup-form').requestSubmit()")
  await wait_for(cdp,"document.querySelector('#simple-status')?.textContent",lambda s:s and ('local match'in s or 'ID accepted'in s),attempts=600)
 return {'passed':True,'chrome_version':version['Browser'],'live_name_id_uppercase_and_link_search_passed':True,'store_error_did_not_fall_back_to_local':True,'separate_local_search_passed':True,'manifest_icons_present':True,'popup_icon_loaded':True,'favicon_present':True,'narrow_layout_passed':True,'normal_user_profile_used':False,'archive_downloads':0}
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--allow-google-network',action='store_true',required=True);p.add_argument('--host',type=Path,default=ROOT/'target/release/crx-local-host');p.add_argument('--output',type=Path,required=True);a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
 with tempfile.TemporaryDirectory(prefix='crx-store-popup-')as t:
  home=Path(t);profile=home/'profile';hosts=profile/'NativeMessagingHosts';hosts.mkdir(parents=True);(hosts/'org.crx_local_analyzer.host.json').write_text(json.dumps({'name':'org.crx_local_analyzer.host','description':'Private Store UI test','path':str(a.host.resolve()),'type':'stdio','allowed_origins':[f'chrome-extension://{EXTENSION_ID}/']}))
  chrome=subprocess.Popen(['google-chrome','--headless=new','--enable-unsafe-extension-debugging','--disable-background-networking','--no-first-run','--no-default-browser-check','--remote-debugging-port=0','--remote-debugging-address=127.0.0.1','--remote-allow-origins=http://localhost','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1',f'--user-data-dir={profile}','about:blank'],env={**os.environ,'HOME':str(home),'XDG_CONFIG_HOME':str(home/'.config')},stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
  try:
   endpoint=profile/'DevToolsActivePort'
   for _ in range(100):
    if endpoint.exists():break
    assert chrome.poll()is None;time.sleep(.1)
   assert endpoint.exists();value=asyncio.run(check(int(endpoint.read_text().splitlines()[0]),a.output));(a.output/'acceptance.json').write_text(json.dumps(value,indent=2)+'\n');print(json.dumps(value))
  finally:
   try:os.killpg(chrome.pid,signal.SIGTERM);chrome.wait(timeout=5)
   except ProcessLookupError:pass
   except subprocess.TimeoutExpired:os.killpg(chrome.pid,signal.SIGKILL);chrome.wait()
if __name__=='__main__':main()
