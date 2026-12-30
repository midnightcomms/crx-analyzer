"""Check automatic package-policy installation in the offline Linux VM.

Only browser WebUI metadata is read through CDP. Managed extension pages are
opened normally and checked through native selection/copy and screenshots;
Chrome's debugger policy is left intact. All input and clipboard use is confined
to the disposable VM account and profile.
"""
import argparse,asyncio,ctypes as C,json,os,signal,subprocess,sys,time,urllib.request
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent/'repo/tests'))
import websockets
from chrome_ui_smoke import CDP,wait_for,screenshot
from real_polkit_ui import X11
from PIL import ImageGrab
ID='iolpdellfmojghkcgmdfanleeoaohefa';HOST='org.crx_local_analyzer.packaged'
async def inspect(port,args):
 version=json.load(urllib.request.urlopen(f'http://127.0.0.1:{port}/json/version'))
 async with websockets.connect(version['webSocketDebuggerUrl'],origin='http://localhost')as ws:
  b=CDP(ws);t=await b.call('Target.createTarget',{'url':'chrome://policy/'})
 for _ in range(100):
  pages=json.load(urllib.request.urlopen(f'http://127.0.0.1:{port}/json/list'));page=next((p for p in pages if p['id']==t['targetId']),None)
  if page and page.get('webSocketDebuggerUrl'):break
  await asyncio.sleep(.1)
 async with websockets.connect(page['webSocketDebuggerUrl'],origin='http://localhost')as ws:
  c=CDP(ws)
  await asyncio.sleep(2)
  text=await c.evaluate("(()=>{let out=[];function walk(n){if(n.nodeType===3)out.push(n.textContent);if(n.shadowRoot)walk(n.shadowRoot);for(const child of n.childNodes)walk(child)}walk(document.body);return out.join(' ').slice(0,25000)})()")
  (args.output/'policy-ui.txt').write_text(text)
  await screenshot(c,args.output,'policy')
  await c.call('Page.navigate',{'url':'chrome://extensions/'})
  await wait_for(c,"!!document.querySelector('extensions-manager')?.shadowRoot?.querySelector('extensions-toolbar')?.shadowRoot?.querySelector('#devMode')",lambda v:v is True)
  dev=await c.evaluate("document.querySelector('extensions-manager').shadowRoot.querySelector('extensions-toolbar').shadowRoot.querySelector('#devMode').checked");assert dev is False,dev
  if args.absent:
   await wait_for(c,"chrome.developerPrivate.getExtensionsInfo({includeDisabled:true}).then(xs=>xs.some(x=>x.id==='"+ID+"'))",lambda v:v is False)
   await asyncio.sleep(1)
   await screenshot(c,args.output,'extension-removed')
   return{'passed':True,'extension_absent':True,'developer_mode':False}
  # Chrome WebUI returns version_name when present. Check the numeric installed
  # manifest as well as the displayed release label, without debugging or
  # changing the managed extension. Older development builds have no label.
  matched={}
  def version_matches(entry):
   if not entry or entry.get('state')!='ENABLED':return False
   folder=Path.home()/'chrome-test-config/google-chrome/Default/Extensions'/ID
   for path in folder.glob('*/manifest.json'):
    try:manifest=json.loads(path.read_text())
    except (OSError,ValueError):continue
    if manifest.get('version')==args.version and entry.get('version')==manifest.get('version_name',manifest['version']):
     matched.update(manifest);return True
   return False
  expression="chrome.developerPrivate.getExtensionsInfo({includeDisabled:true}).then(xs=>{const e=xs.find(x=>x.id==='"+ID+"');return e?Object.fromEntries(['id','name','version','state','mustRemainInstalled','userMayModify','updateUrl','controlledInfo'].map(k=>[k,e[k]])):null})"
  installed=await wait_for(c,expression,version_matches,attempts=300)
  assert installed['mustRemainInstalled']is True and installed['userMayModify']is False,installed
  installed={k:installed[k]for k in ['id','name','version','state','mustRemainInstalled','userMayModify','updateUrl','controlledInfo']}
  installed['display_version']=installed['version'];installed['version']=matched['version']
  assert installed['updateUrl']=='file:///usr/lib/crx-local-analyzer/chrome-package/updates.xml',installed
 # Chrome protects policy-installed extension pages from debugger attachment.
 # Open the page normally and use native selection/copy, as a user can.
 async with websockets.connect(version['webSocketDebuggerUrl'],origin='http://localhost')as ws:
  b=CDP(ws);target=await b.call('Target.createTarget',{'url':'chrome-extension://'+ID+'/reports.html'})
  await b.call('Target.activateTarget',{'targetId':target['targetId']})
 x=X11();windows=x.windows(args.pid);assert windows; x.focus(windows[0]['window'])
 x.xt.XTestFakeMotionEvent.argtypes=[C.c_void_p,C.c_int,C.c_int,C.c_int,C.c_ulong]
 x.xt.XTestFakeButtonEvent.argtypes=[C.c_void_p,C.c_uint,C.c_int,C.c_ulong]
 def chord(key):
  control=x.x.XKeysymToKeycode(x.d,x.x.XStringToKeysym(b'Control_L'))
  x.xt.XTestFakeKeyEvent(x.d,control,True,0);x.key(key);x.xt.XTestFakeKeyEvent(x.d,control,False,0);x.x.XSync(x.d,False)
 async def read_clipboard():
  # Use X11 selection directly. GTK 4.14's async clipboard callback can stall
  # in a VM without a desktop main loop. This remains ordinary native copy.
  class Selection(C.Structure):
   _fields_=[('type',C.c_int),('serial',C.c_ulong),('send',C.c_int),('display',C.c_void_p),('requestor',C.c_ulong),('selection',C.c_ulong),('target',C.c_ulong),('property',C.c_ulong),('time',C.c_ulong)]
  class Event(C.Union):_fields_=[('type',C.c_int),('selection',Selection),('pad',C.c_long*24)]
  lib=x.x;lib.XCreateSimpleWindow.argtypes=[C.c_void_p,C.c_ulong,C.c_int,C.c_int,C.c_uint,C.c_uint,C.c_uint,C.c_ulong,C.c_ulong];lib.XCreateSimpleWindow.restype=C.c_ulong
  lib.XConvertSelection.argtypes=[C.c_void_p,C.c_ulong,C.c_ulong,C.c_ulong,C.c_ulong,C.c_ulong];lib.XPending.argtypes=[C.c_void_p];lib.XNextEvent.argtypes=[C.c_void_p,C.c_void_p];lib.XDestroyWindow.argtypes=[C.c_void_p,C.c_ulong]
  window=lib.XCreateSimpleWindow(x.d,x.root,0,0,1,1,0,0,0);clipboard=lib.XInternAtom(x.d,b'CLIPBOARD',False);utf8=lib.XInternAtom(x.d,b'UTF8_STRING',False);prop=lib.XInternAtom(x.d,b'CRX_TEST_TEXT',False)
  try:
   lib.XConvertSelection(x.d,clipboard,utf8,prop,window,0);lib.XSync(x.d,False)
   for _ in range(500):
    while lib.XPending(x.d):
     event=Event();lib.XNextEvent(x.d,C.byref(event))
     if event.type!=31 or event.selection.requestor!=window:continue
     if not event.selection.property:return ''
     kind=C.c_ulong();fmt=C.c_int();items=C.c_ulong();after=C.c_ulong();data=C.POINTER(C.c_ubyte)()
     lib.XGetWindowProperty(x.d,window,prop,0,262144,True,0,C.byref(kind),C.byref(fmt),C.byref(items),C.byref(after),C.byref(data))
     try:
      assert fmt.value==8 and not after.value and items.value<=1024*1024
      return C.string_at(data,items.value).decode(errors='replace')
     finally:
      if data:lib.XFree(data)
    await asyncio.sleep(.01)
   ImageGrab.grab().save(args.output/'clipboard-timeout.png')
   raise AssertionError('Native X11 selection did not respond')
  finally:lib.XDestroyWindow(x.d,window);lib.XSync(x.d,False)
 async def visible_text(expected,filename):
  text=''
  for _ in range(30):
   await asyncio.sleep(1)
   x.xt.XTestFakeMotionEvent(x.d,-1,600,240,0);x.xt.XTestFakeButtonEvent(x.d,1,True,0);x.xt.XTestFakeButtonEvent(x.d,1,False,0);x.x.XSync(x.d,False)
   chord('a');chord('c');await asyncio.sleep(.2);text=await read_clipboard()
   compact=' '.join(text.split())
   if all(value in compact for value in expected):break
  (args.output/(filename+'-visible-text.txt')).write_text(text)
  assert all(value in ' '.join(text.split())for value in expected),text[:2500]
  # Let the compositor paint the content that native copy just observed.
  x.xt.XTestFakeButtonEvent(x.d,1,True,0);x.xt.XTestFakeButtonEvent(x.d,1,False,0);x.x.XSync(x.d,False)
  await asyncio.sleep(.5);ImageGrab.grab().save(args.output/(filename+'.png'))
  return text
 await visible_text(['Saved reports',args.sample_name],'reports')
 if args.metadata_state:
  async with websockets.connect(version['webSocketDebuggerUrl'],origin='http://localhost')as ws:
   b=CDP(ws);target=await b.call('Target.createTarget',{'url':'chrome-extension://'+ID+'/options.html'})
   await b.call('Target.activateTarget',{'targetId':target['targetId']})
  await visible_text(['System health','Image metadata '+args.metadata_state],'image-metadata-health')
 return {'passed':True,'extension':installed,'developer_mode':False,'saved_reports_ui_rendered':True,'native_connection_verified_by_report_render':True,
  'debugger_attached_to_managed_extension':False,'chrome_version':version['Browser'],'image_metadata_state':args.metadata_state}

def main():
 p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);p.add_argument('--reports',type=int,required=True);p.add_argument('--sample-name',required=True);p.add_argument('--version');p.add_argument('--absent',action='store_true');p.add_argument('--metadata-state',choices=['ready','unavailable']);args=p.parse_args();args.output.mkdir(parents=True)
 assert os.geteuid()!=0 and os.listdir('/sys/class/net')==['lo']
 profile=Path.home()/'chrome-test-config/google-chrome';endpoint=profile/'DevToolsActivePort';endpoint.unlink(missing_ok=True)
 proc=subprocess.Popen(['/opt/google/chrome/chrome','--no-first-run','--no-default-browser-check','--remote-debugging-port=0','--remote-debugging-address=127.0.0.1','--remote-allow-origins=http://localhost','--user-data-dir='+str(profile),'--window-size=1100,850','--enable-logging=stderr','about:blank'],stdout=subprocess.DEVNULL,stderr=open(args.output/'chrome.stderr.log','w'),start_new_session=True)
 try:
  for _ in range(300):
   if endpoint.exists():break
   assert proc.poll()is None;time.sleep(.1)
  args.pid=proc.pid;r=asyncio.run(inspect(int(endpoint.read_text().splitlines()[0]),args));(args.output/'result.json').write_text(json.dumps(r,indent=2)+'\n');print(json.dumps(r))
 finally:
  try:os.killpg(proc.pid,signal.SIGTERM);proc.wait(timeout=10)
  except ProcessLookupError:pass
  except subprocess.TimeoutExpired:os.killpg(proc.pid,signal.SIGKILL);proc.wait()
if __name__=='__main__':main()
