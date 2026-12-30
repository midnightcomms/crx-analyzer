"""Reproduce Chrome's own removal choice and restore through its normal source-folder UI."""
import argparse,asyncio,importlib.util,json,os,signal,subprocess,sys,time,urllib.request
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent/'repo/tests'))
import websockets
from PIL import ImageGrab
from chrome_ui_smoke import CDP,wait_for,screenshot
from real_polkit_ui import X11
ID='iolpdellfmojghkcgmdfanleeoaohefa'
HOST='org.crx_local_analyzer.packaged'
async def inspect(port,args,pid):
    version=json.load(urllib.request.urlopen(f'http://127.0.0.1:{port}/json/version'))
    async with websockets.connect(version['webSocketDebuggerUrl'],origin='http://localhost')as ws:
        browser=CDP(ws)
        if args.phase=='seed':
            for _ in range(300):
                targets=await browser.call('Target.getTargets')
                if any(t['url'].startswith('chrome-extension://'+ID+'/')for t in targets['targetInfos']):break
                await asyncio.sleep(.1)
            url='chrome-extension://'+ID+'/reports.html'
        else:url='chrome://extensions/'
        t=await browser.call('Target.createTarget',{'url':url})
    for _ in range(100):
        pages=json.load(urllib.request.urlopen(f'http://127.0.0.1:{port}/json/list'));page=next((p for p in pages if p['id']==t['targetId']),None)
        if page and page.get('webSocketDebuggerUrl'):break
        await asyncio.sleep(.1)
    async with websockets.connect(page['webSocketDebuggerUrl'],origin='http://localhost')as ws:
        cdp=CDP(ws)
        if args.phase=='seed':
            await wait_for(cdp,"typeof chrome!=='undefined'&&chrome.runtime?.id",lambda v:v==ID)
            await cdp.evaluate('setTimeout(()=>chrome.management.uninstallSelf({showConfirmDialog:false}),100);true');await asyncio.sleep(1)
            return {'passed':True,'phase':'seed','removed_through_chrome_api':True}
        await wait_for(cdp,"document.querySelector('extensions-manager')!==null",lambda v:v is True)
        listing='chrome.developerPrivate.getExtensionsInfo({includeDisabled:true})'
        if args.phase=='check':
            installed=await wait_for(cdp,listing+".then(xs=>xs.find(x=>x.id==='"+ID+"'))",lambda v:v and v['version']==args.version,attempts=300)
            await cdp.call('Page.navigate',{'url':'chrome-extension://'+ID+'/reports.html'})
            await wait_for(cdp,"typeof chrome!=='undefined'&&chrome.runtime?.id",lambda v:v==ID)
            own=await cdp.evaluate('chrome.management.getSelf()')
            assert own['installType'] in ['normal','sideload'],own
            async def library(offset):
                request=json.dumps({'request_id':'restore-offline','operation':'list_reports','data':{'limit':50,'offset':offset}})
                response=await cdp.evaluate('new Promise(resolve=>chrome.runtime.sendNativeMessage('+json.dumps(HOST)+','+request+',r=>resolve({response:r,error:chrome.runtime.lastError?.message})))')
                assert not response.get('error')and response['response']['ok'],response
                return response['response']['result']
            result=await library(0);ids=[item['id']for item in result['items']]
            while result['has_more']:
                result=await library(result['next_offset']);ids +=[item['id']for item in result['items']]
            assert len(ids)==len(set(ids))==args.reports
            await wait_for(cdp,"document.querySelectorAll('#reports li').length",lambda n:n==min(25,args.reports),attempts=300)
            await screenshot(cdp,args.output,'managed-report-library')
            return {'passed':True,'phase':'check','extension_version':installed['version'],'stable_packaged_id':True,
                'managed_install_type':own['installType'],'native_connection':True,'all_reports_readable':len(ids),'saved_reports_ui_rendered':True}
        listed=await cdp.evaluate(listing)
        assert not any(item['id']==ID for item in listed),listed
        toolbar="document.querySelector('extensions-manager').shadowRoot.querySelector('extensions-toolbar').shadowRoot"
        await wait_for(cdp,"!!document.querySelector('extensions-manager')?.shadowRoot?.querySelector('extensions-toolbar')?.shadowRoot?.querySelector('#devMode')",lambda v:v is True)
        await cdp.call('Page.bringToFront')
        async def click(expression):
            point=await cdp.evaluate("(()=>{const r=("+expression+").getBoundingClientRect();return{x:r.x+r.width/2,y:r.y+r.height/2}})()")
            for kind in ['mousePressed','mouseReleased']:
                await cdp.call('Input.dispatchMouseEvent',{'type':kind,'x':point['x'],'y':point['y'],'button':'left','clickCount':1})
        if not await cdp.evaluate(toolbar+".querySelector('#devMode').checked"):
            await click(toolbar+".querySelector('#devMode')")
        await wait_for(cdp,toolbar+".querySelector('#devMode').checked",lambda v:v is True)
        await asyncio.sleep(.5)
        # Use the shipped GTK drag control and real native X11 pointer input.
        # CDP's synthetic DragData does not supply Chrome's native directory path.
        os.environ.setdefault('GSK_RENDERER','cairo')
        spec=importlib.util.spec_from_file_location('setup','/usr/lib/crx-local-analyzer/setup-ui/setup.py')
        setup=importlib.util.module_from_spec(spec);spec.loader.exec_module(setup);setup.Gtk.init()
        source_window=setup.Gtk.Window(title='Recovery source fixture');source_window.set_default_size(500,100)
        source_window.set_child(setup.recovery_folder_drag(str(args.folder)));source_window.present()
        async def pump():
            context=setup.GLib.MainContext.default()
            while True:
                for _ in range(50):
                    if not context.pending():break
                    context.iteration(False)
                await asyncio.sleep(.01)
        pumping=asyncio.create_task(pump());await asyncio.sleep(1)
        x=X11();own_windows=x.windows(os.getpid());assert own_windows
        import ctypes as C
        x.x.XMoveWindow.argtypes=[C.c_void_p,C.c_ulong,C.c_int,C.c_int]
        x.x.XMoveWindow(x.d,own_windows[0]['window'],0,880);x.x.XSync(x.d,False)
        x.xt.XTestFakeMotionEvent.argtypes=[C.c_void_p,C.c_int,C.c_int,C.c_int,C.c_ulong]
        x.xt.XTestFakeButtonEvent.argtypes=[C.c_void_p,C.c_uint,C.c_int,C.c_ulong]
        await asyncio.sleep(.5)
        ImageGrab.grab().save(args.output/'chrome-native-folder-drag-source.png')
        x.xt.XTestFakeMotionEvent(x.d,-1,250,930,0);x.x.XSync(x.d,False);await asyncio.sleep(.2)
        x.xt.XTestFakeButtonEvent(x.d,1,True,0);x.x.XSync(x.d,False);await asyncio.sleep(.2)
        for step in range(1,31):
            x.xt.XTestFakeMotionEvent(x.d,-1,250+7*step,930-19*step,0);x.x.XSync(x.d,False);await asyncio.sleep(.03)
        await asyncio.sleep(.5)
        x.xt.XTestFakeButtonEvent(x.d,1,False,0);x.x.XSync(x.d,False)
        installed=await wait_for(cdp,listing+".then(xs=>xs.find(x=>x.id==='"+ID+"'))",lambda v:bool(v),attempts=150)
        ImageGrab.grab().save(args.output/'chrome-source-copy-installed.png')
        source_window.destroy();pumping.cancel()
        await cdp.call('Page.navigate',{'url':'chrome-extension://'+ID+'/options.html'})
        await wait_for(cdp,"typeof chrome!=='undefined'&&chrome.runtime?.id",lambda v:v==ID)
        own=await cdp.evaluate('chrome.management.getSelf()');assert own['enabled']and own['installType']=='development',own
        await wait_for(cdp,"document.querySelector('[data-upgrade-action]')?.textContent",lambda v:v=='Finish Chrome recovery')
        # Options automatically checks native health. Recovery deliberately
        # refuses the exclusive lease while that check is still running.
        await wait_for(cdp,"document.querySelector('#health-state')?.textContent",lambda v:v=='ready',attempts=300)
        ImageGrab.grab().save(args.output/'finish-chrome-recovery.png')
        # Exercise the actual visible action. It validates native report access
        # and removes only this temporary copy after the explicit click.
        await cdp.call('Runtime.evaluate',{'expression':"document.querySelector('[data-upgrade-action]').click()",'userGesture':True})
        for _ in range(100):
            pages=json.load(urllib.request.urlopen(f'http://127.0.0.1:{port}/json/list'))
            help_page=next((p for p in pages if p['url'].endswith('/setup-ui/chrome-restart.html')),None)
            if help_page:break
            await asyncio.sleep(.1)
        assert help_page,pages
        await asyncio.sleep(1)
        ImageGrab.grab().save(args.output/'chrome-restart-instructions.png')
        # Confirm through Chrome's own UI that the temporary copy is gone.
        async with websockets.connect(help_page['webSocketDebuggerUrl'],origin='http://localhost')as help_ws:
            help_cdp=CDP(help_ws)
            await wait_for(help_cdp,'document.title',lambda title:title=='Finish Chrome recovery · CRX Local Analyzer')
            await help_cdp.call('Page.navigate',{'url':'chrome://extensions/'})
            await wait_for(help_cdp,"document.querySelector('extensions-manager')!==null",lambda v:v is True)
            await wait_for(help_cdp,listing+".then(xs=>xs.some(x=>x.id==='"+ID+"'))",lambda v:v is False)
        return {'passed':True,'phase':'restore','normal_source_folder_drop':True,'temporary_copy_removed_by_explicit_action':True,'restart_instructions_opened':True,'extension':own}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--phase',choices=['seed','restore','check'],required=True)
    p.add_argument('--reports',type=int,required=True);p.add_argument('--folder',type=Path);p.add_argument('--version');p.add_argument('--output',type=Path,required=True);args=p.parse_args();args.output.mkdir(parents=True,exist_ok=True)
    assert os.geteuid()!=0 and os.listdir('/sys/class/net')==['lo']
    # Chrome rejects debugging its real default data directory. Keep this test
    # in a non-default profile; only the diagnostic process points at it via XDG.
    profile=Path.home()/'chrome-test-config/google-chrome';profile.mkdir(parents=True,mode=0o700,exist_ok=True);(profile/'DevToolsActivePort').unlink(missing_ok=True)
    proc=subprocess.Popen(['/opt/google/chrome/chrome','--disable-background-networking','--no-first-run','--no-default-browser-check',
      '--remote-debugging-port=0','--remote-debugging-address=127.0.0.1','--remote-allow-origins=http://localhost',
      '--user-data-dir='+str(profile),'--window-size=1100,850','about:blank'],stdout=subprocess.DEVNULL,stderr=open(args.output/'chrome.stderr.log','w'),start_new_session=True)
    try:
        endpoint=profile/'DevToolsActivePort'
        for _ in range(300):
            if endpoint.exists():break
            assert proc.poll()is None;time.sleep(.1)
        result=asyncio.run(inspect(int(endpoint.read_text().splitlines()[0]),args,proc.pid))
        (args.output/'result.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result))
    except Exception:
        ImageGrab.grab().save(args.output/'failure.png')
        raise
    finally:
        try:os.killpg(proc.pid,signal.SIGTERM);proc.wait(timeout=10)
        except ProcessLookupError:pass
        except subprocess.TimeoutExpired:os.killpg(proc.pid,signal.SIGKILL);proc.wait()
if __name__=='__main__':main()
