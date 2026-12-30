"""Exercise prototype-to-package handover in a disposable, offline Chrome profile.

The unsafe extension debugging flag is used only to install the known historical
unpacked prototype fixture. Normal package lifecycle tests do not use that flag.
"""
import argparse
import asyncio
import json
import os
from pathlib import Path
import signal
import subprocess
import time
import urllib.request
import websockets
from chrome_ui_smoke import CDP,wait_for,screenshot
OLD='lfjkjihnfdfmkjpedohcfncaplbkckch'
NEW='iolpdellfmojghkcgmdfanleeoaohefa'
KEEP={'ui_preferences':{'reportView':'technical','dateFormat':'utc'},'handover_backup_marker':'preserve prototype Chrome data',
      '00000000-0000-0000-0000-000000007777':{'kind':'acquisition_check','marker':'older Chrome-stored report'}}

async def page(browser,port,url):
    target=await browser.call('Target.createTarget',{'url':url})
    for _ in range(200):
        pages=json.load(urllib.request.urlopen(f'http://127.0.0.1:{port}/json/list'))
        found=next((p for p in pages if p['id']==target['targetId']),None)
        if found and found.get('webSocketDebuggerUrl'):return found
        await asyncio.sleep(.1)
    raise AssertionError('Extension page was not created')

async def inspect(port,args,restarted=False):
    version=json.load(urllib.request.urlopen(f'http://127.0.0.1:{port}/json/version'))
    async with websockets.connect(version['webSocketDebuggerUrl'],origin='http://localhost')as socket:
        browser=CDP(socket)
        for _ in range(300):
            targets=await browser.call('Target.getTargets')
            if any(t['url'].startswith(f'chrome-extension://{NEW}/')for t in targets['targetInfos']):break
            await asyncio.sleep(.1)
        if not restarted:
            loaded=await browser.call('Extensions.loadUnpacked',{'path':str(args.prototype)});assert loaded['id']==OLD
            old_page=await page(browser,port,f'chrome-extension://{OLD}/options.html')
            async with websockets.connect(old_page['webSocketDebuggerUrl'],origin='http://localhost')as old_socket:
                old=CDP(old_socket);await wait_for(old,"typeof chrome!=='undefined'&&chrome.runtime?.id",lambda v:v==OLD)
                assert await old.evaluate('chrome.storage.local.set('+json.dumps(KEEP)+').then(()=>true)')
        destination=await page(browser,port,f'chrome-extension://{NEW}/options.html#finish-update')
        async with websockets.connect(destination['webSocketDebuggerUrl'],origin='http://localhost')as page_socket:
            cdp=CDP(page_socket)
            await wait_for(cdp,"typeof extensionUpgrade!=='undefined'",lambda v:v is True)
            own=await cdp.evaluate('chrome.management.getSelf()');assert own['version']==args.version and own['enabled']
            if restarted:
                # CDP loadUnpacked is an ephemeral test installation in some
                # Chrome builds. Do not mistake its disappearance for removal
                # by the product, or claim a restart state that was not tested.
                old=await cdp.evaluate('chrome.management.getAll().then(all=>all.find(info=>info.id==='+json.dumps(OLD)+')||null)')
                if old:assert not old['enabled']
                assert(await cdp.evaluate("chrome.storage.local.get('installation_handover')"))['installation_handover']['report_count']==args.reports
                return {'prototype_restart_state':'disabled'if old else'not testable: CDP prototype fixture is ephemeral',
                    'packaged_receipt_persists_across_restart':True,'packaged_identity_stable':True}
            await wait_for(cdp,"document.querySelector('[data-upgrade-copy]').textContent",lambda v:v and'Both copies'in v)
            await screenshot(cdp,args.output,'before-handover')
            async def click():
                await cdp.call('Page.bringToFront')
                box=await cdp.evaluate("(()=>{let b=document.querySelector('[data-upgrade-action]');b.scrollIntoView();let r=b.getBoundingClientRect();return{x:r.x+r.width/2,y:r.y+r.height/2}})()")
                for kind in ['mousePressed','mouseReleased']:
                    await cdp.call('Input.dispatchMouseEvent',{'type':kind,**box,'button':'left','clickCount':1})
            await cdp.evaluate("window.heldHandover=openHostSession();window.heldHandover.message('begin_extension_handover')")
            await click()
            await wait_for(cdp,"document.querySelector('[data-upgrade-copy]').textContent",lambda v:v and'running'in v)
            assert(await cdp.evaluate('chrome.management.get('+json.dumps(OLD)+')'))['enabled']
            await cdp.evaluate('window.heldHandover.close()');await asyncio.sleep(.15)
            await click()
            await wait_for(cdp,"document.querySelector('[data-upgrade-copy]').textContent",lambda v:v and'Update complete.'in v)
            assert not(await cdp.evaluate('chrome.management.get('+json.dumps(OLD)+')'))['enabled']
            receipt=await cdp.evaluate("chrome.storage.local.get('installation_handover')")
            assert receipt['installation_handover']['report_count']==args.reports
            await screenshot(cdp,args.output,'handover-complete')
            # The old data is retained, rather than being discarded on uninstall.
            result=await cdp.call('Runtime.evaluate',{'expression':'chrome.management.setEnabled('+json.dumps(OLD)+',true)',
                'returnByValue':True,'awaitPromise':True,'userGesture':True})
            assert'exceptionDetails'not in result,result
            old_page=await page(browser,port,f'chrome-extension://{OLD}/options.html')
            async with websockets.connect(old_page['webSocketDebuggerUrl'],origin='http://localhost')as old_socket:
                old=CDP(old_socket);await wait_for(old,"typeof chrome!=='undefined'&&chrome.runtime?.id",lambda v:v==OLD)
                actual=await old.evaluate('chrome.storage.local.get('+json.dumps(list(KEEP))+')');assert actual==KEEP,(actual,KEEP)
            result=await cdp.call('Runtime.evaluate',{'expression':'chrome.management.setEnabled('+json.dumps(OLD)+',false)',
                'returnByValue':True,'awaitPromise':True,'userGesture':True});assert'exceptionDetails'not in result,result
            return {'passed':True,'busy_handover_keeps_prototype_enabled':True,'real_user_click_disables_only_prototype':True,
                'shared_saved_reports':args.reports,'prototype_chrome_settings_and_legacy_reports_preserved':True,
                'native_bridge_and_exclusive_guard':True,'no_extension_uninstall':True,'archive_downloads':0,
                'fixture_loading_scope':'Known unpacked prototype loaded with extension debugging in this disposable profile only'}


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--prototype',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True);p.add_argument('--reports',type=int,required=True);p.add_argument('--version',required=True)
    args=p.parse_args();args.output.mkdir(parents=True,exist_ok=True)
    assert os.geteuid()!=0 and os.listdir('/sys/class/net')==['lo']
    profile=Path('/home/reviewer/handover-profile');profile.mkdir(mode=0o700,exist_ok=True)
    result={}
    for restarted in [False,True]:
        (profile/'DevToolsActivePort').unlink(missing_ok=True)
        proc=subprocess.Popen(['/opt/google/chrome/google-chrome','--disable-background-networking','--no-first-run','--no-default-browser-check',
            *([]if restarted else['--enable-unsafe-extension-debugging']),'--remote-debugging-port=0','--remote-debugging-address=127.0.0.1',
            '--remote-allow-origins=http://localhost','--user-data-dir='+str(profile),'--window-size=1100,900','about:blank'],
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
        try:
            endpoint=profile/'DevToolsActivePort'
            for _ in range(300):
                if endpoint.exists():break
                assert proc.poll()is None;time.sleep(.1)
            result.update(asyncio.run(inspect(int(endpoint.read_text().splitlines()[0]),args,restarted)))
        finally:
            try:os.killpg(proc.pid,signal.SIGTERM);proc.wait(timeout=10)
            except ProcessLookupError:pass
            except subprocess.TimeoutExpired:os.killpg(proc.pid,signal.SIGKILL);proc.wait()
    (args.output/'result.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result))
if __name__=='__main__':main()
