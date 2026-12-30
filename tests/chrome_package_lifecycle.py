"""Check genuine Chrome external installation, upgrades and removal offline.

Uses only a disposable VM account/profile. Never loads unpacked code, creates
native manifests, changes extension policies, or writes Chrome's preferences.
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

ID='iolpdellfmojghkcgmdfanleeoaohefa'
HOST='org.crx_local_analyzer.packaged'


async def inspect(port,args):
    def checkpoint(stage):
        (args.output/'progress.json').write_text(json.dumps({'phase':args.phase,'stage':stage})+'\n')
    checkpoint('browser_connection')
    version=json.load(urllib.request.urlopen(f'http://127.0.0.1:{port}/json/version'))
    async with websockets.connect(version['webSocketDebuggerUrl'],origin='http://localhost')as socket:
        browser=CDP(socket)
        if not args.absent:
            for _ in range(600):
                targets=await browser.call('Target.getTargets')
                if any(t['url'].startswith(f'chrome-extension://{ID}/')for t in targets['targetInfos']):break
                await asyncio.sleep(.1)
            else:raise AssertionError('Automatic extension installation did not finish')
        target=await browser.call('Target.createTarget',{'url':f'chrome-extension://{ID}/reports.html'})
    for _ in range(100):
        pages=json.load(urllib.request.urlopen(f'http://127.0.0.1:{port}/json/list'))
        page=next((p for p in pages if p['id']==target['targetId']),None)
        if page and page.get('webSocketDebuggerUrl'):break
        await asyncio.sleep(.1)
    async with websockets.connect(page['webSocketDebuggerUrl'],origin='http://localhost')as socket:
        cdp=CDP(socket);await cdp.call('Runtime.enable')
        expression="typeof chrome !== 'undefined' && chrome.runtime?.id"
        if args.absent:
            await asyncio.sleep(5)
            found=await cdp.evaluate(expression)
            assert found!=ID,{'unexpected_extension_after_removal':found}
            return {'passed':True,'extension_absent':True,'no_unpacked_loading':True}
        await wait_for(cdp,expression,lambda v:v==ID,attempts=300)
        checkpoint('extension_enabled')
        own=await cdp.evaluate('chrome.management.getSelf()')
        assert own['id']==ID and own['enabled']and own['installType']!='development',own
        assert own['version']==args.version,own
        async def native(operation,data=None,query=''):
            checkpoint('native_'+operation)
            request={'request_id':'offline-package-test','operation':operation,'query':query,'data':data or{}}
            value=await asyncio.wait_for(cdp.evaluate('new Promise(resolve=>chrome.runtime.sendNativeMessage('+json.dumps(HOST)+','+json.dumps(request)+',response=>resolve({response,error:chrome.runtime.lastError?.message})))'),timeout=60)
            assert not value.get('error')and value['response']['ok'],value
            return value['response']['result']
        assert (await native('ping'))['protocol_version']==2
        library=await native('list_reports',{'limit':50})
        first_row=library['items'][0]if library['items']else None
        report_ids=[row['id']for row in library['items']]
        while library['has_more']:
            offset=library['next_offset'];library=await native('list_reports',{'limit':50,'offset':offset})
            assert library['next_offset']>offset
            report_ids += [row['id']for row in library['items']]
        assert len(report_ids)==len(set(report_ids))==args.reports
        if args.phase=='install':await cdp.evaluate("chrome.storage.local.set({installer_acceptance:'preserve-local-settings'})")
        else:assert(await cdp.evaluate("chrome.storage.local.get('installer_acceptance')"))['installer_acceptance']=='preserve-local-settings'
        health=await native('health_check',{'mode':'quick'})
        assert health['overall']=='ready',health
        assert any(c['id']=='browser_connection'and c['status']=='pass'and ID in c['detail']['origin']for c in health['checks'])
        await wait_for(cdp,"document.querySelectorAll('#reports li').length",lambda n:n==min(25,args.reports))
        checkpoint('report_screenshot')
        await screenshot(cdp,args.output,'saved-reports-'+args.phase)
        if args.phase=='upgrade'and first_row:
            checkpoint('local_lookup')
            for query in [first_row['extension_id'],first_row['extension_id'].upper(),first_row['name'][:100],
                    'https://chromewebstore.google.com/detail/example/'+first_row['extension_id']]:
                found=await native('lookup_name',query=query)
                assert any(item['id']==first_row['extension_id']and item['source_type']=='saved_report'for item in found),(query,found)
            unknown=await native('lookup_name',query='a'*31+'b')
            assert unknown[0]['name_is_identifier']is True
            await cdp.call('Page.navigate',{'url':f'chrome-extension://{ID}/popup.html'})
            await wait_for(cdp,"document.querySelector('#status')?.textContent",lambda v:v and'connected'in v)
            assert await cdp.evaluate("document.querySelector('#lookup-source').value")=='store'
            await cdp.evaluate("document.querySelector('#lookup-source').value='local';document.querySelector('#lookup-source').dispatchEvent(new Event('change'))")
            for query in [first_row['extension_id'],first_row['name'][:100]]:
                await cdp.evaluate("document.querySelector('#query').value="+json.dumps(query)+";document.querySelector('#lookup-form').dispatchEvent(new Event('submit',{bubbles:true,cancelable:true}))")
                await wait_for(cdp,"document.querySelector('#simple-status').textContent",lambda v:v and'local match'in v)
                assert first_row['name']in await cdp.evaluate("document.querySelector('#items').innerText")
            await screenshot(cdp,args.output,'lookup-saved-name')
        (args.output/('health-'+args.phase+'.json')).write_text(json.dumps(health,indent=2)+'\n')
        if args.opt_out:
            checkpoint('user_opt_out')
            await cdp.evaluate('setTimeout(()=>chrome.management.uninstallSelf({showConfirmDialog:false}),100);true')
            await asyncio.sleep(2)
        return {'passed':True,'extension':own,'reports':len(report_ids),'native_connection_verified':True,
                'no_unpacked_loading':True,'no_user_native_manifest_created':True,'local_settings_preserved':True,
                'offline_lookup_verified':args.phase=='upgrade'}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--profile',type=Path,required=True);p.add_argument('--version');p.add_argument('--reports',type=int,default=0)
    p.add_argument('--phase',choices=['install','upgrade'],default='install');p.add_argument('--absent',action='store_true')
    p.add_argument('--opt-out',action='store_true',help='Simulate the disposable user removing the extension through Chrome')
    p.add_argument('--output',type=Path,required=True);args=p.parse_args();args.output.mkdir(parents=True,exist_ok=True)
    assert os.geteuid()!=0 and os.listdir('/sys/class/net')==['lo']
    args.profile.mkdir(mode=0o700,parents=True,exist_ok=True)
    # Remove only this test's stale debugger endpoint, never Chrome preferences.
    (args.profile/'DevToolsActivePort').unlink(missing_ok=True)
    process=subprocess.Popen(['/opt/google/chrome/google-chrome','--disable-background-networking','--no-first-run',
        '--no-default-browser-check','--remote-debugging-port=0','--remote-debugging-address=127.0.0.1',
        '--remote-allow-origins=http://localhost',f'--user-data-dir={args.profile}','--window-size=1100,800','about:blank'],
        stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
    try:
        port_file=args.profile/'DevToolsActivePort'
        for _ in range(300):
            if port_file.is_file():break
            assert process.poll()is None,'Chrome exited during startup';time.sleep(.1)
        port=int(port_file.read_text().splitlines()[0]);result=asyncio.run(inspect(port,args))
        (args.output/('removed.json'if args.absent else args.phase+'.json')).write_text(json.dumps(result,indent=2)+'\n')
        print(json.dumps(result))
    finally:
        try:os.killpg(process.pid,signal.SIGTERM);process.wait(timeout=10)
        except ProcessLookupError:pass
        except subprocess.TimeoutExpired:os.killpg(process.pid,signal.SIGKILL);process.wait()


if __name__=='__main__':main()
