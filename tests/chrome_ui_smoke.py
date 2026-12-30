"""Run the extension UI against a disposable Chrome profile.

Requires Google Chrome, Python websockets, and a built target/debug/crx-local-host.
The default smoke performs no CRX acquisition. --live-crx tests one Web Store CRX.
"""

import asyncio
import argparse
import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import signal
import sqlite3
import struct
import subprocess
import tempfile
import time
import urllib.request
import urllib.parse
import uuid

import websockets


ROOT = Path(__file__).resolve().parents[1]
HOST = ROOT / "target/debug/crx-local-host"
EXTENSION = ROOT / "extension"
EXTENSION_ID = "lfjkjihnfdfmkjpedohcfncaplbkckch"
INSTALLED_PACKAGE = False
TARGET_ID = "mgijmajocgfcbeboacabfgobmjgjcoja"


def native_seed(home: str) -> tuple[str, str]:
    env = dict(os.environ, HOME=home)
    process = subprocess.Popen(
        [str(HOST)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, env=env,
    )

    def call(operation: str, data: dict):
        body = json.dumps({"request_id": "seed", "operation": operation, "data": data}).encode()
        process.stdin.write(struct.pack("=I", len(body)) + body)
        process.stdin.flush()
        size = struct.unpack("=I", process.stdout.read(4))[0]
        reply = json.loads(process.stdout.read(size))
        assert reply["ok"], reply
        return reply["result"]

    now = int(time.time() * 1000)
    item = {"id": TARGET_ID, "name": "Acquisition fixture"}
    for index in range(30):
        report = {
            "report_schema_version": 1, "kind": "acquisition_check",
            "item": {**item, "name": f"Acquisition fixture {index}"},
            "captured_at_ms": now + index,
            "completed_at_ms": now + index,
            "result": {"bytes": 123, "sha256": f"fixture-{index}"},
        }
        call("import_report", {"id": str(uuid.UUID(int=index + 1)), "report": report})

    static_id = str(uuid.UUID(int=1000))
    static_report = {
        "report_schema_version": 1, "kind": "static_analysis",
        "item": {"id": TARGET_ID, "name": "Static UI specimen", "version": "1.2.3"},
        "captured_at_ms": now + 100,
        "completed_at_ms": now + 101,
        "result": {
            "acquisition": {"bytes": 456, "sha256": "static-fixture"},
            "analysis": {
                "schema_version": 4, "name": "Static UI specimen", "extension_id": TARGET_ID,
                "version": "1.2.3", "manifest_version": 3,
                "analysis_started_at_ms": now + 100,
                "analysis_completed_at_ms": now + 101,
                "signature_verified": True, "webstore_proof_verified": True,
                "analyzer_version": "smoke", "file_count": 0, "files": [],
                "urls": [{"url": "https://static.example.test/api", "domain": "static.example.test",
                          "interaction": "fetch call argument", "method": "POST",
                          "request_detail": "JSON body field: sample", "confidence": "high",
                          "evidence": {"file": "worker.js", "line": 7, "column": 3}}],
                "permissions": [], "manifest_details": [{"category": "Required API permission", "value": "storage",
                          "evidence": {"file": "manifest.json", "line": 2, "column": 3}}],
                "site_scopes": [], "api_uses": [], "entry_points": [],
                "network_rules": [], "components": [], "limitations": [],
                "libraries": [{"name": "Mustache", "version": "2.3.0", "license": "MIT",
                               "confidence": "high", "evidence": {"file": "lib.js", "line": 1, "column": 1}}],
            },
        },
    }
    call("import_report", {"id": static_id, "report": static_report})

    history_id = str(uuid.UUID(int=1999))
    call("start_batch", {"id": history_id, "items": [{"id": TARGET_ID, "name": "Earlier batch"}]})
    batch_id = str(uuid.UUID(int=2000))
    batch_items = [{"id": TARGET_ID, "name": f"Batch fixture {index}"} for index in range(25)]
    call("start_batch", {"id": batch_id, "items": batch_items})
    process.stdin.close()
    assert process.wait(timeout=5) == 0, process.stderr.read().decode()

    database = Path(home) / ".local/share/crx-local-analyzer/reports.sqlite3"
    with sqlite3.connect(database) as connection:
        connection.execute(
            "UPDATE job_items SET state='failed', error='fixture failure '||item_index WHERE job_id=?",
            (batch_id,),
        )
    return static_id, history_id


class CDP:
    def __init__(self, websocket):
        self.websocket = websocket
        self.request_id = 0

    async def call(self, method: str, params: dict | None = None):
        self.request_id += 1
        request_id = self.request_id
        await self.websocket.send(json.dumps({"id": request_id, "method": method, "params": params or {}}))
        while True:
            reply = json.loads(await self.websocket.recv())
            if reply.get("id") == request_id:
                assert "error" not in reply, reply
                return reply["result"]

    async def evaluate(self, expression: str):
        result = await self.call("Runtime.evaluate", {
            "expression": expression, "returnByValue": True, "awaitPromise": True,
        })
        assert "exceptionDetails" not in result, result
        return result["result"].get("value")


async def wait_for(cdp: CDP, expression: str, expected, *, attempts: int = 100):
    last = None
    for _ in range(attempts):
        last = await cdp.evaluate(expression)
        if expected(last):
            return last
        await asyncio.sleep(0.1)
    body = await cdp.evaluate("document.body?.innerText")
    raise AssertionError(f"Timed out waiting for {expression!r}; last={last!r}; body={body[:3500]!r}")


async def screenshot(cdp: CDP, directory: Path | None, name: str):
    if directory is None:
        return
    directory.mkdir(parents=True, exist_ok=True)
    await cdp.call("Page.bringToFront")
    # Long reports can stall Chrome's full-page compositor. Capture the visible
    # layout and put a deadline on this optional artifact step.
    shot = await asyncio.wait_for(cdp.call("Page.captureScreenshot", {
        "format": "png", "captureBeyondViewport": False,
    }), timeout=15)
    (directory / f"{name}.png").write_bytes(base64.b64decode(shot["data"]))


async def run_ui(port: int, static_id: str, history_id: str, catalog_path: Path,
                 catalog_lookup_name: str, live_crx: bool, screenshots: Path | None,
                 sample_report: dict | None, live_dynamic: bool = False,
                 dynamic_output: Path | None = None):
    version = json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version"))
    async with websockets.connect(version["webSocketDebuggerUrl"], origin="http://localhost", max_size=16 * 1024 * 1024) as socket:
        browser = CDP(socket)
        if INSTALLED_PACKAGE:
            for _ in range(600):
                targets=await browser.call('Target.getTargets')
                if any(t['url'].startswith(f'chrome-extension://{EXTENSION_ID}/')for t in targets['targetInfos']):break
                await asyncio.sleep(.1)
            else:raise AssertionError('Chrome did not discover the extension from the installed package')
        else:
            loaded = await browser.call("Extensions.loadUnpacked", {"path": str(EXTENSION)})
            assert loaded["id"] == EXTENSION_ID, loaded
        target = await browser.call("Target.createTarget", {
            "url": f"chrome-extension://{EXTENSION_ID}/reports.html",
        })

    target_id = target["targetId"]
    page = None
    for _ in range(100):
        pages = json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list"))
        page = next((entry for entry in pages if entry.get("id") == target_id), None)
        if page:
            break
        await asyncio.sleep(0.1)
    assert page, "Extension report page target was not created"

    async with websockets.connect(page["webSocketDebuggerUrl"], origin="http://localhost", max_size=16 * 1024 * 1024) as socket:
        cdp = CDP(socket)
        await cdp.call("Emulation.setEmulatedMedia", {"features":[{"name":"prefers-reduced-motion","value":"reduce"}]})
        await wait_for(cdp, "document.querySelectorAll('#reports li').length", lambda value: value == 25)
        await screenshot(cdp, screenshots, "saved-reports")
        assert await cdp.evaluate("document.querySelector('#more').hidden") is False
        await wait_for(cdp, "document.querySelector('#batch-status').textContent", lambda value: "25 failed" in value)
        await wait_for(cdp, "document.querySelectorAll('#batches li').length", lambda value: value == 2)
        history_url = await cdp.evaluate(f"document.querySelector('#batches a[href*=\"{history_id}\"]')?.href")
        assert history_url and "run=1" not in history_url
        assert await cdp.evaluate("document.querySelectorAll('#failures li').length") == 20
        await cdp.evaluate("document.querySelector('#more-failures').click()")
        await wait_for(cdp, "document.querySelectorAll('#failures li').length", lambda value: value == 25)

        await cdp.call("Page.navigate", {"url": history_url})
        await wait_for(cdp, "document.querySelector('#batch-status')?.textContent", lambda value: value and "1 remaining" in value)
        assert await cdp.evaluate("document.querySelector('#resume').hidden") is False
        await cdp.call("Page.navigate", {"url": f"chrome-extension://{EXTENSION_ID}/reports.html"})
        await wait_for(cdp, "document.querySelectorAll('#reports li').length", lambda value: value == 25)

        await cdp.evaluate("document.querySelector('#more').click()")
        await wait_for(cdp, "document.querySelectorAll('#reports li').length", lambda value: value == 31)
        await cdp.evaluate("document.querySelector('#search').value='static.example.test'; document.querySelector('#search').dispatchEvent(new Event('input',{bubbles:true}))")
        await wait_for(cdp, "document.querySelectorAll('#reports li').length", lambda value: value == 1)
        assert "Static UI specimen" in await cdp.evaluate("document.querySelector('#reports').innerText")

        await cdp.call("Page.navigate", {"url": f"chrome-extension://{EXTENSION_ID}/report.html?id={static_id}"})
        await wait_for(cdp, "document.querySelector('#report')?.innerText", lambda value: value and "Static UI specimen" in value)
        await screenshot(cdp, screenshots, "report-overview")
        if screenshots is not None:
            await cdp.call("Emulation.setDeviceMetricsOverride", {
                "width": 390, "height": 844, "deviceScaleFactor": 1, "mobile": False,
            })
            await screenshot(cdp, screenshots, "report-narrow")
            await cdp.call("Emulation.clearDeviceMetricsOverride")
        assert await cdp.evaluate("document.querySelectorAll('#report details:not([open])').length") > 0
        assert await cdp.evaluate("document.querySelectorAll('#report .evidence-table').length") == 0
        assert await cdp.evaluate("document.querySelectorAll('.report-section-nav a').length") >= 7
        await cdp.evaluate("document.querySelector('.report-section-nav a[href=\"#report-urls\"]').click()")
        await wait_for(cdp, "document.querySelector('#url-search') !== null", lambda value: value is True)
        assert await cdp.evaluate("document.querySelectorAll('#report-urls .url-evidence-table th').length") == 3
        assert "/api" in await cdp.evaluate("document.querySelector('#report-urls .evidence-cell-tertiary').textContent")
        assert await cdp.evaluate("document.querySelector('#url-kind').value") == "all"
        await cdp.evaluate("document.querySelector('#url-search').value='missing'; document.querySelector('#url-search').dispatchEvent(new Event('input',{bubbles:true}))")
        assert await cdp.evaluate("document.querySelector('#report-urls .filter-count').textContent") == "0 of 1"
        await cdp.evaluate("document.querySelector('#url-search').value='POST'; document.querySelector('#url-search').dispatchEvent(new Event('input',{bubbles:true}))")
        assert await cdp.evaluate("document.querySelector('#report-urls .filter-count').textContent") == "1 of 1"
        await cdp.call("Emulation.setDeviceMetricsOverride", {
            "width": 390, "height": 844, "deviceScaleFactor": 1, "mobile": False,
        })
        assert await cdp.evaluate("document.documentElement.scrollWidth <= window.innerWidth") is True
        await screenshot(cdp, screenshots, "report-narrow-evidence")
        await cdp.call("Emulation.clearDeviceMetricsOverride")
        await cdp.evaluate("document.querySelector('#toggle-evidence').click()")
        assert await cdp.evaluate("[...document.querySelectorAll('#report details')].every(x => x.open)") is True
        detail = await wait_for(cdp, "document.querySelector('#report').textContent",
                                lambda value: value and "Mustache" in value and "static.example.test" in value)
        assert "POST" in detail, detail

        await cdp.call("Page.navigate", {"url": f"chrome-extension://{EXTENSION_ID}/options.html"})
        await wait_for(cdp, "document.querySelector('#preferences-status')?.textContent", lambda value: value and "stored locally" in value)
        await wait_for(cdp, "document.querySelector('#health-features')?.childElementCount", lambda value: value == 5)
        assert await cdp.evaluate("document.querySelector('#health-checks').textContent.includes('browser connection')")
        assert await cdp.evaluate("document.querySelector('#health-export').disabled") is False
        if '/releases/' in str(HOST):
            health = await cdp.evaluate("chrome.storage.local.get('last_health_check').then(x=>x.last_health_check.result)")
            assert health['overall'] == 'ready', health
            await cdp.evaluate("document.querySelector('#health-deep').click()")
            await wait_for(cdp, "chrome.storage.local.get('last_health_check').then(x=>x.last_health_check.state)",lambda value:value=='running')
            await cdp.call("Page.navigate", {"url":f"chrome-extension://{EXTENSION_ID}/reports.html"})
            await wait_for(cdp, "chrome.storage.local.get('last_health_check').then(x=>x.last_health_check.state)",lambda value:value=='complete',attempts=900)
            health = await cdp.evaluate("chrome.storage.local.get('last_health_check').then(x=>x.last_health_check.result)")
            assert health['mode']=='deep' and health['overall']=='ready',health
            assert health['features']['offline_chrome']=='ready'
            if screenshots:
                screenshots.mkdir(parents=True,exist_ok=True)
                (screenshots/'installed-health.json').write_text(json.dumps(health,indent=2)+'\n')
            await cdp.call("Page.navigate", {"url":f"chrome-extension://{EXTENSION_ID}/options.html"})
            await wait_for(cdp,"document.querySelector('#health-state').textContent",lambda value:value=='ready')
            await screenshot(cdp,screenshots,"system-health")
        await screenshot(cdp, screenshots, "options")
        await cdp.evaluate("document.querySelector('#report-view').value='technical'; document.querySelector('#report-view').dispatchEvent(new Event('change'))")
        await cdp.evaluate("document.querySelector('#date-format').value='utc'; document.querySelector('#date-format').dispatchEvent(new Event('change'))")
        await wait_for(cdp, "chrome.storage.local.get('ui_preferences').then(x => x.ui_preferences)",
                       lambda value: value and value.get("reportView") == "technical" and value.get("dateFormat") == "utc")
        await cdp.call("Page.navigate", {"url": f"chrome-extension://{EXTENSION_ID}/report.html?id={static_id}"})
        await wait_for(cdp, "document.querySelector('#report')?.innerText", lambda value: value and "Static UI specimen" in value)
        assert await cdp.evaluate("[...document.querySelectorAll('#report details')].every(x => x.open)") is True
        assert await cdp.evaluate("document.querySelectorAll('#report .evidence-table').length") > 0
        assert "Z" in await cdp.evaluate("document.querySelector('#report .facts-grid').textContent")

        await cdp.call("Page.navigate", {"url": f"chrome-extension://{EXTENSION_ID}/options.html"})
        await wait_for(cdp, "document.querySelector('#preferences-status')?.textContent", lambda value: value and "stored locally" in value)
        legacy_id = str(uuid.UUID(int=3000))
        legacy = {
            "kind": "acquisition_check", "item": {"id": TARGET_ID, "name": "Legacy import fixture"},
            "captured_at": "2024-01-01T00:00:00.000Z", "completed_at": "2024-01-01T00:00:01.000Z",
            "result": {"bytes": 77, "sha256": "legacy-fixture"},
        }
        payload = json.dumps({legacy_id: legacy})
        assert await cdp.evaluate(f"chrome.storage.local.set({payload}).then(()=>true)") is True
        await cdp.evaluate("document.querySelector('#import').click()")
        await wait_for(cdp, "document.querySelector('#data-status').textContent", lambda value: "Imported 1 older reports" in value)
        assert await cdp.evaluate(f"chrome.storage.local.get({json.dumps(legacy_id)}).then(x => Object.keys(x).length)") == 0
        await cdp.call("Page.navigate", {"url": f"chrome-extension://{EXTENSION_ID}/reports.html"})
        await wait_for(cdp, "document.querySelectorAll('#reports li').length", lambda value: value == 25)
        await cdp.evaluate("document.querySelector('#search').value='Legacy import'; document.querySelector('#search').dispatchEvent(new Event('input',{bubbles:true}))")
        await wait_for(cdp, "document.querySelector('#reports').innerText", lambda value: "Legacy import fixture" in value)

        await cdp.call("Page.navigate", {"url": f"chrome-extension://{EXTENSION_ID}/options.html"})
        await wait_for(cdp, "document.querySelector('#preferences-status')?.textContent", lambda value: value and "stored locally" in value)
        await cdp.evaluate("window.confirm=()=>true; document.querySelector('#keep').value='2'; document.querySelector('#prune').click()")
        await wait_for(cdp, "document.querySelector('#data-status').textContent", lambda value: "Deleted 30 older reports" in value)
        await cdp.call("Page.navigate", {"url": f"chrome-extension://{EXTENSION_ID}/reports.html"})
        await wait_for(cdp, "document.querySelectorAll('#reports li').length", lambda value: value == 2)
        assert await cdp.evaluate("document.querySelectorAll('#reports li').length") == 2

        await cdp.call("Page.navigate", {"url": f"chrome-extension://{EXTENSION_ID}/popup.html"})
        await wait_for(cdp, "document.querySelector('#status')?.textContent", lambda value: value and "Local host " in value and " connected" in value)
        await cdp.evaluate("document.querySelector('[data-popup-view=standard]').click()")
        assert await cdp.evaluate("document.body.dataset.popupMode") == "standard"
        assert await cdp.evaluate("getComputedStyle(document.querySelector('#batch')).display") == "none"
        assert await cdp.evaluate("getComputedStyle(document.querySelector('#simple-status')).display") != "none"
        await cdp.call("Emulation.setDeviceMetricsOverride", {"width":420,"height":900,"deviceScaleFactor":1,"mobile":False})
        await wait_for(cdp,"document.querySelector('#keep-archive')?.disabled",lambda disabled: disabled is False)
        assert await cdp.evaluate("document.querySelector('#keep-archive').checked") is False
        assert await cdp.evaluate("getComputedStyle(document.querySelector('.archive-choice')).display") != "none"
        await cdp.evaluate("document.querySelector('#keep-archive').click()")
        assert await cdp.evaluate("document.querySelector('#keep-archive').checked") is True
        await screenshot(cdp, screenshots, "popup-standard")
        await cdp.evaluate("document.querySelector('[data-popup-view=advanced]').click()")
        assert await cdp.evaluate("getComputedStyle(document.querySelector('#batch')).display") != "none"
        await screenshot(cdp, screenshots, "popup-advanced")
        await cdp.call("Emulation.clearDeviceMetricsOverride")
        if INSTALLED_PACKAGE:
            assert await cdp.evaluate("document.querySelector('#lookup-source').value")=='store'
            # Exercise Store-only dispatch with an explicit fixture. The VM has
            # no NIC; production Store parsing is checked separately against Google.
            await cdp.evaluate("window.realHostMessage=window.hostMessage;window.storeLookupCalls=[];window.hostMessage=(op,fields)=>{window.storeLookupCalls.push(op);if(op==='search_store')return window.storeFixtureFail?Promise.reject(new Error('Store fixture unavailable')):Promise.resolve([{id:'mgijmajocgfcbeboacabfgobmjgjcoja',name:'Store metadata fixture',source_type:'chrome_web_store'}]);return window.realHostMessage(op,fields);}")
            await cdp.evaluate("document.querySelector('#query').value='store_fixture_query';document.querySelector('#lookup-form').dispatchEvent(new Event('submit',{bubbles:true,cancelable:true}))")
            await wait_for(cdp,"document.querySelector('#items').innerText",lambda v:v and'Store metadata fixture'in v)
            assert await cdp.evaluate("window.storeLookupCalls")==['search_store']
            await cdp.evaluate("window.storeFixtureFail=true;document.querySelector('#lookup-form').dispatchEvent(new Event('submit',{bubbles:true,cancelable:true}))")
            await wait_for(cdp,"document.querySelector('#simple-status').textContent",lambda v:v=='Store fixture unavailable')
            assert await cdp.evaluate("window.storeLookupCalls")==['search_store','search_store']
            assert 'Store metadata fixture'not in await cdp.evaluate("document.querySelector('#items').innerText")
            await cdp.evaluate("window.hostMessage=window.realHostMessage")
        await cdp.evaluate("document.querySelector('#lookup-source').value='local';document.querySelector('#lookup-source').dispatchEvent(new Event('change'))")
        await cdp.evaluate("document.querySelector('#query').value='dictionary'; document.querySelector('#lookup-form').dispatchEvent(new Event('submit',{bubbles:true,cancelable:true}))")
        await wait_for(cdp, "document.querySelector('#items')?.innerText", lambda value: value and "Google Dictionary" in value)
        if INSTALLED_PACKAGE:
            for query in [TARGET_ID,TARGET_ID.upper(),f'https://chromewebstore.google.com/detail/dictionary/{TARGET_ID}']:
                await cdp.evaluate("document.querySelector('#query').value="+json.dumps(query)+"; document.querySelector('#lookup-form').dispatchEvent(new Event('submit',{bubbles:true,cancelable:true}))")
                await wait_for(cdp,"document.querySelector('#simple-status').textContent",lambda value:value and 'local match'in value)
                assert await cdp.evaluate("document.querySelectorAll('#items li').length")==1
            unknown='a'*31+'b'
            await cdp.evaluate("document.querySelector('#query').value="+json.dumps(unknown)+"; document.querySelector('#lookup-form').dispatchEvent(new Event('submit',{bubbles:true,cancelable:true}))")
            await wait_for(cdp,"document.querySelector('#items').innerText",lambda value:value and 'ID supplied' in value)
            await cdp.evaluate("document.querySelector('#query').value='unrecorded_name_fixture_731';document.querySelector('#lookup-form').dispatchEvent(new Event('submit',{bubbles:true,cancelable:true}))")
            await wait_for(cdp,"document.querySelector('#simple-status').textContent",lambda value:value and 'No local matches' in value)
            await cdp.evaluate("document.querySelector('#query').value='dictionary';document.querySelector('#lookup-form').dispatchEvent(new Event('submit',{bubbles:true,cancelable:true}))")
            await wait_for(cdp,"document.querySelector('#items').innerText",lambda value:value and 'Google Dictionary' in value)
            await screenshot(cdp,screenshots,'offline-lookup')
        if live_crx:
            await cdp.evaluate("document.querySelector('#items button').click()")
            await wait_for(cdp, "document.querySelector('#status').textContent", lambda value: value and ("Static analysis complete" in value or "failed" in value), attempts=900)
            status = await cdp.evaluate("document.querySelector('#status').textContent")
            assert status == "Static analysis complete.", status
            report_page = None
            for _ in range(100):
                pages = json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list"))
                report_page = next((entry for entry in pages if entry.get("url", "").startswith(f"chrome-extension://{EXTENSION_ID}/report.html?id=")), None)
                if report_page:
                    break
                await asyncio.sleep(0.1)
            assert report_page, "The service worker did not open a report tab"
            async with websockets.connect(report_page["webSocketDebuggerUrl"], origin="http://localhost", max_size=16 * 1024 * 1024) as report_socket:
                report_cdp = CDP(report_socket)
                content = await wait_for(report_cdp, "document.querySelector('#report')?.textContent", lambda value: value and "Google Dictionary" in value)
                assert "Signed extension ID" in content and TARGET_ID in content

        if live_dynamic:
            await wait_for(cdp, "document.querySelector('#items .dynamic-action')?.disabled", lambda value: value is False)
            before = {item["id"] for item in json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list"))}
            await cdp.evaluate("document.querySelector('#items .dynamic-action').click()")
            # Leave the popup while work runs. The MV3 native port must keep the
            # action alive and open its completed report independently.
            await cdp.call("Page.navigate", {"url": f"chrome-extension://{EXTENSION_ID}/reports.html"})
            report_page = None
            for _ in range(1400):
                pages = json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list"))
                report_page = next((entry for entry in pages if entry["id"] not in before
                    and entry.get("url", "").startswith(f"chrome-extension://{EXTENSION_ID}/report.html?id=")), None)
                if report_page: break
                await asyncio.sleep(0.1)
            assert report_page, "Dynamic action did not open a completed report"
            async with websockets.connect(report_page["webSocketDebuggerUrl"], origin="http://localhost", max_size=16 * 1024 * 1024) as report_socket:
                report_cdp = CDP(report_socket)
                await wait_for(report_cdp, "document.querySelector('#report')?.textContent", lambda value: value and "Dynamic analysis" in value)
                report = await report_cdp.evaluate("hostMessage('get_report',{data:{id:new URLSearchParams(location.search).get('id')}})")
                assert report["kind"] == "dynamic_analysis"
                assert report["result"]["chrome_probe"]["temporary_crx_retained"] is False
                assert report["result"]["chrome_probe"]["network_interfaces"] == ["lo"]
                assessment = report["result"]["security_assessment"]
                assert assessment["model_version"] == "suspicion-v1" and 0 <= assessment["score"] <= 100
                review = report["result"]["runtime_error_review"]
                assert review["mode"] == "automatic" and review["model_version"] == "runtime-attribution-v1"
                assert all(request["target_id"] for request in report["result"]["chrome_probe"]["requests"])
                fetch_errors = [finding for finding in review["findings"] if "Failed to fetch" in finding["title"]]
                assert all(finding["classification"] == "offline network dependency" for finding in fetch_errors)
                await report_cdp.evaluate("document.querySelector('#score-method').open=true; document.querySelector('#report-real-chrome').open=true")
                await wait_for(report_cdp, "document.querySelector('#score-method')?.textContent", lambda value: value and "Higher scores mean more security concerns" in value)
                await wait_for(report_cdp, "document.querySelector('#runtime-error-review')?.textContent", lambda value: value and "Automatic · runtime-attribution-v1" in value)
                assert await report_cdp.evaluate("document.querySelector('#report-real-chrome').textContent.includes('Actions exercised')")
                await screenshot(report_cdp, screenshots, "dynamic-report")
                if dynamic_output:
                    dynamic_output.parent.mkdir(parents=True, exist_ok=True)
                    dynamic_output.write_text(json.dumps(report, indent=2) + "\n")
                source_url = await report_cdp.evaluate("document.querySelector('.source-link').href")
                await report_cdp.call("Page.navigate", {"url":source_url})
                await wait_for(report_cdp,"document.querySelector('#source-status')?.textContent",lambda value:value and "archive files available" in value,attempts=600)
                await report_cdp.evaluate("[...document.querySelectorAll('.source-file')].find(item=>item.textContent==='manifest.json').click()")
                await wait_for(report_cdp,"document.querySelector('#file-sha256')?.textContent",lambda value:value and len(value)==64,attempts=600)
                assert await report_cdp.evaluate("document.querySelectorAll('#source-code .tok-json-key').length > 0")
                assert await report_cdp.evaluate("document.querySelector('#file-sha512').textContent.length") == 128
            await cdp.call("Page.navigate", {"url": f"chrome-extension://{EXTENSION_ID}/reports.html"})
            await wait_for(cdp, "document.querySelectorAll('#reports li').length", lambda value: value and value > 0)
            await cdp.evaluate("document.querySelector('#kind').value='dynamic_analysis'; document.querySelector('#kind').dispatchEvent(new Event('change'))")
            await wait_for(cdp, "document.querySelector('#reports').innerText", lambda value: value and "Dynamic analysis" in value)
            assert f"{assessment['score']}/100" in await cdp.evaluate("document.querySelector('#reports').innerText")
            await cdp.evaluate("document.querySelector('#search').value='suspicion-v1'; document.querySelector('#search').dispatchEvent(new Event('input',{bubbles:true}))")
            await wait_for(cdp, "document.querySelectorAll('#reports li').length", lambda value: value == 1)
            await cdp.evaluate("document.querySelector('#search').value='offline chrome'; document.querySelector('#search').dispatchEvent(new Event('input',{bubbles:true}))")
            await wait_for(cdp, "document.querySelectorAll('#reports li').length", lambda value: value == 1)
            external = next((item["url"] for item in report["result"]["chrome_probe"]["requests"]
                            if item["url"].startswith("https://")), None)
            if external:
                query = urllib.parse.urlparse(external).hostname
                await cdp.evaluate(f"document.querySelector('#search').value={json.dumps(query)}; document.querySelector('#search').dispatchEvent(new Event('input',{{bubbles:true}}))")
                await wait_for(cdp, "document.querySelector('#reports').innerText", lambda value: "Google Dictionary" in value)
            await screenshot(cdp, screenshots, "dynamic-search")

        await cdp.call("Page.navigate", {"url": f"chrome-extension://{EXTENSION_ID}/options.html"})
        await wait_for(cdp, "document.querySelector('#preferences-status')?.textContent", lambda value: value and "stored locally" in value)
        file_input = await cdp.call("Runtime.evaluate", {
            "expression": "document.querySelector('#catalog-file')", "returnByValue": False,
        })
        await cdp.call("DOM.setFileInputFiles", {
            "files": [str(catalog_path)], "objectId": file_input["result"]["objectId"],
        })
        await cdp.evaluate("document.querySelector('#import-catalog').click()")
        await wait_for(cdp, "document.querySelector('#catalog-status').textContent", lambda value: "Imported 1000 ranked extensions" in value)

        await cdp.call("Page.navigate", {"url": f"chrome-extension://{EXTENSION_ID}/popup.html"})
        # The select exists before popup.js attaches its change listener. Wait
        # for initialization before selecting Local search after navigation.
        await wait_for(cdp, "document.querySelector('#status')?.textContent", lambda value: value and "Local host " in value and " connected" in value)
        await cdp.evaluate("document.querySelector('#lookup-source').value='local';document.querySelector('#lookup-source').dispatchEvent(new Event('change'))")
        assert await cdp.evaluate("document.querySelector('#local-lookup-tools').hidden") is False
        await wait_for(cdp, "document.querySelector('#catalog-status')?.textContent", lambda value: value and "1000 extensions" in value)
        assert await cdp.evaluate("document.querySelector('#catalog-batch').disabled") is False
        await cdp.evaluate(f"document.querySelector('#query').value={json.dumps(catalog_lookup_name)}; document.querySelector('#lookup-form').dispatchEvent(new Event('submit',{{bubbles:true,cancelable:true}}))")
        await wait_for(cdp, "document.querySelector('#items')?.innerText", lambda value: value and catalog_lookup_name in value)
        catalog_batch_id = str(uuid.UUID(int=4000))
        batch = await cdp.evaluate(f"hostMessage('start_catalog_batch',{{data:{{id:{json.dumps(catalog_batch_id)}}}}})")
        assert batch["total"] == 1000 and batch["pending"] == 1000
        await cdp.call("Page.navigate", {"url": f"chrome-extension://{EXTENSION_ID}/reports.html?batch={catalog_batch_id}"})
        await wait_for(cdp, "document.querySelector('#batch-status')?.textContent", lambda value: value and "1000 remaining" in value)
        if sample_report is not None:
            sample_id = str(uuid.UUID(int=5000))
            payload = json.dumps({"id": sample_id, "report": sample_report}, ensure_ascii=False)
            await cdp.evaluate(f"hostMessage('import_report', {{data: {payload}}})")
            await cdp.evaluate("chrome.storage.local.set({ui_preferences:{reportView:'overview',dateFormat:'local'}})")
            await cdp.call("Page.navigate", {"url": f"chrome-extension://{EXTENSION_ID}/report.html?id={sample_id}"})
            name = sample_report["item"]["name"]
            def original_site(item):
                runtime=item.get('validation',{}).get('runtime_test',{})
                if runtime.get('original_site'):return runtime['original_site']
                ref=runtime.get('original_site_ref',{})
                matches=[site for site in sample_report['result'].get('chrome_probe',{}).get('security_validation',{}).get('original_sites',{}).get('checks',[])if site.get('check_key')==ref.get('check_key')and site.get('source_sha256')==ref.get('source_sha256')]
                return matches[0]if len(matches)==1 else{}
            await wait_for(cdp, "document.querySelector('#report')?.innerText", lambda value: value and name in value)
            await cdp.evaluate("document.fonts.ready")
            loaded_fonts = await cdp.evaluate('Promise.all([document.fonts.load(\'14px "Ubuntu Interface"\'),document.fonts.load(\'14px "Ubuntu Code"\')]).then(values=>values.map(items=>items.length))')
            assert loaded_fonts == [1,1], loaded_fonts
            assert await cdp.evaluate('document.fonts.check(\'14px "Ubuntu Interface"\') && document.fonts.check(\'14px "Ubuntu Code"\')') is True
            await cdp.call("Emulation.setDeviceMetricsOverride", {"width":1440,"height":1080,"deviceScaleFactor":1,"mobile":False})
            assert await cdp.evaluate("document.body.dataset.reportMode") == "standard"
            assert await cdp.evaluate("getComputedStyle(document.querySelector('.report-sidebar')).display") == "none"
            assert await cdp.evaluate("getComputedStyle(document.querySelector('.standard-report')).display") != "none"
            assert name in await cdp.evaluate("document.querySelector('.standard-report').innerText")
            if sample_report['result'].get('finding_validation',{}).get('caller_trust_unresolved'):
                assert 'could not determine who supplies the input' in await cdp.evaluate("document.querySelector('.standard-report').innerText")
            await screenshot(cdp, screenshots, "example-standard")
            await cdp.call("Emulation.setDeviceMetricsOverride", {"width":390,"height":844,"deviceScaleFactor":1,"mobile":False})
            assert await cdp.evaluate("document.documentElement.scrollWidth <= innerWidth") is True
            await screenshot(cdp, screenshots, "example-standard-narrow")
            await cdp.call("Emulation.setDeviceMetricsOverride", {"width":1440,"height":1080,"deviceScaleFactor":1,"mobile":False})
            await cdp.evaluate("document.querySelector('[data-report-view=advanced]').click()")
            assert await cdp.evaluate("document.body.dataset.reportMode") == "advanced"
            assert await cdp.evaluate("getComputedStyle(document.querySelector('.standard-report')).display") == "none"
            assert await cdp.evaluate("getComputedStyle(document.querySelector('.report-sidebar')).display") != "none"
            assert await cdp.evaluate("new URL(location.href).searchParams.get('id')") == sample_id
            assessment = sample_report["result"].get("security_assessment")
            if assessment and not assessment.get("available"):
                assert "Score unavailable" in await cdp.evaluate("document.querySelector('#security-assessment').textContent")
                assert await cdp.evaluate("document.querySelector('[role=meter]') === null")
            if assessment and assessment.get("available") and assessment.get("model_version") in ("validated-concerns-v2", "validated-concerns-v3", "evidence-concerns-v1", "extension-guidance-v1", "extension-guidance-v2", "extension-guidance-v3"):
                assert await cdp.evaluate("Number(document.querySelector('[role=meter]').getAttribute('aria-valuenow'))") == assessment["score"]
                await cdp.evaluate("document.querySelector('.score-category[data-category=transport]').click()")
                assert await cdp.evaluate("document.querySelector('.score-category[data-category=transport]').getAttribute('aria-pressed')") == "true"
                expected = [item for item in assessment["contributors"] if item["category"] == "transport"]
                assert await cdp.evaluate("document.querySelectorAll('.score-contributor').length") == min(len(expected), 4)
                if not expected:
                    assert await cdp.evaluate("document.querySelector('.score-empty').textContent") == "No points in this category."
                await cdp.evaluate("document.querySelector('.score-reset').click()")
                if len(assessment["contributors"]) > 4:
                    await cdp.evaluate("document.querySelector('.score-show-all').click()")
                    assert await cdp.evaluate("document.querySelectorAll('.score-contributor').length") == len(assessment["contributors"])
                    await cdp.evaluate("document.querySelector('.score-show-all').click()")
                await cdp.evaluate("document.querySelector('#score-method').open=true")
                await wait_for(cdp, "document.querySelector('#score-method table') !== null", lambda value: value is True)
                await cdp.evaluate("document.querySelector('#score-method').open=false")
                first = max(assessment["contributors"], key=lambda item: item["points"]) if assessment["contributors"] else None
                finding = next((item for item in sample_report["result"]["analysis"].get("security_findings", [])
                                if first and item["rule_id"] == first["rule_id"]), None)
                if finding:
                    await cdp.evaluate("document.querySelector('.score-contributor').open=true; document.querySelector('.score-contributor .score-source-jump').click()")
                    assert await cdp.evaluate("document.querySelector('#report-security').open") is True
                    assert await cdp.evaluate("document.querySelector('#report-security input[type=search]').value") == finding["title"]
                    await cdp.evaluate("const input=document.querySelector('#report-security input[type=search]'); input.value=''; input.dispatchEvent(new Event('input')); document.querySelector('#report-security').open=false")
                    await cdp.evaluate("document.querySelector('.score-contributor').open=false")
                elif first and assessment.get("model_version") in ("evidence-concerns-v1", "extension-guidance-v1", "extension-guidance-v2", "extension-guidance-v3"):
                    await cdp.evaluate("document.querySelector('.score-contributor').open=true; document.querySelector('.score-source-jump[data-validation-rule]').click()")
                    assert await cdp.evaluate("document.querySelector('#report-source-validation').open") is True
                    assert await cdp.evaluate("document.querySelectorAll('.validation-record[open]').length") > 0
                    assert first["rule_id"] == await cdp.evaluate("document.querySelector('.validation-record[open]').dataset.ruleId")
                    assert "Why it adds points:" in await cdp.evaluate("document.querySelector('.score-contributor').textContent")
                    assert await cdp.evaluate("document.querySelector('.validation-record[open] .check-status').textContent.includes('Completed') || document.querySelector('.validation-record[open] .check-status').textContent.includes('completed')")
                    await cdp.evaluate("document.querySelector('#report-source-validation').open=false;document.querySelector('.score-contributor').open=false")
                assert await cdp.evaluate("Number(document.querySelector('[role=meter]').getAttribute('aria-valuenow'))") == assessment["score"]
                if assessment.get('guidance'):
                    if assessment.get('input_review',{}).get('sink_inputs_checked'):
                        await cdp.evaluate("document.querySelector('#security-guidance').open=false;document.querySelector('.score-instrument a[href=\"#input-trace-ledger\"]').click()")
                        await wait_for(cdp,"document.querySelectorAll('#input-trace-ledger tbody tr').length",lambda n:n>0)
                        assert await cdp.evaluate("document.querySelector('#security-guidance').open && document.querySelector('#input-trace-ledger').open && location.hash === '#input-trace-ledger'") is True
                    await cdp.evaluate("document.querySelector('#security-guidance').open=true")
                    def has_match(c):
                        return any(isinstance(n,int)and not isinstance(n,bool)and n>0 for n in [c.get('checks',{}).get('matched',0),c.get('checks',{}).get('confirmed_findings',0),(c.get('local_scan')or{}).get('matched_paths',0)])
                    matched_topics=[c for c in assessment['guidance']['controls']if has_match(c)]
                    await wait_for(cdp,"document.querySelectorAll('.guidance-control').length",lambda n:n==len(matched_topics))
                    await cdp.evaluate("const provider=document.querySelector('#guidance-provider');provider.value='OWASP';provider.dispatchEvent(new Event('change'))")
                    owasp_topics=[c for c in matched_topics if c['provider']=='OWASP']
                    assert sorted(await cdp.evaluate("Array.from(document.querySelectorAll('.guidance-control')).map(c=>c.dataset.controlId)"))==sorted(c['id']for c in owasp_topics)
                    text=await cdp.evaluate("document.querySelector('#security-guidance').innerText")
                    assert 'No matching patterns' not in await cdp.evaluate("document.querySelector('.guidance-controls').innerText")
                    if not owasp_topics:assert 'No matching topics recorded' in text
                    if assessment['guidance']['model_version']=='extension-guidance-catalog-v2':assert 'Not implemented' not in text
                    if any(c.get('local_scan')for c in owasp_topics):
                        assert 'files scanned' in text and 'sink inputs' in text and 'input traces open' in text
                    if assessment.get('input_review',{}).get('sink_inputs_checked'):
                        await cdp.evaluate("document.querySelector('#input-trace-ledger').open=true")
                        await wait_for(cdp,"document.querySelectorAll('#input-trace-ledger tbody tr').length",lambda n:n>0)
                        assert await cdp.evaluate("document.querySelectorAll('#input-trace-ledger tbody tr').length")<=25
                        assert 'Input ownership' in await cdp.evaluate("document.querySelector('#input-trace-ledger').innerText")
                        if assessment['input_review']['incomplete_source_traces']>25:
                            await cdp.evaluate("Array.from(document.querySelectorAll('#input-trace-ledger button')).find(b=>b.textContent==='Next').click()")
                            assert 'page 2' in await cdp.evaluate("document.querySelector('#input-trace-ledger [aria-live]').textContent")
                        await cdp.evaluate("const state=document.querySelector('[aria-label=\"Input trace status\"]');state.value='complete';state.dispatchEvent(new Event('change'))")
                        if assessment['input_review']['completed_source_traces']:
                            assert 'Source trace completed' in await cdp.evaluate("document.querySelector('#input-trace-ledger tbody').innerText")
                        await screenshot(cdp,screenshots,'input-trace-ledger')
                        await cdp.evaluate("document.querySelector('#input-trace-ledger').open=false")
                    assert await cdp.evaluate("Array.from(document.querySelectorAll('.guidance-reference')).every(a=>a.protocol==='https:'&&a.rel.includes('noreferrer'))")
                    await cdp.evaluate("document.querySelector('#security-guidance').scrollIntoView({block:'start'})")
                    await screenshot(cdp,screenshots,"security-guidance")
                    await cdp.evaluate("document.querySelector('#security-guidance').open=false")
                    await cdp.evaluate("document.querySelector('.report-toolbar .refresh-score, .report-hero .refresh-score').click()")
                    await wait_for(cdp,"document.querySelector('.report-hero .score-refresh-status').dataset.reportId",lambda value:isinstance(value,str)and len(value)==36)
                    revision_id=await cdp.evaluate("document.querySelector('.report-hero .score-refresh-status').dataset.reportId")
                    revision=await cdp.evaluate(f"hostMessage('get_report',{{data:{{id:{json.dumps(revision_id)}}}}})")
                    assert revision['assessment_revision']['mode']=='saved_evidence_only'
                    assert revision['assessment_revision']['new_archive_download'] is False
                    assert revision['assessment_revision']['new_chrome_execution'] is False
                    assert revision['captured_at_ms']==sample_report['captured_at_ms']
                    assert revision['result']['chrome_probe']==sample_report['result']['chrome_probe']
                    original=await cdp.evaluate(f"hostMessage('get_report',{{data:{{id:{json.dumps(sample_id)}}}}})")
                    assert original==sample_report
            await cdp.evaluate("document.querySelector('.overview-tab[aria-controls=overview-panel-1]')?.click()")
            assert await cdp.evaluate("document.querySelectorAll('.overview-tab[aria-selected=true]').length") == 1
            await cdp.evaluate("document.querySelector('.overview-tab[aria-selected=true]').focus()")
            await cdp.call("Input.dispatchKeyEvent", {"type":"keyDown","key":"ArrowRight","windowsVirtualKeyCode":39})
            await cdp.call("Input.dispatchKeyEvent", {"type":"keyUp","key":"ArrowRight","windowsVirtualKeyCode":39})
            assert await cdp.evaluate("document.activeElement.getAttribute('aria-selected')") == "true"
            await cdp.evaluate("document.querySelector('.overview-tab').click(); document.querySelector('.report-section-nav a[href=\"#report-overview\"]').click()")
            if any(item.get("validation",{}).get("status") == "confirmed" for item in sample_report["result"]["analysis"].get("security_findings",[])):
                assert await cdp.evaluate("document.querySelectorAll('.security-preview .security-lead').length") > 0
                assert await cdp.evaluate("document.querySelector('.security-preview .security-priority')?.textContent")
                assert await cdp.evaluate("document.querySelector('.security-preview .security-evidence code')?.textContent")
            if sample_report["result"]["analysis"].get("permissions"):
                assert await cdp.evaluate("document.querySelectorAll('.permission-preview .security-lead').length") > 0
                assert await cdp.evaluate("document.querySelector('.permission-preview .security-evidence code')?.textContent")
            if sample_report["result"]["analysis"].get("urls"):
                assert await cdp.evaluate("document.querySelector('.host-preview .security-evidence code')?.textContent")
                if any(item.get("interaction") not in ("literal reference", "static rule redirect target")
                       for item in sample_report["result"]["analysis"]["urls"]):
                    assert await cdp.evaluate("document.querySelectorAll('.url-call-preview .url-call-card').length") > 0
                    assert await cdp.evaluate("document.querySelector('.url-call-preview .url-call-address')?.textContent")
                    assert await cdp.evaluate("document.querySelector('.url-call-preview').scrollWidth <= document.querySelector('.url-call-preview').clientWidth + 1")
            if sample_report["result"]["analysis"].get("icon"):
                assert await cdp.evaluate("document.querySelector('.report-hero .extension-icon')?.tagName") == "IMG"
                assert await cdp.evaluate("document.querySelector('.report-hero .extension-icon')?.naturalWidth > 0") is True
            await cdp.evaluate("document.querySelector('#report-metadata').open=true")
            if sample_report["item"].get("developer_name"):
                developer = sample_report["item"]["developer_name"]
                assert developer in await cdp.evaluate("document.querySelector('#report-metadata').textContent")
            await cdp.evaluate("document.querySelector('#report-metadata').open=false")
            assert await cdp.evaluate("document.documentElement.scrollWidth <= innerWidth + 1"), "Report content overflowed the page"
            await screenshot(cdp, screenshots, "example-overview")
            await cdp.call("Emulation.setDeviceMetricsOverride", {"width":390,"height":844,"deviceScaleFactor":1,"mobile":False})
            assert await cdp.evaluate("document.documentElement.scrollWidth <= innerWidth + 1"), "Narrow report overflowed the page"
            await screenshot(cdp, screenshots, "example-narrow")
            await cdp.call("Emulation.clearDeviceMetricsOverride")
            await cdp.evaluate("document.querySelector('#report-urls').open=true; document.querySelector('#report-permissions').open=true; document.querySelector('#report-software').open=true; document.querySelector('#report-source-validation').open=true; document.querySelector('#report-security').open=true")
            await wait_for(cdp, "document.querySelectorAll('#report .evidence-table').length", lambda value: value >= 3)
            confirmed = [item for item in sample_report['result']['analysis'].get('security_findings',[]) if item.get('validation',{}).get('status')=='confirmed']
            if not confirmed:
                assert await cdp.evaluate("document.querySelectorAll('#report-security .security-finding').length") == 0
            assert 'Not checked' not in await cdp.evaluate("document.querySelector('#report-security').textContent")
            if sample_report['result'].get('finding_validation'):
                assert 'Inputs checked' in await cdp.evaluate("document.querySelector('#security-assessment').textContent")
                assert str(sample_report['result']['finding_validation']['tested_checks']) in await cdp.evaluate("document.querySelector('#report-source-validation').textContent")
                validation=sample_report['result']['finding_validation']
                if validation.get('runtime_checks_executed'):
                    assert 'Browser checks completed' in await cdp.evaluate("document.querySelector('#security-assessment').textContent")
                    await cdp.evaluate("const card=[...document.querySelectorAll('.validation-record')].find(x=>x.textContent.includes('CSP'));if(card)card.open=true")
                    expected_records=sum(bool(o.get('validation',{}).get('runtime_test'))for o in sample_report['result']['analysis'].get('code_observations',[]))
                    assert await cdp.evaluate("document.querySelectorAll('.validation-proof:not(.original-function-proof)').length") == expected_records
                    if any('unsafe-eval' in json.dumps(o.get('validation',{}).get('runtime_test',{}))for o in sample_report['result']['analysis'].get('code_observations',[])):
                        assert 'unsafe-eval' in await cdp.evaluate("document.querySelector('#report-source-validation').textContent")
                if validation.get('original_functions_tested'):
                    expected_followups=sum(bool(item.get('validation',{}).get('followup')) for item in sample_report['result']['analysis'].get('code_observations',[]))
                    assert await cdp.evaluate("document.querySelectorAll('.original-path-result').length") == expected_followups
                    assert f"{validation['original_functions_tested']} functions tested with sample inputs in {validation['original_function_cases']} cases" in await cdp.evaluate("document.querySelector('.original-test-summary').textContent")
                    await cdp.evaluate("document.querySelector('.original-tests').open=true")
                    assert await cdp.evaluate("document.querySelector('.original-function-proof').textContent.includes('function_identity_verified')")
                    await cdp.evaluate("document.querySelector('.input-source-trace').open=true")
                    assert 'Source operation' in await cdp.evaluate("document.querySelector('.input-source-trace').textContent")
                if validation.get('caller_trust_questions'):
                    assert await cdp.evaluate("document.querySelectorAll('.caller-trust-result').length") == validation['caller_trust_questions']
                    assert f"{validation['caller_trust_unresolved']} unknown" in await cdp.evaluate("document.querySelector('.caller-trust-summary').textContent")
                    unclear_index = next((index for index, item in enumerate(sample_report['result']['analysis'].get('code_observations', []))
                        if item.get('validation', {}).get('test_status') == 'tested'
                        and item.get('validation', {}).get('caller_validation', {}).get('status') == 'unresolved'), None)
                    if unclear_index is not None:
                        await cdp.call("Emulation.setDeviceMetricsOverride", {"width":1440,"height":1080,"deviceScaleFactor":1,"mobile":False})
                        await cdp.evaluate(f"window.reviewedCheck=document.querySelectorAll('.validation-record')[{unclear_index}];reviewedCheck.open=true;reviewedCheck.scrollIntoView({{block:'start'}})")
                        assert await cdp.evaluate("reviewedCheck.querySelector('summary strong').textContent") == 'Result unclear'
                        assert 'Input source: Unknown' in await cdp.evaluate("reviewedCheck.innerText")
                        assert await cdp.evaluate("reviewedCheck.querySelector('.check-status').innerText.toLowerCase().includes('completed')")
                        assert not await cdp.evaluate("reviewedCheck.querySelector('.check-technical-notes').open")
                        assert await cdp.evaluate("reviewedCheck.getBoundingClientRect().top > document.querySelector('.page-header').getBoundingClientRect().bottom")
                        await screenshot(cdp, screenshots, 'example-check-result')
                        await cdp.call("Emulation.clearDeviceMetricsOverride")
                    await cdp.evaluate("document.querySelector('.caller-source-evidence').open=true;document.querySelector('.caller-probe-log').open=true")
                    assert 'Source callers and references' in await cdp.evaluate("document.querySelector('.caller-source-evidence').textContent")
                    assert 'Direct lexical caller' in await cdp.evaluate("document.querySelector('.caller-source-evidence').textContent") or 'open references' in await cdp.evaluate("document.querySelector('.caller-source-evidence').textContent")
                    assert 'Delivered on verified local origin' in await cdp.evaluate("document.querySelector('.caller-probe-log').textContent")
                if validation.get('caller_routes_traced'):
                    expected_routes=sum(bool(o.get('validation',{}).get('caller_trust',{}).get('routes'))for o in sample_report['result']['analysis'].get('code_observations',[]))
                    assert await cdp.evaluate("document.querySelectorAll('.caller-route-evidence').length") == expected_routes
                    assert f"{validation['caller_routes_traced']} sites with source callers traced" in await cdp.evaluate("document.querySelector('.caller-route-summary').textContent")
                    await cdp.evaluate("document.querySelectorAll('.caller-route-evidence').forEach(x=>x.open=true)")
                    assert 'Caller expression' in await cdp.evaluate("[...document.querySelectorAll('.caller-route-evidence')].map(x=>x.textContent).join(' ')")
                    if validation.get('caller_routes_observed'):
                        assert await cdp.evaluate("document.querySelectorAll('.caller-route-observations').length") == validation['caller_routes_observed']
                        await cdp.evaluate("document.querySelector('.caller-route-observations').open=true")
                        assert 'function_source_matched' in await cdp.evaluate("document.querySelector('.caller-route-observation-proof').textContent")
                    def restored_control(value):
                        if isinstance(value,dict):
                            if value.get('model_version')=='source-evidence-ref-v1':
                                import hashlib
                                stored=sample_report['result']['analysis']['source_evidence_pool'][value['sha256']]
                                if isinstance(stored,dict)and stored.get('model_version')=='source-evidence-gzip-v1':
                                    import gzip,base64
                                    raw=gzip.decompress(base64.b64decode(stored['data'],validate=True));assert len(raw)==stored['uncompressed_bytes']and len(raw)<=850000;stored=json.loads(raw)
                                encoded=json.dumps(stored,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
                                assert hashlib.sha256(encoded).hexdigest()==value['sha256']
                                return restored_control(stored)
                            return {k:restored_control(v)for k,v in value.items()}
                        if isinstance(value,list):return [restored_control(v)for v in value]
                        return value
                    controls=[restored_control(o['validation']['caller_trust']['routes']).get('input_control',{}) for o in sample_report['result']['analysis'].get('code_observations',[]) if o.get('validation',{}).get('caller_trust',{}).get('routes')]
                    if controls:
                        assert await cdp.evaluate("document.querySelectorAll('.input-control-evidence').length") == len(controls)
                        await cdp.evaluate("document.querySelectorAll('.input-control-evidence').forEach(x=>x.open=true)")
                        if any(c.get('sources')for c in controls):
                            assert 'Possible controller' in await cdp.evaluate("[...document.querySelectorAll('.input-control-evidence')].map(x=>x.textContent).join(' ')")
                        if any(c.get('truncated') for c in controls):
                            assert 'Traversal incomplete' in await cdp.evaluate("document.querySelector('#report-source-validation').textContent")
                        elif any(c.get('upstream_queries') for c in controls):
                            assert 'Traversal incomplete' not in await cdp.evaluate("document.querySelector('#report-source-validation').textContent")
                            assert 'Supported traversal finished' in await cdp.evaluate("document.querySelector('#report-source-validation').textContent")
                    if validation.get('caller_guards_tested'):
                        assert str(validation['caller_guards_tested']) in await cdp.evaluate("document.querySelector('.caller-guard-summary').textContent")
                        await cdp.evaluate("document.querySelectorAll('.caller-guard-evidence').forEach(x=>x.open=true)")
                        assert 'Condition not met' in await cdp.evaluate("document.querySelector('#report-source-validation').textContent")
                        assert await cdp.evaluate("[...document.querySelectorAll('.caller-guard-evidence')].filter(x=>x.querySelector('summary').textContent.includes('0 observations')).every(x=>x.textContent.includes('was not measured in Chrome')&&!x.textContent.includes('held a function'))")
                        measurements=[g for o in sample_report['result']['analysis'].get('code_observations',[])for g in original_site(o).get('guard_observations',[])if g.get('model_version')=='caller-guard-observation-v2']
                        if measurements:
                            assert 'Combined condition' in await cdp.evaluate("document.querySelector('#report-source-validation').textContent")
                            if any(g.get('lookup_kind')=='absent'for g in measurements):
                                assert 'Absent · prototype chain closed' in await cdp.evaluate("document.querySelector('#report-source-validation').textContent")
                            if any(g.get('clause_satisfied')for g in measurements):
                                assert 'Condition met' in await cdp.evaluate("document.querySelector('#report-source-validation').textContent")
                    entry_count=sum(len(o.get('validation',{}).get('caller_validation',{}).get('caller_entries',{}).get('observations',[]))for o in sample_report['result']['analysis'].get('code_observations',[]))
                    if entry_count:
                        await cdp.evaluate("document.querySelectorAll('.caller-entry-tests').forEach(x=>x.open=true)")
                        await wait_for(cdp,"[...document.querySelectorAll('.caller-entry-tests table')].filter(t=>t.querySelector('thead')?.textContent.includes('Original function')).reduce((n,t)=>n+t.querySelectorAll('tbody tr').length,0)",lambda value:value==entry_count)
                    selection_count=sum(len(original_site(o).get('selection_observations',[]))for o in sample_report['result']['analysis'].get('code_observations',[]))
                    if selection_count:
                        assert 'Selected path' in await cdp.evaluate("document.querySelector('#report-source-validation').textContent")
                        assert 'Native result' in await cdp.evaluate("document.querySelector('#report-source-validation').textContent")
                        expected_states=[(snapshot.get('property_chain')or[{'state':snapshot.get('selected',{})}])[-1]['state']for o in sample_report['result']['analysis'].get('code_observations',[])for snapshot in original_site(o).get('selection_observations',[])if not snapshot.get('callback_target',{} ) or not snapshot['callback_target'].get('matches_original_function')]
                        actual_states=await cdp.evaluate("[...document.querySelectorAll('.input-control-evidence table')].filter(t=>t.querySelector('thead')?.textContent.includes('Native result')).flatMap(t=>[...t.querySelectorAll('tbody tr')].map(row=>({value_type:row.cells[2].querySelector('.evidence-cell-primary')?.textContent,lookup_kind:row.cells[2].querySelector('.evidence-cell-secondary')?.textContent})))")
                        assert [(a['value_type'],a['lookup_kind'])for a in actual_states]==[(a['value_type'],a['lookup_kind'])for a in expected_states],actual_states
                    api_count=sum(len(control.get('api_inputs',[]))for control in controls)
                    if api_count:
                        await cdp.evaluate("document.querySelectorAll('.api-input-evidence').forEach(x=>x.open=true)")
                        await wait_for(cdp,"document.querySelectorAll('.api-input-card').length",lambda value:value==api_count)
                        assert 'Possible controller on this API path' in await cdp.evaluate("document.querySelector('#report-source-validation').textContent")
                        audit_count=sum(bool(api.get('reference_audit') or sample_report['result']['analysis'].get('reference_audits',{}).get(api.get('reference_audit_ref',{}).get('sha256')))for control in controls for api in control.get('api_inputs',[]))
                        if audit_count:
                            assert await cdp.evaluate("document.querySelectorAll('.api-reference-audit').length")==audit_count
                            await cdp.evaluate("document.querySelectorAll('.api-reference-audit').forEach(x=>x.open=true)")
                            source_audits=[api.get('reference_audit')or sample_report['result']['analysis'].get('reference_audits',{}).get(api.get('reference_audit_ref',{}).get('sha256'),{})for control in controls for api in control.get('api_inputs',[])]
                            if any(a.get('namespace_reads')for a in source_audits):
                                assert 'Namespace read' in await cdp.evaluate("document.querySelector('#report-source-validation').textContent")
                    owner_count=sum(len(o.get('validation',{}).get('caller_validation',{}).get('property_ownership',{}).get('observations',[]))for o in sample_report['result']['analysis'].get('code_observations',[]))
                    if owner_count:
                        await cdp.evaluate("document.querySelectorAll('.property-ownership-evidence').forEach(x=>x.open=true)")
                        await wait_for(cdp,"document.querySelectorAll('.property-ownership-evidence tbody tr').length",lambda count:count==owner_count)
                        assert 'Same object at the caller guard' in await cdp.evaluate("document.querySelector('#report-source-validation').textContent")
                    predicate_proofs=[p for o in sample_report['result']['analysis'].get('code_observations',[])for p in o.get('validation',{}).get('caller_validation',{}).get('caller_predicates',{}).get('observations',[])]
                    if predicate_proofs:
                        await cdp.evaluate("document.querySelectorAll('.caller-predicate-evidence').forEach(x=>x.open=true)")
                        await wait_for(cdp,"document.querySelector('.caller-predicate-evidence table')!==null",lambda value:value is True)
                        if any(p.get('blocks_call')for p in predicate_proofs):
                            assert 'this call was skipped' in await cdp.evaluate("document.querySelector('#report-source-validation').textContent")
                            assert await cdp.evaluate("document.querySelectorAll('.caller-stop-reason').length")>0
            chrome_probe = sample_report["result"].get("chrome_probe")
            if chrome_probe and chrome_probe.get("archive_sha256") == sample_report["result"]["acquisition"]["sha256"]:
                from urllib.parse import urlsplit
                expected_attempts = sum(1 for item in chrome_probe.get("requests", [])
                    if (urlsplit(item["url"]).scheme in ("http", "https")
                        and urlsplit(item["url"]).hostname not in ("127.0.0.1", "::1", "localhost")))
                if expected_attempts:
                    assert await cdp.evaluate("document.querySelectorAll('#report-urls tr[data-source=observed]').length") == expected_attempts
                    await cdp.evaluate("document.querySelector('#url-kind').value='observed'; document.querySelector('#url-kind').dispatchEvent(new Event('input',{bubbles:true}))")
                    assert await cdp.evaluate("document.querySelectorAll('#report-urls tbody tr:not([hidden])').length") == expected_attempts
            await screenshot(cdp, screenshots, "example-evidence")
    print("Chrome UI smoke passed: reports, batch history, options preferences, legacy import, retention, 1,000-item catalog import/lookup")
    if live_crx:
        print("Live button smoke passed: one CRX analyzed, saved, and opened in a report tab")


def main():
    global HOST, EXTENSION, EXTENSION_ID, INSTALLED_PACKAGE
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path,
                        help="Import this real local catalog instead of the synthetic fixture")
    parser.add_argument("--live-crx", action="store_true")
    parser.add_argument("--live-dynamic", action="store_true", help="Run the real offline Chrome action through the popup")
    parser.add_argument("--dynamic-output", type=Path, help="Save the live dynamic report JSON for local review")
    parser.add_argument("--screenshots-dir", type=Path,
                        help="Optional local directory for UI review screenshots")
    parser.add_argument("--sample-report", type=Path,
                        help="Optional saved report JSON to display and capture after the smoke")
    parser.add_argument("--installed-bundle", type=Path,
                        help="Install this development bundle into the disposable home and test its deployed files")
    parser.add_argument('--installed-package',action='store_true',help='Test Chrome automatic local-CRX installation, with no unpacked load or user host registration')
    args = parser.parse_args()
    if args.installed_package:
        assert not args.installed_bundle
        INSTALLED_PACKAGE=True
        baseline=json.loads(Path('/usr/lib/crx-local-analyzer/package-baseline.json').read_text())
        EXTENSION_ID=baseline['packaged_extension_id'];HOST=Path('/usr/lib/crx-local-analyzer/crx-local-host')
    if not HOST.is_file():
        raise SystemExit("Build the project with cargo build before running this smoke test")
    with tempfile.TemporaryDirectory(prefix="crx-ui-smoke-") as home:
        Path(home).chmod(0o700)
        for directory in (Path(home) / ".local", Path(home) / ".local/share"):
            directory.mkdir(mode=0o700)
        if args.installed_bundle:
            installed = subprocess.run([str(args.installed_bundle.resolve() / "crx-setup"), "install"],
                                       env=dict(os.environ, HOME=home, XDG_CONFIG_HOME=str(Path(home)/".config")),
                                       capture_output=True, text=True, check=True)
            deployment = json.loads(installed.stdout)
            HOST = Path(deployment["host"])
            EXTENSION = Path(deployment["release"]) / "extension"
            assert deployment["extension_files"] and deployment["reports_preserved"]
        profile = Path(home) / "profile"
        manifest_dir = profile / "NativeMessagingHosts"
        if not INSTALLED_PACKAGE:
            manifest_dir.mkdir(parents=True)
            (manifest_dir / "org.crx_local_analyzer.host.json").write_text(json.dumps({
            "name": "org.crx_local_analyzer.host", "description": "Disposable local smoke host",
            "path": str(HOST), "type": "stdio",
            "allowed_origins": [f"chrome-extension://{EXTENSION_ID}/"],
            }))
        static_id, history_id = native_seed(home)
        if args.catalog:
            catalog_path = args.catalog.resolve()
            catalog_items = json.loads(catalog_path.read_text())["items"]
            assert len(catalog_items) == 1000
            catalog_lookup_name = catalog_items[-1]["name"]
        else:
            digits = "abcdefghijklmnop"
            catalog_items = [{
                "rank": index + 1,
                "id": "".join(digits[(index >> shift) & 15] for shift in range(124, -1, -4)),
                "name": f"Catalog Item {index}", "users": 100000 - index,
                "publisher": "Fixture Publisher",
            } for index in range(1000)]
            catalog_path = Path(home) / "catalog-fixture.json"
            catalog_path.write_text(json.dumps({
                "source_url": "https://example.test/catalog-fixture",
                "captured_at": datetime.now(timezone.utc).isoformat(),
                "items": catalog_items,
            }))
            catalog_lookup_name = "Catalog Item 999"
        chrome = subprocess.Popen([
            "google-chrome", "--disable-background-networking", "--no-first-run",
            "--no-default-browser-check", *([]if INSTALLED_PACKAGE else['--enable-unsafe-extension-debugging']),
            "--remote-debugging-port=0", "--remote-debugging-address=127.0.0.1",
            "--remote-allow-origins=http://localhost",
            f"--user-data-dir={profile}", "--window-position=-20000,-20000",
            "--window-size=800,600", "about:blank",
        ], env=dict(os.environ, HOME=home, XDG_CONFIG_HOME=str(Path(home)/".config")), stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, start_new_session=True)
        try:
            port_file = profile / "DevToolsActivePort"
            for _ in range(100):
                if port_file.exists():
                    break
                if chrome.poll() is not None:
                    raise RuntimeError(f"Chrome exited with code {chrome.returncode}")
                time.sleep(0.1)
            else:
                raise RuntimeError("Chrome debugging port did not open")
            port = int(port_file.read_text().splitlines()[0])
            asyncio.run(run_ui(port, static_id, history_id, catalog_path,
                               catalog_lookup_name, args.live_crx, args.screenshots_dir,
                               json.loads(args.sample_report.read_text()) if args.sample_report else None,
                               args.live_dynamic, args.dynamic_output))
        finally:
            try:
                os.killpg(chrome.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                chrome.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(chrome.pid, signal.SIGKILL)
                chrome.wait()


if __name__ == "__main__":
    main()
