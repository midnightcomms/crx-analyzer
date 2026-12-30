"""Audit local analyzer results, publish previews, and optionally import saved reports.

No network or extension execution. The selection file records acquisition separately.
"""
import argparse
import base64
from collections import Counter
import gzip
import hashlib
import html
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import struct
import subprocess
import uuid

ROOT=Path(__file__).resolve().parents[1]
def encoded(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()

def restore_routes(value,pool,depth=0):
    if depth>96:raise ValueError('Diagnostic reference nesting limit')
    if isinstance(value,dict):
        if value.get('model_version')=='source-evidence-ref-v1':
            fragment=pool[value['sha256']]
            if isinstance(fragment,dict) and fragment.get('model_version')=='source-evidence-gzip-v1':
                # The native reader enforces the same per-fragment expansion cap.
                compressed=base64.b64decode(fragment['data'],validate=True)
                import io
                with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as stream:raw=stream.read(850001)
                if len(raw)>850000 or len(raw)!=fragment['uncompressed_bytes']:raise ValueError('Diagnostic expansion limit')
                fragment=json.loads(raw)
            if hashlib.sha256(encoded(fragment)).hexdigest()!=value['sha256']:raise ValueError('Diagnostic hash mismatch')
            return restore_routes(fragment,pool,depth+1)
        return {k:restore_routes(v,pool,depth+1) for k,v in value.items()}
    if isinstance(value,list):return [restore_routes(v,pool,depth+1) for v in value]
    return value

def audit(result,item):
    analysis=result['analysis'];validation=result['finding_validation'];chrome=result.get('chrome_probe');issues=[]
    assert analysis['extension_id']==item['id'] and result['acquisition']['sha256']==analysis['sha256']==item['sha256'],'Archive identity mismatch'
    assert analysis['signature_verified'] and analysis['webstore_proof_verified'],'Unverified archive'
    assert len(encoded(result))<=920000,'Result exceeds native output cap'
    observations=analysis.get('code_observations',[])
    assert validation['source_candidates']==len(observations),'Lost code check'
    assert validation['tested_checks']+validation['unable_to_test_checks']==len(observations),'Inconsistent coverage counts'
    assert validation['confirmed_findings']==len(analysis.get('security_findings',[])),'Inconsistent confirmed findings'
    assert all(x['validation']['status']=='confirmed' and x['validation']['model'].startswith('finding-validation-') for x in analysis.get('security_findings',[])),'Unconfirmed finding promoted'
    pool=analysis.get('source_evidence_pool',{});routes=[]
    for observation in observations:
        proof=observation['validation'];assert proof['test_status'] in ('tested','unable_to_test')
        assert proof.get('test_note'),'Missing test result or reason'
        if proof.get('caller_trust'):
            route=restore_routes(proof['caller_trust']['routes'],pool);routes.append(route)
            if proof.get('caller_validation',{}).get('status')=='packaged_literal':assert not route.get('truncated') and not route.get('input_control',{}).get('truncated'),'Partial trace cleared input trust'
    gaps=Counter(o['validation']['test_note'] for o in observations if o['validation']['test_status']=='unable_to_test')
    if chrome:
        assert chrome['archive_sha256']==item['sha256'] and chrome['source_extension_id']==item['id']
        assert chrome['network_interfaces']==['lo'] and chrome['network_probe']=={'connected':False,'error':'ENETUNREACH'}
        assert chrome['host_home_visible'] is False and chrome['system_write_blocked'] is True
        assert chrome['temporary_crx_retained'] is False
        frame=chrome.get('content_frame_coverage',{})
        if frame.get('requested') and not frame.get('verified'):issues.append('HTTP subframe did not finish loading')
        original=chrome['security_validation']['original_sites'];probe=chrome['security_validation'].get('caller_probes') or {}
        assert original.get('entry_sampling')=={'per_recipe':2,'baseline':1,'ordinary_caller_probe':1},'Startup can consume the ordinary entry sample'
        if original.get('pause_limit_reached'):issues.append('Global breakpoint inspection budget reached')
        if original.get('caller_probe_pause_limit_reached'):issues.append('Caller breakpoint inspection budget reached')
        if probe.get('deadline_reached'):issues.append('Browser input phase deadline reached')
        if chrome.get('runtime_errors') and not result.get('runtime_error_review',{}).get('findings'):issues.append('Runtime errors have no attribution record')
        for peer in [chrome,chrome.get('comparison_run',{}).get('probe',{})]:
            if not peer:continue
            assert peer.get('network_interfaces')==['lo'] and peer.get('network_probe',{}).get('connected') is False,'Replay lost containment'
    else:
        assert result.get('analysis_profile')=='bounded_static','Browser run missing without a declared partial mode'
        assert not validation.get('offline_chrome_validated') and not validation.get('runtime_checks_executed'),'Static scan claims runtime evidence'
    return {'pipeline_invariants_passed':True,'coverage_limits':issues,'score':result['security_assessment'].get('score'),'confirmed_findings':validation['confirmed_findings'],'source_checks':len(observations),'tested_checks':validation['tested_checks'],'unable_to_test_checks':validation['unable_to_test_checks'],'caller_questions':validation['caller_trust_questions'],'caller_inputs_unknown':validation['caller_trust_unresolved'],'runtime_checks_executed':validation['runtime_checks_executed'],'runtime_checks_required':validation['runtime_checks_required'],'source_walks_incomplete':sum(bool(r.get('input_control',{}).get('truncated'))for r in routes),'upstream_graphs_incomplete':sum(bool(r.get('reachability',{}).get('truncated'))for r in routes),'export_audits_incomplete':sum(bool(a.get('truncated'))for a in analysis.get('reference_audits',{}).values()),'inventory_lists_shortened':[k for k,v in analysis.items()if k.endswith('_truncated')and v is True],'test_gaps':[{'reason':reason,'checks':count}for reason,count in gaps.items()],'chrome_executed':bool(chrome),'analysis_profile':result.get('analysis_profile','offline_static_and_chrome'),'content_frame_coverage':chrome.get('content_frame_coverage')if chrome else None,'runtime_errors':len(chrome.get('runtime_errors',[]))if chrome else 0,'declared_files':analysis['file_count']}

class StoreText(HTMLParser):
    def __init__(self):super().__init__();self.skipped=0;self.values=[]
    def handle_starttag(self,tag,attrs):
        if tag in ('script','style'):self.skipped+=1
    def handle_endtag(self,tag):
        if tag in ('script','style'):self.skipped=max(0,self.skipped-1)
    def handle_data(self,data):
        if not self.skipped and data.strip():self.values.append(data.strip())

def listing_metadata(path):
    parser=StoreText();parser.feed(path.read_text());values=parser.values;metadata={}
    for label,key in [('Offered by','developer_name'),('Version','listing_version')]:
        if label in values:
            index=values.index(label)
            if index+1<len(values):metadata[key]=values[index+1]
    for index,value in enumerate(values):
        if value=='users' and index and re.fullmatch(r'[\d.,]+[KMB]?',values[index-1]):metadata['listing_users']=values[index-1];break
    return metadata

class NativeStore:
    def __init__(self,host):self.process=subprocess.Popen([str(host)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    def exact(self,n):
        value=b''
        while len(value)<n:
            chunk=self.process.stdout.read(n-len(value))
            if not chunk:raise RuntimeError('Native store closed early')
            value+=chunk
        return value
    def call(self,operation,**fields):
        body=encoded({'request_id':'local-corpus-review','operation':operation,**fields});assert len(body)<1024*1024
        self.process.stdin.write(struct.pack('=I',len(body))+body);self.process.stdin.flush();size=struct.unpack('=I',self.exact(4))[0];assert size<1024*1024
        response=json.loads(self.exact(size));assert response['ok'],response;return response['result']
    def close(self):self.process.stdin.close();assert self.process.wait(timeout=5)==0

def publish(selection,work,output,host,save):
    output.mkdir(parents=True,exist_ok=True);store=NativeStore(host)if save else None;cases=[]
    try:
        for selected in selection['extensions']:
            id=selected['id'];assert re.fullmatch('[a-p]{32}',id)
            local=work/id;run=json.loads((local/'run.json').read_text());assert run['exit']==0,run
            result=json.loads((local/'dynamic-result.json').read_text());review=audit(result,selected);assert all(re.fullmatch('[0-9a-f]{64}',run[key])for key in ['host_sha256','worker_sha256']),'Missing engine identity';metadata=listing_metadata(local/'listing.html');metadata.update(id=id,name=selected['name'],category=selected['category'],category_position=selected['category_position'],developer_source=selected['listing_url'],developer_captured_at_ms=selected['listing_captured_at_ms'])
            folder=output/id;folder.mkdir(exist_ok=True);pending=folder/'pending-import.json';existing=folder/'report.json';capture=folder/'capture.json'
            reusable=existing.exists() and capture.exists() and json.loads(existing.read_text()).get('result')==result and json.loads(existing.read_text()).get('item')==metadata
            report_id=json.loads(pending.read_text())['report_id']if pending.exists()else json.loads(capture.read_text())['report_id']if reusable else str(uuid.uuid4());pending.write_text(json.dumps({'report_id':report_id}));report={'report_schema_version':1,'kind':'dynamic_analysis'if review['chrome_executed']else'static_analysis','item':metadata,'captured_at_ms':selected['captured_at_ms'],'completed_at_ms':result['finding_validation']['checked_at_ms'],'result':result}
            if store:
                store.call('import_report',data={'id':report_id,'report':report});assert store.call('get_report',data={'id':report_id})==report
                found=store.call('list_reports',query=id,data={'limit':50})['items'];assert any(x['id']==report_id for x in found),'Saved report not searchable'
            raw=(json.dumps(report,indent=2,ensure_ascii=False)+'\n').encode();(folder/'report.json').write_bytes(raw)
            (folder/'report-preview-data.js').write_text('window.__CRX_LOCAL_PREVIEW_ID='+json.dumps(report_id)+';\nwindow.__CRX_LOCAL_PREVIEW_SOURCE_AVAILABLE=false;\nwindow.__CRX_LOCAL_PREVIEW_REPORT=JSON.parse('+json.dumps(json.dumps(report,ensure_ascii=False),ensure_ascii=True)+');\n')
            template=(ROOT/'examples/urban-vpn-real-caller-paths-2026-12-23/report-preview.html').read_text().replace('../../extension','../../../extension').replace('real-caller-views-1','category-corpus-400mib-1').replace('href="README.md"','href="../README.md"')
            (folder/'report-preview.html').write_text(template)
            case={**selected,**metadata,**review,'report_id':report_id,'report_sha256':hashlib.sha256(raw).hexdigest(),'compact_result_bytes':len(encoded(result)),'analysis_seconds':run['seconds'],'host_sha256':run['host_sha256'],'worker_sha256':run['worker_sha256'],'saved_and_search_verified':bool(store)};cases.append(case);(folder/'capture.json').write_text(json.dumps(case,indent=2)+'\n');pending.unlink()
    finally:
        if store:store.close()
    summary={'model_version':'extension-corpus-review-v1','selection_method':selection['selection_method'],'selected_at_ms':selection['selected_at_ms'],'categories':selection['categories'],'analysis_offline':True,'archive_hosts':['clients2.google.com','clients2.googleusercontent.com'],'host_sha256':hashlib.sha256(host.read_bytes()).hexdigest(),'worker_sha256':hashlib.sha256(host.with_name('crx-static-worker').read_bytes()).hexdigest(),'analysis_engines':[{'host_sha256':h,'worker_sha256':w}for h,w in sorted({(case['host_sha256'],case['worker_sha256'])for case in cases})],'temporary_archive_cleanup_pending':True,'cases':cases,'pipeline_invariant_failures':0}
    (output/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');rows=[]
    for c in cases:
        link=c['id']+'/report-preview.html';mode='Chrome + code'if c['chrome_executed']else'Limited code scan'
        rows.append('<tr><td><a href="'+link+'?view=standard">'+html.escape(c['name'])+'</a><br><small>'+html.escape(c['category'])+' · category position '+str(c['category_position'])+'</small></td><td>'+mode+'</td><td>'+str(c['score'])+'</td><td>'+str(c['confirmed_findings'])+'</td><td>'+str(c['tested_checks'])+' / '+str(c['source_checks'])+'</td><td>'+str(c['unable_to_test_checks'])+'</td><td><a href="'+link+'?view=advanced#report-source-validation">Full report</a></td></tr>')
    page='<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Chrome extension pipeline checks</title><link rel="stylesheet" href="../../extension/style.css"><style>main{max-width:1250px;margin:50px auto;padding:24px}table{width:100%;border-collapse:collapse}th,td{padding:16px;text-align:left;border-bottom:1px solid #ddd;vertical-align:top}small{color:#63666a}th{white-space:nowrap}p{max-width:90ch;line-height:1.6}a{color:#1967d2}.table-wrap{overflow-x:auto}</style><main><p class="eyebrow">CRX Local Analyzer · Linux</p><h1>Nine extensions, three categories</h1><p>'+html.escape(selection['selection_method'])+'</p><p>Archives and public listing metadata were downloaded first. All source inspection and Chrome execution ran locally without external network access.</p><p>'+str(sum(case['chrome_executed']for case in cases))+' of '+str(len(cases))+' extensions ran in isolated Chrome. Other reports identify their limited scan mode. Each report lists unfinished checks and shortened inventories. A zero in the confirmed column does not clear untested code.</p><div class="table-wrap"><table><thead><tr><th>Extension</th><th>Scan</th><th>Score / 100</th><th>Confirmed</th><th>Checks run</th><th>Could not run</th><th>Details</th></tr></thead><tbody>'+''.join(rows)+'</tbody></table></div><p><a href="summary.json">Coverage and capture JSON</a> · <a href="README.md">Pipeline changes and remaining gaps</a></p></main></html>'
    (output/'index.html').write_text(page);print(json.dumps({'reports':len(cases),'chrome_runs':sum(c['chrome_executed']for c in cases),'checks_run':sum(c['tested_checks']for c in cases),'checks_unavailable':sum(c['unable_to_test_checks']for c in cases),'pipeline_invariants_passed':True,'output':str(output)}))

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--input',type=Path,required=True);parser.add_argument('--output',type=Path,required=True);parser.add_argument('--host',type=Path,default=ROOT/'target/release/crx-local-host');parser.add_argument('--save',action='store_true');args=parser.parse_args();selection=json.loads((args.input/'selection.json').read_text());publish(selection,args.input,args.output,args.host.resolve(),args.save)
if __name__=='__main__':main()
