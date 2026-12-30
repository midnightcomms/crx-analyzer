"""Real Chrome controls for the universal validators; no CRX or network acquisition."""
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from linux_chrome_probe import run, FIXTURE


def main():
    with tempfile.TemporaryDirectory(prefix='crx-validator-controls-') as temporary:
        folder=Path(temporary)/'fixture';shutil.copytree(FIXTURE,folder)
        manifest=json.loads((folder/'manifest.json').read_text())
        manifest['content_scripts'].append({'matches':['<all_urls>'],'js':['main-context.js'],'world':'MAIN'})
        (folder/'main-context.js').write_text('void 0;')
        manifest['permissions'].append('proxy');manifest['host_permissions']=['<all_urls>']
        manifest['web_accessible_resources']=[{'resources':['public.txt'],'matches':['<all_urls>']}]
        manifest['externally_connectable']={'ids':['*']}
        manifest['update_url']='http://updates.example.test/update.xml'
        (folder/'manifest.json').write_text(json.dumps(manifest))
        (folder/'public.txt').write_text('Trusted local fixture resource')
        good='function(text,attribute=false){return store||(store=document.createElement("div")),attribute?(store.innerHTML=`<span data-value="${text.replace(/"/g,"&quot;")}">`,store.children[0].getAttribute("data-value")):(store.innerHTML=text,store.textContent)}'
        bad=good.replace('text.replace(/"/g,"&quot;")','text')
        hanging=good.replace('return store||','while(true){} return store||')
        source='let store; const safeDecoder='+good+';const unsafeDecoder='+bad+';const hangingDecoder='+hanging+';const code=new Function("runtime",generated);'
        # The constructor call is source evidence for the replay, not startup code.
        source='function neverCalled(){'+source+'}'
        (folder/'unrelated-module.js').write_text(source)
        with (folder/'popup.html').open('a') as out:out.write('<script src="unrelated-module.js"></script>')
        checks=[]
        def add(rule,file,recipe,sha=None):
            checks.append({'rule_id':rule,'evidence':{'file':file,'line':1,'column':len(checks)+1},'validation':{'analyzed_text_sha256':sha or hashlib.sha256((folder/file).read_bytes()).hexdigest(),'recipe':recipe}})
        for rule in ['broad_required_hosts','broad_content_scripts','broad_web_resources']:add(rule,'manifest.json',{'kind':rule})
        add('html_sink','unrelated-module.js',{'kind':'dom_decoder_replay','helper_source':good,'cache_binding':'store','attribute_boundary':{'tag':'span','attribute':'data-value'}})
        add('html_sink','unrelated-module.js',{'kind':'dom_decoder_replay','helper_source':bad,'cache_binding':'store','attribute_boundary':{'tag':'span','attribute':'data-value'}})
        add('dynamic_code','unrelated-module.js',{'kind':'code_generation_policy'})
        add('traffic_control','unrelated-module.js',{'kind':'proxy_setting','literal_configuration':{'value':{'mode':'direct'},'scope':'regular'}})
        add('html_sink','unrelated-module.js',{'kind':'html_boundary_probe'},sha='0'*64)
        add('html_sink','unrelated-module.js',{'kind':'dom_decoder_replay','helper_source':hanging,'cache_binding':'store','attribute_boundary':{'tag':'span','attribute':'data-value'}})
        add('manifest_main_world','manifest.json',{'kind':'manifest_main_world'})
        add('manifest_main_world','unrelated-module.js',{'kind':'manifest_main_world'})
        add('broad_external_connectable','manifest.json',{'kind':'broad_external_connectable'})
        add('insecure_update_url','manifest.json',{'kind':'insecure_update_url'})
        add('relaxed_extension_csp','manifest.json',{'kind':'relaxed_extension_csp'})
        add('insecure_update_url','unrelated-module.js',{'kind':'insecure_update_url'})
        (folder/'validator-fixture-plan.json').write_text(json.dumps({'model_version':'security-validators-v1','checks':checks}))
        result=run(None,None,fixture_path=folder,perform_comparison=False)
        validation=result['security_validation'];records=[next(record for record in validation['checks']if record['check_key']==f"{check['rule_id']}:{check['evidence']['file']}:{check['evidence']['line']}:{check['evidence']['column']}")for check in checks]
        assert validation['controls']['ordinary_page_codegen']['allowed'] is True
        assert validation['controls']['extension_page_codegen']['allowed'] is False
        assert records[0]['status']=='validated_fact',records[0]
        assert records[1]['status']=='validated_fact',records[1]
        assert records[2]['status']=='validated_fact',records[2]
        assert records[2]['actual']['private_resource_control']['readable'] is False
        assert records[3]['status']=='validated_control',records[3]
        assert records[3]['actual']['raw_branch_creates_markup'] is True
        assert records[4]['status']=='confirmed',records[4]
        assert records[5]['status']=='validated_control',records[5]
        assert records[6]['status']=='validated_fact',records[6]
        assert records[7]['executed'] is False and 'hash mismatch' in records[7]['reason'],records[7]
        assert records[8]['status']=='inconclusive' and records[8]['error_cleanup']['termination_requested'] and records[8]['elapsed_ms']<3000,records[8]
        assert records[9]['status']=='validated_fact' and records[9]['actual']['source_hash_verified'],records[9]
        assert records[10]['status']=='inconclusive' and 'original manifest' in records[10]['reason'],records[10]
        assert records[11]['status']=='validated_fact' and records[11]['actual']['all_extension_ids'] is True,records[11]
        assert records[12]['status']=='validated_fact' and records[12]['actual']['network_attempted'] is False,records[12]
        assert records[13]['status']=='inconclusive' and 'No permissive' in records[13]['reason'],records[13]
        assert records[14]['status']=='inconclusive' and 'original manifest' in records[14]['reason'],records[14]
        assert result['network_interfaces']==['lo'] and result['network_probe']['error']=='ENETUNREACH'
        evidence={'passed':True,'rules_tested':sorted({c['rule_id'] for c in checks}),'csp_positive_and_negative_controls':True,'unsafe_decoder_not_cleared':True,'private_resource_denied':True,'tampered_source_rejected':True,'proxy_readback_restored':True,'network_disabled':True,'hanging_replay_stopped':True,'chrome_probe':validation}
    destination=ROOT/'benchmarks/security-validators-linux-2026-12-22.json'
    destination.write_text(json.dumps(evidence,indent=2)+'\n')
    print(json.dumps({k:v for k,v in evidence.items() if k!='chrome_probe'}))


if __name__=='__main__':main()
