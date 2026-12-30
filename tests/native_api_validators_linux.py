"""Real Chrome MAIN-world and auth-listener controls, entirely offline."""
from pathlib import Path
import hashlib,json,shutil,sys,tempfile
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from linux_chrome_probe import run,FIXTURE

def case(auth_provider=True,scripting=True):
    with tempfile.TemporaryDirectory(prefix='crx-native-api-controls-')as temporary:
        folder=Path(temporary)/'fixture';shutil.copytree(FIXTURE,folder)
        manifest=json.loads((folder/'manifest.json').read_text())
        manifest['permissions']+=['tabs','webRequest']+(['scripting']if scripting else[])+(['webRequestAuthProvider']if auth_provider else[])
        (folder/'manifest.json').write_text(json.dumps(manifest))
        main='chrome.scripting.executeScript({target:{tabId:unknownTab},world:"MAIN",func:originalCallback})'
        auth='browser.webRequest.onAuthRequired.addListener(originalCallback,unknownFilter,unknownModes)'
        source='function originalCallback(){throw new Error("ORIGINAL CALLBACK MUST NOT EXECUTE")} function neverCalled(){'+main+';'+auth+';}'
        file='independent-api-module.js';(folder/file).write_text(source)
        checks=[]
        for rule,kind,api,callee,call in [('main_world','main_world_api','scripting.executeScript','chrome.scripting.executeScript',main),
                ('traffic_control','auth_required_api','webRequest.onAuthRequired.addListener','browser.webRequest.onAuthRequired.addListener',auth)]:
            start=len(source[:source.index(call)].encode());data=call.encode()
            recipe={'kind':kind,'api':api,'callee':callee,'source_range':[start,start+len(data)],
                'source_call_sha256':hashlib.sha256(data).hexdigest(),'world':'MAIN','scope':'Trusted fixture controls; original callback is not executed.'}
            checks.append({'rule_id':rule,'evidence':{'file':file,'line':1,'column':len(checks)+1},
                'validation':{'analyzed_text_sha256':hashlib.sha256(source.encode()).hexdigest(),'recipe':recipe}})
        bad=json.loads(json.dumps(checks[0]));bad['evidence']['column']=3;bad['validation']['recipe']['source_call_sha256']='0'*64;checks.append(bad)
        (folder/'validator-fixture-plan.json').write_text(json.dumps({'model_version':'security-validators-v1','checks':checks}))
        result=run(None,None,fixture_path=folder,perform_comparison=False)
        records=[next(r for r in result['security_validation']['checks']if r['check_key']==f"{c['rule_id']}:{file}:1:{c['evidence']['column']}")for c in checks]
        main_record,auth_record,bad_record=records
        assert main_record['executed']and main_record['actual']['cleanup_verified'],main_record
        if scripting:
            assert main_record['status']=='validated_control'and main_record['actual']['negative_control'],main_record
        else:
            assert main_record['actual']['api_available']is False and main_record['status']=='inconclusive',main_record
        assert auth_record['executed']and auth_record['actual']['native_api_attempted'],auth_record
        assert auth_record['actual']['positive_control']and auth_record['actual']['negative_control']and auth_record['actual']['cleanup_verified'],auth_record
        if auth_provider:
            assert auth_record['actual']['challenge_response_confirmed']and auth_record['actual']['cancellation_confirmed'],auth_record
        else:
            assert auth_record['status']=='inconclusive',auth_record
        assert not bad_record['executed']and 'hash mismatch'in bad_record['reason'],bad_record
        assert all(r.get('actual',{}).get('original_call_executed')is False for r in records[:2])
        assert not any('ORIGINAL CALLBACK MUST NOT EXECUTE'in error.get('message','')for error in result.get('runtime_errors',[]))
        assert result['network_interfaces']==['lo']and result['network_probe']['connected']is False
        return {'auth_provider':auth_provider,'scripting':scripting,'checks':records,'network_interfaces':result['network_interfaces']}

def main():
    output=ROOT/'benchmarks/api-validators-2026-12-28';output.mkdir(exist_ok=True)
    cases=[]
    for name,auth,scripting in [('granted',True,True),('no-auth-provider',False,True),('no-scripting',True,False)]:
        value=case(auth,scripting);cases.append(value)
        (output/('native-controls-'+name+'.json')).write_text(json.dumps(value,indent=2)+'\n')
        print(json.dumps({'case':name,'passed':True}),flush=True)
    (output/'native-controls.json').write_text(json.dumps({'passed':True,'offline':True,'cases':cases},indent=2)+'\n')
if __name__=='__main__':main()
