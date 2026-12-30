"""Job-local verification reuse must stay bound to archive, ID and worker."""
from pathlib import Path
import hashlib,json,subprocess,sys,tempfile
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from linux_dynamic_probe import FULL_STATIC_WALL_SECONDS,verified_crx_copy

def main():
    with tempfile.TemporaryDirectory(prefix='crx-verification-cache-test-')as temporary:
        root=Path(temporary);archive=root/'fixture.crx';archive.write_bytes(b'local inert archive fixture')
        worker=root/'worker';worker.write_bytes(b'trusted worker fixture')
        calls=[];folders=[];override={}
        def verify(command,**kwargs):
            assert kwargs['timeout']==FULL_STATIC_WALL_SECONDS==120
            source=kwargs['stdin'].read();calls.append(command)
            report={'sha256':hashlib.sha256(source).hexdigest(),'extension_id':command[1],
                'signature_verified':True,'webstore_proof_verified':True,'security_findings':[]}
            report.update(override)
            return subprocess.CompletedProcess(command,0,json.dumps({'ok':True,'report':report}).encode(),b'')
        def run(cache,id='a'*32):
            folder=root/f'input-{len(folders)}';folder.mkdir();folders.append(folder)
            result=verified_crx_copy(archive,id,folder,worker,cache)
            assert result==hashlib.sha256(archive.read_bytes()).hexdigest()
            return (folder/'validation-plan.json').read_bytes()
        with patch('linux_dynamic_probe.subprocess.run',side_effect=verify):
            cache={};first=run(cache);assert run(cache)==first and len(calls)==1
            archive.write_bytes(b'changed archive');run(cache);assert len(calls)==2
            run(cache,'b'*32);assert len(calls)==3
            worker.write_bytes(b'new worker bytes');run(cache,'b'*32);assert len(calls)==4
            run({});run({});assert len(calls)==6,'Separate jobs reused a verification'
            assert len(cache)==1,'Cache retained another archive'
            for field,value in [('sha256','0'*64),('extension_id','c'*32),
                ('signature_verified',False),('webstore_proof_verified',False)]:
                override[field]=value;rejected={}
                try:run(rejected)
                except RuntimeError:pass
                else:raise AssertionError('Invalid attestation accepted: '+field)
                assert not rejected,'Failed verification was cached'
                override.clear()
            # Revalidate cached serialized evidence before emitting a new plan.
            cache={};run(cache);key=next(iter(cache));cache[key]=b'{"ok":false,"error":"changed proof"}'
            try:run(cache)
            except ValueError:pass
            else:raise AssertionError('Changed cached proof was accepted')
    print(json.dumps({'passed':True,'matching_comparison_reuses_verification':True,
        'changed_archive_id_or_worker_requires_verification':True,'no_cross_job_cache':True,
        'invalid_and_changed_proofs_refused':True}))

if __name__=='__main__':main()
