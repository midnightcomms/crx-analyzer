#!/usr/bin/env python3
"""Test .deb install/upgrade/removal offline in prepared distro containers.

Preparation uses packaging/debian/Test.Dockerfile separately. This runner makes
no downloads and never mounts the normal report database writable.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import time
import uuid

ROOT=Path(__file__).resolve().parents[1]
IMAGES={'ubuntu24':'crx-deb-test:ubuntu24-midnight','debian13':'crx-deb-test:debian13-midnight'}


def hashes(path):
    with sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)as connection:
        return {i:hashlib.sha256(s.encode()).hexdigest()for i,s in connection.execute('select id,report_json from reports')}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--first',type=Path,required=True)
    p.add_argument('--upgrade',type=Path,required=True)
    p.add_argument('--output-dir',type=Path,required=True)
    args=p.parse_args()
    first=args.first.resolve();upgrade=args.upgrade.resolve();output=args.output_dir.resolve()
    for path in [first,upgrade]:
        assert path.is_file() and path.is_relative_to(ROOT)and not path.is_symlink()
    output.mkdir(parents=True,exist_ok=False)
    source=Path.home()/'.local/share/crx-local-analyzer/reports.sqlite3'
    original=hashes(source)
    image_ids={key:json.loads(subprocess.check_output(['docker','image','inspect','--format','{{json .Id}}',image]))for key,image in IMAGES.items()}
    started=time.monotonic()
    with tempfile.TemporaryDirectory(prefix='crx-deb-offline-tests-')as temporary:
        reference=Path(temporary)/'reference.sqlite3'
        with sqlite3.connect(source.as_uri()+'?mode=ro',uri=True)as db,sqlite3.connect(reference)as target:
            db.backup(target)
        reference.chmod(0o600)
        assert hashes(reference)==original
        def test(case):
            distro,missing=case;name='crx-deb-'+uuid.uuid4().hex
            label=distro+('-missing-dependency'if missing else'-lifecycle')
            command=['docker','run','--rm','--name',name,'--network','none','--memory','1g','--pids-limit','256',
                     '--cap-drop','NET_RAW','--security-opt','no-new-privileges',
                     '--mount',f'type=bind,src={ROOT},dst=/input,readonly',
                     '--mount',f'type=bind,src={reference},dst=/reports/reference.sqlite3,readonly',
                     IMAGES[distro],'/usr/bin/python3','/input/tests/deb_lifecycle.py',
                     '/input/'+str(first.relative_to(ROOT)),'/input/'+str(upgrade.relative_to(ROOT))]
            if missing:command.append('--missing-dependency')
            try:
                proc=subprocess.run(command,capture_output=True,text=True,timeout=150)
                (output/(label+'.stdout.log')).write_text(proc.stdout)
                (output/(label+'.stderr.log')).write_text(proc.stderr)
                assert proc.returncode==0,(label,proc.stderr[-3000:])
                result=json.loads(proc.stdout);assert result['passed']and result['offline']
                (output/(label+'.json')).write_text(json.dumps(result,indent=2)+'\n')
                return label,result
            finally:
                subprocess.run(['docker','rm','--force',name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15)
        cases=[(distro,missing)for distro in IMAGES for missing in [False,True]]
        with ThreadPoolExecutor(max_workers=2)as executor:
            results=dict(executor.map(test,cases))
    after=hashes(source);assert after==original,'Normal report payloads changed'
    summary={'passed':True,'analysis_offline':True,'extension_archive_downloads':0,
             'test_images':image_ids,'normal_report_payloads_preserved':len(original),
             'private_snapshot_discarded':True,'seconds':round(time.monotonic()-started,3),
             'packages':{path.name:hashlib.sha256(path.read_bytes()).hexdigest()for path in [first,upgrade]},
             'cases':results,'scope':'Fresh distro containers; native Chrome/user-cgroup desktop acceptance is separate.'}
    (output/'acceptance.json').write_text(json.dumps(summary,indent=2)+'\n')
    print(json.dumps(summary))


if __name__=='__main__':main()
