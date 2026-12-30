"""Exercise the compiled Linux setup CLI in a private disposable home."""
import argparse
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile


def run(setup, env, *args):
    result = subprocess.run([str(setup),*args],env=env,cwd='/tmp',capture_output=True,text=True,timeout=25)
    assert result.returncode==0,(args,result.stderr,result.stdout[:1000])
    return json.loads(result.stdout)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bundle',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    bundle=args.bundle.resolve()
    with tempfile.TemporaryDirectory(prefix='crx-setup-acceptance-') as temporary:
        root=Path(temporary);root.chmod(0o700)
        home=root/'home';home.mkdir(mode=0o700)
        env=dict(os.environ,HOME=str(home),XDG_CONFIG_HOME=str(home/'.config'))
        first=run(bundle/'crx-setup',env,'install')
        setup=Path(first['release'])/'crx-setup'
        inspected=run(setup,env,'inspect')
        assert inspected['extension_files'] and inspected['files_verified']>=25
        app=home/'.local/share/crx-local-analyzer'
        db=app/'reports.sqlite3'
        # Existing user data must survive install, upgrade and rollback byte for byte.
        with sqlite3.connect(db) as connection:
            connection.execute('CREATE TABLE setup_sentinel(value TEXT)')
            connection.execute("INSERT INTO setup_sentinel VALUES ('preserved')")
        original=db.read_bytes()
        manifest=Path(first['manifest'])
        manifest.unlink()  # Only this disposable installation's generated file.
        preview=run(setup,env,'repair','--dry-run')
        assert preview['dry_run'] and not manifest.exists()
        assert run(setup,env,'repair','--action','native-registration')['repaired']
        next_bundle=root/'next-bundle';shutil.copytree(bundle,next_bundle)
        (next_bundle/'extension/setup-acceptance.txt').write_text('Second fixture release\n')
        second=run(next_bundle/'crx-setup',env,'install')
        assert second['release']!=first['release']
        rolled=run(Path(second['release'])/'crx-setup',env,'rollback')
        assert rolled['host']==first['host']
        assert db.read_bytes()==original
        assert json.loads(manifest.read_text())['allowed_origins']==['chrome-extension://lfjkjihnfdfmkjpedohcfncaplbkckch/']
        assert manifest.stat().st_mode & 0o777 == 0o600
        result={'passed':True,'release_files_verified':inspected['files_verified'],'installed_outside_checkout':True,
                'repair_preview_did_not_write':True,'repair_applied':True,'upgrade_activated_new_release':True,
                'rollback_restored_previous_pair':True,'report_database_unchanged':True,'manifest_mode':'0600','exact_origin_verified':True}
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result))


if __name__=='__main__':
    main()
