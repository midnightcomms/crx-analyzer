"""Functional positive/negative checks of standard signatures; no acquisition."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('package',type=Path);parser.add_argument('unsigned',type=Path)
    args=parser.parse_args();root=Path('/input');payload=Path('/usr/lib/crx-local-analyzer')
    def run(arguments,good=True):
        p=subprocess.run(arguments,capture_output=True,text=True,timeout=30)
        assert (p.returncode==0)==good,(arguments,p.stdout[-1000:],p.stderr[-1000:])
        return p
    with tempfile.TemporaryDirectory(prefix='crx-signatures-')as temporary:
        home=Path(temporary);key=root/'packaging/debian/keys/midnightcomms.gpg'
        detached=['gpgv','--homedir',str(home),'--keyring',str(key)]
        run(detached+[str(args.package)+'.asc',str(args.package)])
        embedded=['debsig-verify','--policies-dir',str(root/'packaging/debian/verification/policies'),
                  '--keyrings-dir',str(root/'packaging/debian/verification/keyrings')]
        run(embedded+[str(args.package)]);run(embedded+[str(args.unsigned)],False)
        # An unknown key and changed archive must not pass either verification.
        empty=home/'empty.gpg';empty.write_bytes(b'')
        run(['gpgv','--homedir',str(home),'--keyring',str(empty),str(args.package)+'.asc',str(args.package)],False)
        changed=home/'changed.deb';data=bytearray(args.package.read_bytes());data[len(data)//2]^=1;changed.write_bytes(data)
        run(detached+[str(args.package)+'.asc',str(changed)],False);run(embedded+[str(changed)],False)
    command=['runuser','-u','reviewer','--','/usr/bin/crx-setup','verify-package']
    run(command)
    for name in ['package-baseline.json','package-baseline.json.asc','publisher-key.gpg']:
        path=payload/name;original=path.read_bytes()
        try:
            if name=='package-baseline.json':path.write_bytes(original.replace(b'midnightcomms',b'midnightcommX',1))
            elif name.endswith('.asc'):path.write_bytes(b'changed signature')
            else:path.write_bytes(b'changed key')
            run(command,False)
        finally:path.write_bytes(original)
    extra=payload/'setup-ui/unlisted.txt'
    try:extra.write_text('unlisted payload');run(command,False)
    finally:extra.unlink(missing_ok=True)
    signature=payload/'package-baseline.json.asc';original=signature.read_bytes()
    try:signature.unlink();run(command,False)
    finally:signature.write_bytes(original)
    run(command)
    print(json.dumps({'passed':True,'offline':True,'embedded_origin_verified':True,
        'detached_verified':True,'unsigned_rejected':True,'unknown_key_rejected':True,
        'changed_archive_rejected':True,'changed_manifest_key_signature_rejected':True,
        'unlisted_files_rejected':True,'missing_signature_rejected':True}))


if __name__=='__main__':main()
