#!/usr/bin/env python3
"""Verify midnightcomms embedded and detached signatures, entirely offline.

No keys are imported into the user's keyring or system policy directories.
Compare the pinned fingerprint with a separately trusted copy before release use.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
FINGERPRINT='5A193FFF58345432D92CD9DB86D1B58B31AC5E73'
KEY_SHA256='78026637492494aa86fcc8a27588e784976bc807096b87b862e77c6005d0f9e0'


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('package',type=Path);args=parser.parse_args()
    package=args.package.resolve(strict=True);key=ROOT/'packaging/debian/keys/midnightcomms.gpg'
    if hashlib.sha256(key.read_bytes()).hexdigest()!=KEY_SHA256:
        raise ValueError('The public key differs from the pinned midnightcomms key')
    with tempfile.TemporaryDirectory(prefix='crx-deb-verification-')as home:
        result=subprocess.run(['/usr/bin/gpgv','--homedir',home,'--keyring',str(key),
            '--status-fd=1',str(package)+'.asc',str(package)],capture_output=True,text=True,timeout=20,check=True)
        if '[GNUPG:] VALIDSIG '+FINGERPRINT+' 'not in result.stdout:
            raise ValueError('Unexpected signing fingerprint')
        subprocess.run(['/usr/bin/debsig-verify','--policies-dir',str(ROOT/'packaging/debian/verification/policies'),
            '--keyrings-dir',str(ROOT/'packaging/debian/verification/keyrings'),str(package)],timeout=20,check=True)
    print(json.dumps({'publisher':'midnightcomms','fingerprint':FINGERPRINT,'self_signed':True,
        'embedded_origin_verified':True,'detached_verified':True,'sha256':hashlib.sha256(package.read_bytes()).hexdigest()}))


if __name__=='__main__':main()
