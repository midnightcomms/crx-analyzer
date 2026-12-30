"""Build a deterministic, locally signed CRX3 using the dedicated release key.

OpenSSL supplies RSA/SHA-256 signing; the Rust CRX3 verifier checks the result.
No browser profile, network, user keyring or downloaded source is used.
"""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import zipfile
from release_versions import resolve as release_versions


def varint(value):
    result=bytearray()
    while value>127:result.append((value&127)|128);value>>=7
    return bytes(result)+bytes([value])


def field(number,data):
    return varint(number<<3|2)+varint(len(data))+data


def build(root,destination,key,baseline,revision):
    key=key.resolve(strict=True)
    if key.is_relative_to(root)or key.stat().st_mode&0o077:
        raise ValueError('Use the owner-only CRX signing key outside the project')
    unlock=key.with_name('unlock')
    if not unlock.is_file()or unlock.stat().st_mode&0o077:
        raise ValueError('The local CRX key unlock file must be owner-only')
    public=subprocess.check_output(['/usr/bin/openssl','pkey','-in',str(key),'-passin','file:'+str(unlock),'-pubout','-outform','DER'])
    expected=(root/'packaging/debian/keys/chrome-extension.der').read_bytes()
    if public!=expected:raise ValueError('The CRX signing key differs from the pinned release key')
    raw_id=hashlib.sha256(public).digest()[:16]
    extension_id=raw_id.hex().translate(str.maketrans('0123456789abcdef','abcdefghijklmnop'))
    if extension_id!=baseline['packaged_extension_id']:raise ValueError('Packaged extension identity mismatch')
    versions=release_versions(baseline,revision)
    version=versions['chrome']
    if any(int(n)>65535 for n in version.split('.')):raise ValueError('Chrome version component exceeds 65535')
    destination.mkdir();unpacked=destination/'unpacked';unpacked.mkdir()
    archive=io.BytesIO();inventory={}
    with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9)as output:
        for path in sorted((root/'extension').rglob('*')):
            if path.is_symlink():raise ValueError('Extension source contains a symbolic link')
            if not path.is_file():continue
            name=str(path.relative_to(root/'extension'));data=path.read_bytes()
            if name=='manifest.json':
                manifest=json.loads(data);manifest.update(key=base64.b64encode(public).decode(),version=version,version_name=versions['display'],name='CRX Local Analyzer')
                data=(json.dumps(manifest,indent=2)+'\n').encode()
            if name in ('background.js','native.js'):
                data=data.replace(b'org.crx_local_analyzer.host',baseline['packaged_host_name'].encode())
            info=zipfile.ZipInfo(name,date_time=(2026,1,1,0,0,0));info.create_system=3
            info.external_attr=0o100644<<16;info.compress_type=zipfile.ZIP_DEFLATED
            output.writestr(info,data,compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
            target=unpacked/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(data)
            inventory[name]=hashlib.sha256(data).hexdigest()
    signed_header=field(1,raw_id)
    message=b'CRX3 SignedData\0'+len(signed_header).to_bytes(4,'little')+signed_header+archive.getvalue()
    signature=subprocess.run(['/usr/bin/openssl','dgst','-sha256','-sign',str(key),'-passin','file:'+str(unlock)],input=message,capture_output=True,check=True).stdout
    proof=field(1,public)+field(2,signature)
    header=field(2,proof)+field(10000,signed_header)
    crx=b'Cr24'+(3).to_bytes(4,'little')+len(header).to_bytes(4,'little')+header+archive.getvalue()
    (destination/'extension.crx').write_bytes(crx)
    identity={'extension_id':extension_id,'version':version,'host_name':baseline['packaged_host_name'],
        'public_key_sha256':hashlib.sha256(public).hexdigest(),'crx_sha256':hashlib.sha256(crx).hexdigest(),
        'archive_files':inventory,'distribution':'linux-local-crx3','publisher':'midnightcomms'}
    (destination/'identity.json').write_text(json.dumps(identity,indent=2)+'\n')
    subprocess.run([str(root/'target/release/crx-local-host'),'--verify-package-crx',str(destination/'extension.crx')],check=True,stdout=subprocess.DEVNULL)
    return identity
