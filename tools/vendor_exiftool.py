"""Stage a pinned, unmodified ExifTool runtime from a previously fetched archive.

No network, CPAN install, Makefile execution or dependency resolution occurs here.
Only the command, complete lib tree and upstream notices are packaged.
"""
from pathlib import Path
import hashlib,json,tarfile


def stage(root,destination):
    source=root/'vendor-sources/exiftool';lock=json.loads((source/'source.json').read_text())
    archive=source/lock['archive'];data=archive.read_bytes()
    if hashlib.sha256(data).hexdigest()!=lock['sha256']:raise ValueError('ExifTool source archive differs from its pinned checksum')
    if destination.exists():raise ValueError('ExifTool staging destination already exists')
    destination.mkdir(parents=True)
    expected='Image-ExifTool-'+lock['version'];count=0;total=0
    with tarfile.open(archive,'r:gz')as package:
        for member in package:
            path=Path(member.name)
            if path.is_absolute()or '..'in path.parts or not path.parts or path.parts[0]!=expected:
                raise ValueError('Unsafe ExifTool archive path')
            if not(member.isfile()or member.isdir()):raise ValueError('ExifTool archive contains a link or special file')
            relative=Path(*path.parts[1:])
            selected=(relative.parts and relative.parts[0]=='lib')or str(relative)in ['exiftool','README','Changes','META.json']
            if not member.isfile()or not selected:continue
            count+=1;total+=member.size
            if count>2000 or total>64*1024*1024:raise ValueError('ExifTool runtime exceeds its packaging limits')
            target=destination/relative;target.parent.mkdir(parents=True,exist_ok=True)
            content=package.extractfile(member).read(member.size+1)
            if len(content)!=member.size:raise ValueError('Incomplete ExifTool archive entry')
            target.write_bytes(content);target.chmod(0o644)
    meta=json.loads((destination/'META.json').read_text())
    if str(meta['version'])!=lock['version']or meta['name']!='Image-ExifTool':raise ValueError('ExifTool source identity mismatch')
    for name in ['exiftool','lib/Image/ExifTool.pm','lib/File/RandomAccess.pm']:
        if not(destination/name).is_file():raise ValueError('ExifTool runtime is incomplete')
    for name in ['Artistic','GPL-1']:
        (destination/('LICENSE.'+name)).write_bytes((Path('/usr/share/common-licenses')/name).read_bytes())
    inventory={str(p.relative_to(destination)):hashlib.sha256(p.read_bytes()).hexdigest()for p in sorted(destination.rglob('*'))if p.is_file()}
    record={**lock,'runtime_files':inventory,'runtime_dependencies':['perl (>= 5.38)'],'file_count':len(inventory)}
    (destination/'provenance.json').write_text(json.dumps(record,indent=2)+'\n')
    return record
