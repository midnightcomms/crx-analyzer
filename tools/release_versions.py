"""Resolve native, Debian and Chrome versions from the pinned release baseline."""
import re

def chrome_tuple(value):
 parts=value.split('.')
 if not 1<=len(parts)<=4 or any(not re.fullmatch(r'0|[1-9][0-9]*',p)or int(p)>65535 for p in parts):
  raise ValueError('Invalid numeric Chrome version')
 return tuple(map(int,parts))+tuple(0 for _ in range(4-len(parts)))

def resolve(baseline,revision):
 if not re.fullmatch(r'[1-9][0-9]{0,5}',str(revision)):raise ValueError('Invalid packaging revision')
 host=baseline['upstream_version'];channel=baseline.get('release_channel','development')
 if channel=='beta':
  match=re.fullmatch(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-beta\.([1-9][0-9]*)',host)
  if not match:raise ValueError('Beta host version must use MAJOR.MINOR.PATCH-beta.N')
  base='.'.join(match.groups()[:3]);number=match[4];chrome=base+'.'+number
  if baseline.get('chrome_extension_version')!=chrome:raise ValueError('Beta Chrome version disagrees with native release')
  package=base+'~beta'+number+'-'+str(revision);source_chrome=chrome
 elif channel=='development':
  if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+',host):raise ValueError('Invalid development host version')
  chrome=host+'.'+str(revision);package=host+'~dev'+baseline['release_date']+'.'+str(revision);source_chrome=host
 else:raise ValueError('Unsupported release channel')
 numeric=chrome_tuple(chrome)
 if baseline.get('previous_chrome_version')and numeric<=chrome_tuple(baseline['previous_chrome_version']):raise ValueError('Chrome version must advance beyond the previous release')
 return {'host':host,'debian':package,'chrome':chrome,'source_chrome':source_chrome,'display':host,'channel':channel}
