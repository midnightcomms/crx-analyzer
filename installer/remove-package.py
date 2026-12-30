#!/usr/bin/python3 -I
"""Polkit entry point: remove this one system package, keeping user data."""
import os
import sys

if len(sys.argv) != 1 or os.geteuid() != 0:
    print('Package removal requires system authorization and accepts no arguments.', file=sys.stderr)
    raise SystemExit(2)
os.environ.clear()
os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin', LANG='C.UTF-8')
os.execv('/usr/bin/dpkg', ['/usr/bin/dpkg', '--remove', 'crx-local-analyzer'])
