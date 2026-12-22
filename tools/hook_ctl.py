#!/usr/bin/env python3
"""Send a command to the RLGG/GG in-app helper mailbox over adb (development/test utility)."""
import base64, os, subprocess, sys, time
ADB = os.environ.get('ADB', r'C:/android-sdk/platform-tools/adb.exe')
SERIAL = os.environ.get('SERIAL', '192.168.1.3:5555')
MAILDIR = os.environ.get('GGX_MAILDIR', '/data/user/0/com.eec6e1e69aeee6f6/cache')
SFX = os.environ.get('GGX_SFX', '_rlgg')
cmd = ' '.join(sys.argv[1:]) if len(sys.argv) > 1 else sys.stdin.read().strip()
if isinstance(cmd, str): cmd = cmd.encode('utf-8')
b64 = base64.b64encode(cmd).decode()
d = MAILDIR; sfx = SFX
script = (f'D={d}; rm -f $D/.ggx_resp{sfx}; echo {b64} | base64 -d > $D/.ggx_req{sfx}; '
          'i=0; while [ $i -lt 200 ]; do [ -f $D/.ggx_resp' + sfx + ' ] && break; sleep 0.05; i=$((i+1)); done; cat $D/.ggx_resp' + sfx)
import shlex
p = subprocess.run([ADB, '-s', SERIAL, 'shell', 'su -c ' + shlex.quote(script)], capture_output=True, timeout=30)
sys.stdout.buffer.write(p.stdout)
if p.stderr: sys.stderr.buffer.write(p.stderr)
sys.exit(p.returncode)
