#!/usr/bin/env python3
"""Send a command to the GG/RLGG root helper over its abstract Unix socket.

The helper listens on @ggx_<host_uid>; there is no request/response file.
Env: GGX_UID (required host app UID), GGX_CLIENT (on-device ARM64 socket
client, default /data/local/tmp/sockcli_dyn), ADB, SERIAL.
"""
import os, shlex, subprocess, sys
ADB = os.environ.get('ADB', r'C:/android-sdk/platform-tools/adb.exe')
SERIAL = os.environ.get('SERIAL', '192.168.1.3:5555')
UID = os.environ.get('GGX_UID', '').strip()
CLIENT = os.environ.get('GGX_CLIENT', '/data/local/tmp/sockcli_dyn')
if not UID.isdigit():
    sys.stderr.write('GGX_UID=<host app uid> is required (abstract socket @ggx_<uid>)\n')
    sys.exit(2)
cmd = ' '.join(sys.argv[1:]) if len(sys.argv) > 1 else sys.stdin.read().strip()
if not cmd:
    sys.exit(2)
script = f'{shlex.quote(CLIENT)} {UID} ' + shlex.quote(cmd)
p = subprocess.run([ADB, '-s', SERIAL, 'shell', 'su', '-c', script], capture_output=True, timeout=180)
sys.stdout.buffer.write(p.stdout)
if p.stderr: sys.stderr.buffer.write(p.stderr)
sys.exit(p.returncode)
