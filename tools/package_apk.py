#!/usr/bin/env python3
"""Repack an existing GG/RLGG base APK with the freshly built libggx.so files.

The base APK must already contain the System.loadLibrary("ggx") call in its
Application constructor (see docs/BUILD.md). This script only replaces/adds
lib/<abi>/libggx.so, removes legacy libggbridge.so, zipaligns and signs.

Example:
  python tools/package_apk.py --base base-gg-patched.apk --libs dist/lib \
    --out dist/GG_Bridge_clean.apk --keystore my.keystore --ks-alias ggbridge \
    --ks-pass pass:android --key-pass pass:android \
    --zipalign /path/to/zipalign --apksigner /path/to/apksigner.jar
"""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent.parent

def run(cmd):
    print("+", " ".join(str(x) for x in cmd))
    subprocess.run([str(x) for x in cmd], check=True)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True, help="patched base APK (with loadLibrary(ggx))")
    ap.add_argument("--libs", default=str(ROOT / "dist" / "lib"), help="dir containing <abi>/libggx.so")
    ap.add_argument("--out", required=True)
    ap.add_argument("--keystore", required=True)
    ap.add_argument("--ks-alias", required=True)
    ap.add_argument("--ks-pass", required=True, help="e.g. pass:android")
    ap.add_argument("--key-pass", required=True, help="e.g. pass:android")
    ap.add_argument("--zipalign", default=shutil.which("zipalign") or "zipalign")
    ap.add_argument("--apksigner", default=shutil.which("apksigner") or "apksigner",
                    help="apksigner executable .bat/.exe or apksigner.jar")
    ap.add_argument("--tmp", default=None)
    args = ap.parse_args()

    base = Path(args.base)
    out = Path(args.out)
    libs = Path(args.libs)
    tmpdir = Path(args.tmp) if args.tmp else Path(tempfile.mkdtemp(prefix="ggx_pack_"))
    tmpdir.mkdir(parents=True, exist_ok=True)
    raw = tmpdir / "repacked.apk"
    aligned = tmpdir / "aligned.apk"

    abi_libs = {}
    for abi_dir in libs.iterdir():
        so = abi_dir / "libggx.so"
        if abi_dir.is_dir() and so.exists():
            abi_libs[abi_dir.name] = so

    with zipfile.ZipFile(base) as zin, zipfile.ZipFile(raw, "w") as zout:
        for info in zin.infolist():
            n = info.filename
            if n.startswith("META-INF/") and n.upper().endswith((".SF", ".RSA", ".DSA", ".MF", ".SIG")):
                continue
            if n.endswith("/libggbridge.so"):
                continue
            part = n.split("/")
            if len(part) == 3 and part[0] == "lib" and part[2] == "libggx.so" and part[1] in abi_libs:
                data = abi_libs[part[1]].read_bytes()
            else:
                data = zin.read(n)
            ni = zipfile.ZipInfo(n, date_time=info.date_time)
            ni.external_attr = info.external_attr
            ni.internal_attr = info.internal_attr
            ni.create_system = info.create_system
            ni.compress_type = info.compress_type
            ni.flag_bits = info.flag_bits & ~0x8
            zout.writestr(ni, data)
        existing = {i.filename for i in zin.infolist()}
        for abi, so in abi_libs.items():
            n = f"lib/{abi}/libggx.so"
            if n not in existing:
                ni = zipfile.ZipInfo(n, date_time=(2026, 1, 1, 0, 0, 0))
                ni.compress_type = zipfile.ZIP_DEFLATED
                ni.external_attr = 0o644 << 16
                zout.writestr(ni, so.read_bytes())

    run([args.zipalign, "-f", "-p", "4", raw, aligned])
    apksigner = args.apksigner
    if str(apksigner).lower().endswith(".jar"):
        sign_cmd = ["java", "-jar", apksigner]
    else:
        sign_cmd = [apksigner]
    sign_cmd += ["sign", "--ks", args.keystore, "--ks-key-alias", args.ks_alias,
                 "--ks-pass", args.ks_pass, "--key-pass", args.key_pass,
                 "--out", out, aligned]
    run(sign_cmd)
    print("Signed:", out, out.stat().st_size, "bytes")

if __name__ == "__main__":
    main()
