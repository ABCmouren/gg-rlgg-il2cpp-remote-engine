#!/usr/bin/env python3
"""Build ggx_helper ELF and libggx.so launcher for arm64-v8a and armeabi-v7a.

Requirements: Android NDK r29 (r23+ should also work) with clang wrappers.
Usage:
    python tools/build_native.py --ndk "$ANDROID_NDK_HOME"
Outputs:
    build/ggx_helper_a64, build/ggx_helper_v7, build/ggx_helper_bin.h
    dist/lib/arm64-v8a/libggx.so
    dist/lib/armeabi-v7a/libggx.so
"""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
ABIS = {
    "arm64-v8a": "aarch64-linux-android24-clang",
    "armeabi-v7a": "armv7a-linux-androideabi24-clang",
}

def compiler(ndk: Path, triple: str) -> Path:
    bindirs = sorted((ndk / "toolchains" / "llvm" / "prebuilt").glob("*/bin"))
    if not bindirs:
        raise SystemExit(f"NDK clang bin dir not found under {ndk}")
    for bindir in bindirs:
        for suffix in (".cmd", "") if os.name == "nt" else ("",):
            p = bindir / (triple + suffix)
            if p.exists():
                return p
    raise SystemExit(f"compiler {triple} not found in {bindirs}")

def run(cmd):
    print("+", " ".join(str(x) for x in cmd))
    subprocess.run([str(x) for x in cmd], cwd=str(ROOT), check=True)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ndk", default=os.environ.get("ANDROID_NDK_HOME") or os.environ.get("ANDROID_NDK_ROOT"),
                    help="Android NDK root (or set ANDROID_NDK_HOME)")
    args = ap.parse_args()
    if not args.ndk:
        ap.error("--ndk or ANDROID_NDK_HOME/ANDROID_NDK_ROOT is required")
    ndk = Path(args.ndk)

    build = ROOT / "build"
    dist = ROOT / "dist" / "lib"
    build.mkdir(parents=True, exist_ok=True)
    src = ROOT / "src"
    helper_src = src / "ggx_helper.c"
    launch_src = src / "ggx_launch.c"

    helpers = {}
    for abi, triple in ABIS.items():
        cc = compiler(ndk, triple)
        out = build / ("ggx_helper_a64" if abi == "arm64-v8a" else "ggx_helper_v7")
        run([cc, "-O2", "-fPIE", "-pie", helper_src, "-llog", "-o", out])
        helpers[abi] = out

    # Generate embedded helper array exactly as ggx_launch.c expects.
    a = helpers["arm64-v8a"].read_bytes()
    b = helpers["armeabi-v7a"].read_bytes()
    hdr = build / "ggx_helper_bin.h"
    with hdr.open("w", newline="\n") as f:
        f.write("#ifndef GGX_HELPER_BIN_H\n#define GGX_HELPER_BIN_H\n#if defined(__aarch64__)\n")
        f.write("static const unsigned char ggx_helper_elf[] = {" + ",".join(map(str, a)) + "};\n")
        f.write(f"static const unsigned int ggx_helper_elf_len = {len(a)};\n#else\n")
        f.write("static const unsigned char ggx_helper_elf[] = {" + ",".join(map(str, b)) + "};\n")
        f.write(f"static const unsigned int ggx_helper_elf_len = {len(b)};\n#endif\n#endif\n")

    for abi, triple in ABIS.items():
        cc = compiler(ndk, triple)
        outdir = dist / abi
        outdir.mkdir(parents=True, exist_ok=True)
        out = outdir / "libggx.so"
        run([cc, "-O2", "-shared", "-fPIC", "-I", build, launch_src, "-llog", "-o", out])
        print(f"{abi}: libggx.so {out.stat().st_size} bytes sha256={hashlib.sha256(out.read_bytes()).hexdigest()}")
    print("Done. libs are under", dist)

if __name__ == "__main__":
    main()
