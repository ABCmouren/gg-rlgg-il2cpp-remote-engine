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
    ap.add_argument("--gghook-agent", default=str(ROOT / "native" / "dist" / "libgghook_agent.so"),
                    help="ARM64 GGHook agent .so embedded into the ARM64 helper")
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

    # Embed the single ARM64 GGHook agent into the ARM64 helper (pure ARM64; no x86 stub).
    agent_path = Path(args.gghook_agent)
    if not agent_path.exists():
        raise SystemExit(f"missing ARM64 GGHook agent: {agent_path}")
    agent_bytes = agent_path.read_bytes()
    if agent_bytes[:4] != b"\x7fELF" or int.from_bytes(agent_bytes[18:20], "little") != 183:
        raise SystemExit(f"GGHook agent is not AArch64 ELF: {agent_path}")
    hp = build / "gghook_agent_bin.h"
    with hp.open("w", newline="\n") as f:
        f.write("#ifndef GGHOOK_AGENT_BIN_H\n#define GGHOOK_AGENT_BIN_H\n")
        f.write("static const unsigned char g_gghook_agent_elf[] = {" + ",".join(map(str, agent_bytes)) + "};\n")
        f.write(f"static const unsigned int g_gghook_agent_elf_len = {len(agent_bytes)};\n#endif\n")
    print(f"embedded ARM64 agent {len(agent_bytes)} bytes")

    helpers = {}
    for abi, triple in ABIS.items():
        cc = compiler(ndk, triple)
        out = build / ("ggx_helper_a64" if abi == "arm64-v8a" else "ggx_helper_v7")
        hcmd = [cc, "-O2", "-fPIE", "-pie"]
        if abi == "arm64-v8a":
            hcmd += ["-DGGX_HAVE_GGHOOK=1", "-I", build]
        hcmd += [helper_src, "-llog", "-ldl", "-o", out]
        run(hcmd)
        helpers[abi] = out

    # Embed the tiny DEX used to expose __ggx_native_rpc inside GG's LuaJ.
    dex_path = build / "ggx_lua_bridge.dex"
    if not dex_path.exists():
        raise SystemExit(f"missing Lua bridge dex (run tools/build_lua_bridge.py first): {dex_path}")
    dex_bytes = dex_path.read_bytes()
    dh = build / "ggx_lua_bridge_bin.h"
    with dh.open("w", newline="\n") as f:
        f.write("#ifndef GGX_LUA_BRIDGE_BIN_H\n#define GGX_LUA_BRIDGE_BIN_H\n")
        f.write("static const unsigned char ggx_lua_bridge_dex[] = {" + ",".join(map(str, dex_bytes)) + "};\n")
        f.write(f"static const unsigned int ggx_lua_bridge_dex_len = {len(dex_bytes)};\n#endif\n")
    print(f"embedded Lua bridge dex {len(dex_bytes)} bytes")

    # Embed the precompiled script launcher and LuaJ chunk.  They are unpacked
    # by libggx at host startup; no loose script/luac needs to be shipped.
    boot_path = ROOT.parent / "space_kill_ui" / "boot_compiled.lua"
    luac_path = ROOT.parent / "space_kill_ui" / "dist" / "sk_v18.luac"
    if not boot_path.exists() or not luac_path.exists():
        raise SystemExit(f"missing embedded script payload: {boot_path} / {luac_path}")
    boot_bytes = boot_path.read_bytes(); luac_bytes = luac_path.read_bytes()
    sh = build / "sk_payload_bin.h"
    with sh.open("w", newline="\n") as f:
        f.write("#ifndef SK_PAYLOAD_BIN_H\n#define SK_PAYLOAD_BIN_H\n")
        f.write("static const unsigned char g_sk_boot[] = {" + ",".join(map(str, boot_bytes)) + "};\n")
        f.write(f"static const unsigned int g_sk_boot_len = {len(boot_bytes)};\n")
        f.write("static const unsigned char g_sk_luac[] = {" + ",".join(map(str, luac_bytes)) + "};\n")
        f.write(f"static const unsigned int g_sk_luac_len = {len(luac_bytes)};\n#endif\n")
    print(f"embedded script payload boot={len(boot_bytes)} luac={len(luac_bytes)} bytes")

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
