#!/usr/bin/env python3
"""Compile the tiny GG LuaJ bridge class and turn it into an in-memory DEX.

Only LuaBridge.class is fed to D8. The luaj/Application stubs are compile-time
only and must never be bundled into the dex, otherwise the child classloader
would shadow GG's own LuaJ classes.
"""
import argparse
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parent.parent
HERE = ROOT / "tools" / "lua_bridge"


def run(cmd, cwd=None):
    print("+", " ".join(str(x) for x in cmd))
    subprocess.run([str(x) for x in cmd], cwd=cwd, check=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--d8", default=os.environ.get("GGX_D8_JAR") or
                    r"C:/Users/liwan/.workbuddy/tools/buildtools/android-14/lib/d8.jar")
    ap.add_argument("--javac", default=shutil.which("javac") or "javac")
    ap.add_argument("--out", default=str(ROOT / "build" / "ggx_lua_bridge.dex"))
    args = ap.parse_args()

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    stage = ROOT / "build" / "lua_bridge"
    if stage.exists():
        shutil.rmtree(stage)
    classes = stage / "classes"
    dexout = stage / "dex"
    classes.mkdir(parents=True)
    dexout.mkdir(parents=True)

    sources = [
        HERE / "stubs" / "luaj" / "ap.java",
        HERE / "stubs" / "luaj" / "LuaValue.java",
        HERE / "stubs" / "luaj" / "LuaString.java",
        HERE / "stubs" / "luaj" / "lib" / "VarArgFunction.java",
        HERE / "src" / "com" / "ggx" / "LuaBridge.java",
    ]
    run([args.javac, "-source", "8", "-target", "8", "-encoding", "UTF-8",
         "-d", str(classes)] + [str(s) for s in sources])

    bridge_class = classes / "com" / "ggx" / "LuaBridge.class"
    run(["java", "-cp", args.d8, "com.android.tools.r8.D8",
         "--release", "--min-api", "26", "--output", str(dexout), str(bridge_class)])
    produced = dexout / "classes.dex"
    if not produced.exists():
        raise SystemExit("D8 did not produce classes.dex")
    shutil.copyfile(produced, out)
    print("LuaBridge dex:", out, out.stat().st_size, "bytes")


if __name__ == "__main__":
    main()
