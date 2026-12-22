#!/usr/bin/env python3
"""Build the generic GGHook dynamic-hook core for arm64-v8a only (single .so)."""
import argparse, os, subprocess, shutil
from pathlib import Path
ROOT=Path(__file__).resolve().parent
DIST=ROOT/'dist'; OBJ=ROOT/'build_obj'
def compiler(ndk):
    bindirs=list((Path(ndk)/'toolchains'/'llvm'/'prebuilt').glob('*/bin'))
    if not bindirs: raise SystemExit('NDK llvm bin not found')
    return bindirs[0]
def tool(bindir,name):
    for suffix in (('.cmd','.exe') if os.name=='nt' else ('',)):
        p=bindir/(name+suffix)
        if p.exists(): return p
    raise SystemExit(f'NDK tool not found: {bindir}/{name}')
def run(args): print('+',' '.join(str(x) for x in args)); subprocess.run([str(x) for x in args],check=True)
def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--ndk',default=os.environ.get('ANDROID_NDK_HOME') or os.environ.get('ANDROID_NDK_ROOT') or 'D:/android-ndk-r29'); a=ap.parse_args()
    b=compiler(a.ndk); clang=tool(b,'clang'); clangxx=tool(b,'clang++'); DIST.mkdir(parents=True,exist_ok=True); shutil.rmtree(OBJ,ignore_errors=True); OBJ.mkdir(parents=True)
    sh=ROOT/'third_party'/'shadowhook'/'src'; inc=[sh/'include',sh,sh/'arch'/'arm64',sh/'common',sh/'third_party'/'xdl',sh/'third_party'/'bsd',sh/'third_party'/'lss']
    srcs=[p for p in sh.rglob('*.c') if p.name!='sh_jni.c' and 'nothing' not in p.parts and 'arch/arm/' not in p.as_posix()]
    srcs += [p for p in (sh/'arch'/'arm64').glob('*.S')]
    objs=[]
    for i,p in enumerate(srcs):
        o=OBJ/('sh_%03d_%s.o'%(i,p.stem)); objs.append(o)
        args=[clang,'--target=aarch64-linux-android28','-O2','-fPIC','-std=c11','-ffunction-sections','-fdata-sections']+[x for d in inc for x in ('-I',str(d))]+['-c',str(p),'-o',str(o)]
        run(args)
    ao=OBJ/'gghook_agent.o'
    run([clangxx,'--target=aarch64-linux-android28','-O2','-fPIC','-std=c++17','-fvisibility=hidden','-ffunction-sections','-fdata-sections','-I',str(sh/'include'),'-c',str(ROOT/'gghook_agent.cpp'),'-o',str(ao)])
    out=DIST/'libgghook_agent.so'
    run([clangxx,'--target=aarch64-linux-android28','-O2','-shared','-static-libstdc++','-Wl,--gc-sections','-Wl,--exclude-libs,ALL','-Wl,--version-script='+str(ROOT/'gghook.map'),'-o',str(out)]+[str(x) for x in objs]+[str(ao),'-ldl','-llog'])
    # keep only the single ARM64 module in dist
    for p in DIST.glob('*'):
        if p.name!=out.name: p.unlink()
    print('built:',out)
if __name__=='__main__': main()
