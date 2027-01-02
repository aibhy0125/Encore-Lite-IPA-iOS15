#!/usr/bin/env python3
"""Cross-compile Encore-Lite-IPA-iOS15 (v0.5.7, iOS 15 / TrollStore, zero ElleKit).

Outputs a TrollStore-installable .tipa plus a .sha256 checksum file.

Required environment:
  IOS_SDK         Path to an iPhoneOS SDK (e.g. /path/to/iPhoneOS16.5.sdk)
Optional environment:
  LLVM_TOOLCHAIN  LLVM toolchain root containing bin/clang++ (default: /usr/lib/llvm-14)
  LDID            Path to ldid (default: `ldid` on PATH)

Before building, generate Resources/Components.xz and Resources/Components.json:
  python3 Tools/prepare_assets.py --download
or pass the official Encore-Lite 0.6.12 iphoneos-arm64 .deb via --deb.
"""
import concurrent.futures
import os
import plistlib
import shutil
import subprocess
import sys
import zipfile
import hashlib
from pathlib import Path

REPO = Path(__file__).resolve().parent
TC = Path(os.environ.get('LLVM_TOOLCHAIN', '/usr/lib/llvm-14'))
_clangxx_tc = TC / 'bin' / 'clang++'
CLANGXX = str(_clangxx_tc) if _clangxx_tc.exists() else (shutil.which('clang++-14') or shutil.which('clang++') or 'clang++')

SDK = os.environ.get('IOS_SDK', '')
if not SDK or not Path(SDK).is_dir():
    raise SystemExit('请设置环境变量 IOS_SDK 指向 iPhoneOS SDK（例如 export IOS_SDK=/path/to/iPhoneOS16.5.sdk）')
LDID = os.environ.get('LDID') or shutil.which('ldid')
if not LDID:
    raise SystemExit('未找到 ldid，请安装 ldid 或设置 LDID 环境变量')

_info = plistlib.loads((REPO / 'Tools/Theos/Resources/Info.plist').read_bytes())
VERSION = _info['CFBundleShortVersionString']
BUILD_NUM = str(_info['CFBundleVersion'])

if not (REPO / 'Resources/Components.xz').is_file() or not (REPO / 'Resources/Components.json').is_file():
    raise SystemExit('缺少 Resources/Components.xz / Components.json，请先运行: python3 Tools/prepare_assets.py --download')

BUILD = REPO / '.build-tipa'
if BUILD.exists():
    shutil.rmtree(BUILD)
APP = BUILD / 'Payload' / 'EncoreIPA.app'
for d in (APP, BUILD / 'obj', BUILD / 'BaseEnv', BUILD / 'dist', BUILD / 'logs'):
    d.mkdir(parents=True, exist_ok=True)

env = dict(os.environ)
if (TC / 'lib').is_dir():
    env['LD_LIBRARY_PATH'] = f'{TC}/lib:' + env.get('LD_LIBRARY_PATH', '')

COMMON = [
    '--target=arm64-apple-ios15.0', '-isysroot', SDK, f'-B{TC}/bin',
    '-O2', '-fobjc-arc', '-std=c++17', '-stdlib=libc++', '-Wno-deprecated-declarations',
    f'-I{REPO}/Native', f'-I{REPO}/Native/Core', f'-I{REPO}/ObjC',
]

# GPT logo fix build note: -fuse-ld=lld is Linux-only; macOS Apple clang rejects it.
if sys.platform != 'darwin':
    COMMON.append('-fuse-ld=lld')

def run_cmd(cmd, logname):
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    (BUILD / 'logs' / logname).write_text('CMD: ' + ' '.join(cmd) + '\n\nSTDOUT:\n' + r.stdout + '\nSTDERR:\n' + r.stderr)
    return r.returncode, r.stdout, r.stderr

# 1. Build libEncoreBaseEnv.dylib (embedded into exported apps by ELBridge.mm)
base_env_dylib = BUILD / 'BaseEnv' / 'libEncoreBaseEnv.dylib'
be_cmd = [
    CLANGXX, '--target=arm64-apple-ios15.0', '-isysroot', SDK, f'-B{TC}/bin',
    '-O2', '-fobjc-arc', '-std=c++17', '-stdlib=libc++', '-Wno-deprecated-declarations', '-dynamiclib',
    '-install_name', '@executable_path/Frameworks/libEncoreBaseEnv.dylib',
    str(REPO / 'ObjC/EncoreBaseEnv.mm'),
    str(REPO / 'ObjC/OfficialVisualFix.mm'),
    str(REPO / 'ObjC/PackSideTable.mm'),  # __enc_pack side-table reader (Claude pack fix)
    str(REPO / 'ObjC/ClaudeTouchFix.mm'),  # E1: ControlTaps + HostHitTest + HostingNudge in BaseEnv
    str(REPO / 'ObjC/PackPrewarm.mm'),  # prewarm trailing flags for all images (Claude writeImage audit)
    '-o', str(base_env_dylib),
    '-framework', 'Foundation', '-framework', 'UIKit', '-framework', 'Security',
    '-framework', 'CoreFoundation', '-framework', 'CoreGraphics', '-framework', 'QuartzCore',
]
if sys.platform != 'darwin':
    be_cmd.insert(1, '-fuse-ld=lld')
rc, out, err = run_cmd(be_cmd, 'BaseEnv_build.log')
if rc != 0:
    print('libEncoreBaseEnv.dylib build FAILED:\n', err[-8000:])
    sys.exit(1)
print(f'  [OK] libEncoreBaseEnv.dylib built ({base_env_dylib.stat().st_size} bytes)', flush=True)

# 2. Build converter app (exact source set used for 0.5.7 release)
CPP_SRCS = [
    'Native/Core/rewrite.cpp', 'Native/Core/exports.cpp', 'Native/Core/fixups.cpp',
    'Native/Core/ipa.cpp', 'Native/Core/metallib.cpp', 'Native/Core/processor.cpp',
]
MM_SRCS = [
    ('Native/Image.cpp', True), ('Native/Target.mm', False), ('Native/ELBridge.mm', False),
    ('ObjC/ZipIO.mm', False), ('ObjC/SignFix.mm', False), ('ObjC/ComponentUpdater.mm', False),
    ('ObjC/JobRunner.mm', False), ('ObjC/CarBake.mm', False),  # GPT logo fix
]
M_SRCS = ['ObjC/TraceLog.m', 'ObjC/ViewController.m', 'ObjC/AppDelegate.m', 'ObjC/main.m']

def compile_item(item):
    if isinstance(item, tuple):
        src_rel, force_objcxx = item
        obj = BUILD / 'obj' / (src_rel.replace('/', '_') + '.o')
        cmd = [CLANGXX] + COMMON
        if force_objcxx:
            cmd += ['-x', 'objective-c++']
        cmd += ['-c', str(REPO / src_rel), '-o', str(obj)]
    else:
        src_rel = item
        obj = BUILD / 'obj' / (src_rel.replace('/', '_') + '.o')
        if src_rel.endswith('.m'):
            cmd = [CLANGXX, '--target=arm64-apple-ios15.0', '-isysroot', SDK, f'-B{TC}/bin', '-O2', '-fobjc-arc',
                   '-Wno-deprecated-declarations', f'-I{REPO}/ObjC', f'-I{REPO}/Native', f'-I{REPO}/Native/Core',
                   '-c', str(REPO / src_rel), '-o', str(obj)]
        else:
            cmd = [CLANGXX] + COMMON + ['-c', str(REPO / src_rel), '-o', str(obj)]
    rc, out, err = run_cmd(cmd, Path(src_rel).name + '.log')
    return src_rel, obj, rc, err

all_items = list(CPP_SRCS) + MM_SRCS + M_SRCS
objs_map = {}
failures = []
print('== Compiling converter sources in parallel...', flush=True)
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
    futs = [ex.submit(compile_item, it) for it in all_items]
    for fut in concurrent.futures.as_completed(futs):
        rel, obj, rc, err = fut.result()
        if rc == 0:
            print(f'  [OK] {rel}', flush=True)
            objs_map[rel] = str(obj)
        else:
            print(f'  [FAIL] {rel}\n{err[-5000:]}', flush=True)
            failures.append(rel)
if failures:
    raise SystemExit(f'BUILD ABORTED due to compile errors: {failures}')

ordered_objs = [objs_map[it[0] if isinstance(it, tuple) else it] for it in all_items]
print('== Linking EncoreIPA...', flush=True)
link_cmd = [CLANGXX] + COMMON + ordered_objs + [
    '-o', str(APP / 'EncoreIPA'),
    '-framework', 'UIKit', '-framework', 'Foundation', '-framework', 'CoreFoundation', '-framework', 'CoreGraphics',
    '-framework', 'UniformTypeIdentifiers', '-framework', 'CryptoKit', '-framework', 'QuartzCore', '-framework', 'Security',
    '-lz', '-lcompression',
]
rc, out, err = run_cmd(link_cmd, 'link_main.log')
if rc != 0:
    raise SystemExit('LINK FAILED:\n' + err[-6000:])

subprocess.run([LDID, '-S', str(APP / 'EncoreIPA')], check=True)
print('  [OK] EncoreIPA linked & ad-hoc signed', flush=True)

# 3. Bundle & package
shutil.copy2(REPO / 'Tools/Theos/Resources/Info.plist', APP / 'Info.plist')
_d = plistlib.loads((APP / 'Info.plist').read_bytes())
_d['CFBundleShortVersionString'] = VERSION
_d['CFBundleVersion'] = BUILD_NUM
(APP / 'Info.plist').write_bytes(plistlib.dumps(_d))

shutil.copy2(REPO / 'Tools/Theos/Resources/PrivacyInfo.xcprivacy', APP / 'PrivacyInfo.xcprivacy')
for p in (REPO / 'Tools/Theos/Resources').glob('*.png'):
    shutil.copy2(p, APP / p.name)
shutil.copy2(REPO / 'Resources/Components.xz', APP / 'Components.xz')
shutil.copy2(REPO / 'Resources/Components.json', APP / 'Components.json')
shutil.copy2(base_env_dylib, APP / 'libEncoreBaseEnv.dylib')

ipa = BUILD / 'dist' / f'Encore-Lite-IPA-{VERSION}-iOS15-TrollStore.ipa'
src_root = BUILD / 'Payload'
with zipfile.ZipFile(ipa, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
    for root, dirs, files in os.walk(src_root):
        for f in sorted(files):
            full = os.path.join(root, f)
            rel = os.path.join('Payload', os.path.relpath(full, src_root))
            st = os.stat(full)
            zi = zipfile.ZipInfo(rel)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = (st.st_mode & 0xFFFF) << 16
            with open(full, 'rb') as fp:
                z.writestr(zi, fp.read())

DIST = REPO / 'dist'
DIST.mkdir(exist_ok=True)
tipa = DIST / f'Encore-IPA-{VERSION}-iOS15-TrollStore.tipa'
shutil.copy2(ipa, tipa)
h = hashlib.sha256(tipa.read_bytes()).hexdigest()
sha_file = DIST / (tipa.name + '.sha256')
sha_file.write_text(f'{h}  {tipa.name}\n')
print(f'BUILD SUCCESS: {tipa} ({tipa.stat().st_size} bytes)\nSHA256: {h}', flush=True)
