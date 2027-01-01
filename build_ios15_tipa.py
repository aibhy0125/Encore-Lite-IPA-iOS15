#!/usr/bin/env python3
#!/usr/bin/env python3
"""Cross-compile Encore-Lite-IPA-iOS15 and package a TrollStore-ready .tipa (with EncoreSideLoadFix.dylib)."""
import concurrent.futures, os, plistlib, shutil, subprocess, sys, zipfile, hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO = ROOT
TC = Path(os.environ.get('LLVM_TOOLCHAIN', '/usr/lib/llvm-14'))
_clang_in_tc = TC / 'bin' / 'clang++'
CLANGXX = str(_clang_in_tc) if _clang_in_tc.exists() else (shutil.which('clang++-14') or shutil.which('clang++') or 'clang++')
SDK = os.environ.get('IOS_SDK', '')
if not SDK:
    raise SystemExit('请先设置 IOS_SDK 指向 iPhoneOS SDK（例如 export IOS_SDK=/path/to/iPhoneOS16.5.sdk）')
LDID = os.environ.get('LDID') or shutil.which('ldid')
if not LDID:
    raise SystemExit('未找到 ldid，请安装 ldid 或设置 LDID 环境变量')
_info = plistlib.loads((REPO / 'Tools/Theos/Resources/Info.plist').read_bytes())
VERSION = _info['CFBundleShortVersionString']

BUILD = REPO / '.build-tipa'
if BUILD.exists():
    shutil.rmtree(BUILD)
APP = BUILD / 'Payload' / 'EncoreIPA.app'
for d in (APP, BUILD / 'obj', BUILD / 'fix', BUILD / 'dist', BUILD / 'logs'):
    d.mkdir(parents=True, exist_ok=True)

env = dict(os.environ)
if (TC / 'lib').is_dir():
    env['LD_LIBRARY_PATH'] = f'{TC}/lib:' + env.get('LD_LIBRARY_PATH', '')

COMMON = [
    f'--target=arm64-apple-ios15.0', f'-isysroot', SDK, f'-B{TC}/bin',
    '-O2', '-fobjc-arc', '-std=c++17', '-stdlib=libc++', '-fuse-ld=lld',
    f'-I{REPO}/Native', f'-I{REPO}/Native/Core', f'-I{REPO}/ObjC',
]

CPP_SRCS = [
    'Native/Core/rewrite.cpp',
    'Native/Image.cpp',
    'Native/Core/exports.cpp',
    'Native/Core/fixups.cpp',
    'Native/Core/ipa.cpp',
    'Native/Core/metallib.cpp',
    'Native/Core/processor.cpp',
]
MM_SRCS = [
    'Native/ELBridge.mm',
    'Native/Target.mm',
    'ObjC/ZipIO.mm',
    'ObjC/SignFix.mm',
    'ObjC/ComponentUpdater.mm',
    'ObjC/JobRunner.mm',
]
M_SRCS = [
    'ObjC/TraceLog.m',
    'ObjC/ViewController.m',
    'ObjC/AppDelegate.m',
    'ObjC/main.m',
]

def run_cmd(cmd, logname):
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
    (BUILD / 'logs' / logname).write_text('CMD: ' + ' '.join(cmd) + '\n\nSTDOUT:\n' + r.stdout + '\nSTDERR:\n' + r.stderr)
    return r.returncode, r.stdout, r.stderr

def compile_item(src_rel, kind):
    src = REPO / src_rel
    obj = BUILD / 'obj' / (Path(src_rel).name + '.o')
    if kind == 'm':
        cmd = [CLANGXX, '--target=arm64-apple-ios15.0', '-isysroot', SDK, f'-B{TC}/bin', '-O2', '-fobjc-arc',
               f'-I{REPO}/ObjC', f'-I{REPO}/Native', f'-I{REPO}/Native/Core', '-c', str(src), '-o', str(obj)]
    else:
        cmd = [CLANGXX] + COMMON + ['-c', str(src), '-o', str(obj)]
    rc, out, err = run_cmd(cmd, src.name + '.log')
    return src_rel, obj, rc, err

all_tasks = [(s, 'cxx') for s in CPP_SRCS] + [(s, 'mm') for s in MM_SRCS] + [(s, 'm') for s in M_SRCS]
objs_map = {}
failures = []
print('== Compiling app sources in parallel (x4)...', flush=True)
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
    futs = [ex.submit(compile_item, rel, k) for rel, k in all_tasks]
    for fut in concurrent.futures.as_completed(futs):
        rel, obj, rc, err = fut.result()
        if rc == 0:
            print(f'  [OK] {rel}', flush=True)
            objs_map[rel] = str(obj)
        else:
            print(f'  [FAIL] {rel}\n{err[-3000:]}', flush=True)
            failures.append(rel)
if failures:
    print('BUILD ABORTED due to compile errors:', failures)
    sys.exit(1)

ordered_objs = [objs_map[s] for s, _ in all_tasks]
print('== Linking EncoreIPA...', flush=True)
link_cmd = [CLANGXX] + COMMON + ordered_objs + [
    '-o', str(APP / 'EncoreIPA'),
    '-framework', 'UIKit', '-framework', 'Foundation', '-framework', 'CoreFoundation', '-framework', 'CoreGraphics',
    '-framework', 'UniformTypeIdentifiers', '-framework', 'CryptoKit', '-framework', 'QuartzCore',
    '-lz', '-lcompression',
]
rc, out, err = run_cmd(link_cmd, 'link_main.log')
if rc != 0:
    print('LINK FAILED:\n', err[-4000:])
    sys.exit(1)
subprocess.run([LDID, '-S', str(APP / 'EncoreIPA')], check=True)
print('  [OK] EncoreIPA linked & signed', flush=True)

print('== Building EncoreSideLoadFix.dylib...', flush=True)
slf_cmd = [CLANGXX] + COMMON + [
    '-Wno-deprecated-declarations', '-dynamiclib', '-install_name', '@rpath/EncoreSideLoadFix.dylib',
    str(REPO / 'ObjC/EncoreSideLoadFix.mm'), str(REPO / 'ObjC/EncoreVisualFix.mm'), '-o', str(BUILD / 'fix/EncoreSideLoadFix.dylib'),
    '-Wno-unused-function',
    '-framework', 'UIKit', '-framework', 'Foundation', '-framework', 'CoreFoundation',
    '-framework', 'CoreGraphics', '-framework', 'Security',
]
rc, out, err = run_cmd(slf_cmd, 'link_slf.log')
if rc != 0:
    print('SLF LINK FAILED:\n', err[-4000:])
    sys.exit(1)
subprocess.run([LDID, '-S', str(BUILD / 'fix/EncoreSideLoadFix.dylib')], check=True)
print('  [OK] EncoreSideLoadFix.dylib built & signed', flush=True)

print('== Copying resources...', flush=True)
shutil.copy2(REPO / 'Tools/Theos/Resources/Info.plist', APP / 'Info.plist')
shutil.copy2(REPO / 'Tools/Theos/Resources/PrivacyInfo.xcprivacy', APP / 'PrivacyInfo.xcprivacy')
for p in (REPO / 'Tools/Theos/Resources').glob('*.png'):
    shutil.copy2(p, APP / p.name)
shutil.copy2(REPO / 'Resources/Components.xz', APP / 'Components.xz')
shutil.copy2(REPO / 'Resources/Components.json', APP / 'Components.json')
shutil.copy2(BUILD / 'fix/EncoreSideLoadFix.dylib', APP / 'EncoreSideLoadFix.dylib')
assert not (APP / 'EncoreDiag.dylib').exists()

ipa = BUILD / 'dist' / f'Encore-IPA-{VERSION}-iOS15-TrollStore.ipa'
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

OUTDIR = ROOT / 'dist'
OUTDIR.mkdir(parents=True, exist_ok=True)
tipa = OUTDIR / f'Encore-IPA-{VERSION}-iOS15-TrollStore.tipa'
shutil.copy2(ipa, tipa)
h = hashlib.sha256(tipa.read_bytes()).hexdigest()
(tipa.parent / (tipa.name + '.sha256')).write_text(f'{h}  {tipa.name}\n')
print(f'BUILD SUCCESS: {tipa} ({tipa.stat().st_size} bytes) sha256={h}', flush=True)
