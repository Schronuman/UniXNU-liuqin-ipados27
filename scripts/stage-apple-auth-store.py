#!/usr/bin/env python3
"""Build and stage UniXNU-AppleAuthStore (libunixnu_apple_auth_store.dylib,
unixnu-anisetted, merged xpc/launchd.plist, and trustcache CDHashes) into an
existing NGPUADD2 gpuaddon.bin and owner-trust.bundle.

The AppleAuthStore CDHashes are merged into the bundle's first module (module 0),
the only module the kernel's load_static_trust_cache() loads as kTCTypeStatic.
AMFI's ad-hoc trust-cache fast path queries the static trust cache first, so a
CDHash in module 0 is found before the appended engineering-module fallback."""
import argparse
import json
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path

DEVICE_ROOT = Path(__file__).resolve().parents[1]
AAS_ROOT = DEVICE_ROOT / 'apple-auth-store'


def parse_trust_bundle(data: bytes) -> list[bytearray]:
    """Split a trust bundle (bundle-ipsw-trust.py layout) into its version-2 modules."""
    if len(data) < 8:
        raise SystemExit('trust bundle too small')
    count, = struct.unpack_from('<I', data, 0)
    if not 0 < count <= 128 or count > (len(data) - 4) // 4:
        raise SystemExit('trust bundle has an invalid module count')
    starts = list(struct.unpack_from(f'<{count}I', data, 4))
    ends = starts[1:] + [len(data)]
    modules = []
    for index, (start, end) in enumerate(zip(starts, ends)):
        if start < 4 + count * 4 or start & 3 or end > len(data) or end < start or end - start < 24:
            raise SystemExit(f'trust bundle module {index} has invalid bounds')
        version, _uuid, entries = struct.unpack_from('<I16sI', data, start)
        if version != 2 or end - start != 24 + entries * 24:
            raise SystemExit(f'trust bundle module {index} is not an exact version-2 module')
        modules.append(bytearray(data[start:end]))
    return modules


def validate_trust_bundle(data: bytes) -> None:
    """Mirror DarwinBoot's ValidTrustCaches() so a bundle the loader refuses never ships."""
    modules = parse_trust_bundle(data)
    for index, module in enumerate(modules):
        entries, = struct.unpack_from('<I', module, 20)
        previous = None
        for entry in range(entries):
            at = 24 + entry * 24
            cdhash = bytes(module[at:at + 20])
            if not 1 <= module[at + 20] <= 4:
                raise SystemExit(f'trust bundle module {index} entry {entry} has an invalid hash type')
            if previous is not None and previous >= cdhash:
                raise SystemExit(f'trust bundle module {index} is not sorted by CDHash')
            previous = cdhash


def merge_cdhashes_into_static_module(data: bytes, cdhashes: list[str]) -> bytes:
    """Merge CDHashes into module 0 (kTCTypeStatic) instead of appending a module.

    load_static_trust_cache() loads only the first bundle module as kTCTypeStatic
    (CONFIG_SECOND_STATIC_TRUST_CACHE is not enabled); every later module becomes
    kTCTypeEngineering. The original module 0 bytes (version, UUID and all
    entries) are preserved; new entries use hashType 2, flags 0 and constraint
    category 0, exactly like trust-append-module.py, and are inserted in the
    strictly ascending CDHash order the loader's binary search requires.
    """
    modules = parse_trust_bundle(data)
    static = modules[0]
    entries, = struct.unpack_from('<I', static, 20)
    table = {}
    for entry in range(entries):
        at = 24 + entry * 24
        table[bytes(static[at:at + 20])] = bytes(static[at + 20:at + 24])
    for cdhash in cdhashes:
        raw = bytes.fromhex(cdhash)
        if len(raw) != 20:
            raise SystemExit(f'invalid CDHash: {cdhash}')
        table.setdefault(raw, bytes([2, 0, 0, 0]))
    ordered = sorted(table)
    module = struct.pack('<I16sI', 2, bytes(static[4:20]), len(ordered)) + b''.join(
        h + table[h] for h in ordered)
    modules[0] = bytearray(module)
    count = len(modules)
    cursor = 4 + 4 * count
    starts = []
    for module_bytes in modules:
        starts.append(cursor)
        cursor += len(module_bytes)
    bundle = struct.pack(f'<{count + 1}I', count, *starts) + b''.join(bytes(m) for m in modules)
    validate_trust_bundle(bundle)
    return bundle


def cdhash_of(path: Path, detached: Path | None = None) -> str:
    opts = ['--detached', str(detached)] if detached is not None else []
    subprocess.run(['codesign', '--verify', '--strict', *opts, str(path)], check=True)
    detail = subprocess.run(
        ['codesign', '--display', '--verbose=4', *opts, str(path)],
        check=True, capture_output=True, text=True,
    ).stderr
    match = re.search(r'^CDHash=([0-9a-f]{40})$', detail, re.M)
    if not match:
        raise SystemExit(f'no CDHash for {path}')
    return match.group(1)


def extract_addon_entry(addon_path: Path, target_name: str) -> bytes | None:
    data = addon_path.read_bytes()
    if data[:8] != b'NGPUADD2' or len(data) < 24:
        raise SystemExit(f'invalid NGPUADD2 addon: {addon_path}')
    count = struct.unpack_from('<I', data, 8)[0]
    at = 24
    for _ in range(count):
        plen, _mode, size, packed = struct.unpack_from('<IIQQ', data, at)
        at += 24
        name = data[at:at + plen - 1].decode('utf-8')
        at += (plen + 7) & ~7
        body = zlib.decompress(data[at:at + packed])
        if len(body) != size:
            raise SystemExit(f'corrupt NGPUADD2 entry {name}')
        at += (packed + 7) & ~7
        if name == target_name:
            return body
    return None


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--unixnu', type=Path, required=True, help='UniXNU core repository root')
    parser.add_argument('--in-addon', type=Path, required=True, help='Input gpuaddon.bin')
    parser.add_argument('--in-trust', type=Path, required=True, help='Input owner-trust.bundle')
    parser.add_argument('--out-addon', type=Path, required=True, help='Output gpuaddon.bin')
    parser.add_argument('--out-trust', type=Path, required=True, help='Output owner-trust.bundle')
    parser.add_argument('--work-dir', type=Path, required=True, help='Scratch staging directory')
    parser.add_argument('--cache-dir', type=Path, default=None, help='Persistent cache directory for MbedTLS/apple-auth static libs')
    parser.add_argument('--target', default='arm64e-apple-ios27.0', help='Clang target triple')
    parser.add_argument('--pagesize', type=int, default=16384, choices=(4096, 16384), help='Codesign page size')
    args = parser.parse_args()

    unixnu = args.unixnu.resolve()
    in_addon = args.in_addon.resolve()
    in_trust = args.in_trust.resolve()
    out_addon = args.out_addon.resolve()
    out_trust = args.out_trust.resolve()
    work = args.work_dir.resolve()
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True, exist_ok=True)
    out_addon.parent.mkdir(parents=True, exist_ok=True)
    out_trust.parent.mkdir(parents=True, exist_ok=True)

    cache_dir = (args.cache_dir or (work / 'anisetted-cache')).resolve()
    cache_dir.mkdir(parents=True, exist_ok=True)

    compat_out = work / 'compat'
    subprocess.run([
        sys.executable, str(AAS_ROOT / 'scripts/build-compat.py'),
        '--output', str(compat_out),
        '--target', args.target,
        '--pagesize', str(args.pagesize),
    ], check=True)
    dylib = compat_out / 'lib/libunixnu_apple_auth_store.dylib'
    dylib_cdhash = cdhash_of(dylib)

    # Also build & sign hal/LiuqinAudioSession.m into /usr/lib/LiuqinAudioSession.dylib
    # so third-party apps get AVAudioSession buffer clamping (-66681 fix) and iPad
    # non-classic fullscreen sizing on both cache-hit and cache-miss CI builds.
    sdk = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()
    audio_sess_src = DEVICE_ROOT / 'hal/LiuqinAudioSession.m'
    audio_sess_dylib = compat_out / 'lib/LiuqinAudioSession.dylib'
    subprocess.run([
        'xcrun', 'clang',
        '-target', args.target,
        '-isysroot', sdk,
        '-dynamiclib', '-O2', '-g0', '-fobjc-arc',
        '-Wall', '-Wextra', '-Wno-deprecated-declarations', '-Wno-undeclared-selector',
        '-Wl,-not_for_dyld_shared_cache',
        '-install_name', '/usr/lib/LiuqinAudioSession.dylib',
        str(audio_sess_src),
        '-framework', 'Foundation',
        '-o', str(audio_sess_dylib),
    ], check=True)
    audio_sess_dylib.chmod(0o755)
    subprocess.run([
        'codesign', '--force', '--sign', '-',
        '--pagesize', str(args.pagesize),
        '--identifier', 'org.unixnu.liuqin.audio-session',
        str(audio_sess_dylib),
    ], check=True)
    audio_sess_cdhash = cdhash_of(audio_sess_dylib)

    # Build & sign hal/LiuqinSensorsHID.c into /usr/lib/LiuqinSensorsHID.dylib
    # so backboardd gets virtual Apple Pencil (NT36532 240Hz stylus) and SLPI sensor HID bridges.
    sensors_hid_src = DEVICE_ROOT / 'hal/LiuqinSensorsHID.c'
    sensors_hid_dylib = compat_out / 'lib/LiuqinSensorsHID.dylib'
    subprocess.run([
        'xcrun', 'clang',
        '-target', args.target,
        '-isysroot', sdk,
        '-dynamiclib', '-O2', '-g0', '-fblocks',
        '-Wall', '-Wextra', '-Wno-deprecated-declarations', '-Wno-unused-parameter',
        '-Wl,-not_for_dyld_shared_cache',
        '-install_name', '/usr/lib/LiuqinSensorsHID.dylib',
        str(sensors_hid_src),
        '-framework', 'CoreFoundation',
        '-lobjc',
        '-o', str(sensors_hid_dylib),
    ], check=True)
    sensors_hid_dylib.chmod(0o755)
    subprocess.run([
        'codesign', '--force', '--sign', '-',
        '--pagesize', str(args.pagesize),
        '--identifier', 'org.unixnu.liuqin.sensors-hid',
        str(sensors_hid_dylib),
    ], check=True)
    sensors_hid_cdhash = cdhash_of(sensors_hid_dylib)

    libexec_dir = work / 'libexec'
    libexec_dir.mkdir(parents=True, exist_ok=True)
    daemon = libexec_dir / 'unixnu-anisetted'
    subprocess.run([
        sys.executable, str(AAS_ROOT / 'scripts/build-anisetted.py'),
        '--cache-dir', str(cache_dir),
        '--output', str(daemon),
        '--target', args.target,
        '--pagesize', str(args.pagesize),
        '--sign',
    ], check=True)
    daemon_cdhash = cdhash_of(daemon)

    # Also stage a CDHash-versioned path and launch it from launchd.plist:
    # persistent Data volumes (/private/var/ngpu on the darwin partition) can
    # retain an older /private/var/ngpu/apple-auth-store/libexec/unixnu-anisetted
    # that native_gpu_addon_install does not overwrite, causing AMFI to reject
    # the stale binary's CDHash with "unsuitable CT policy 0". A versioned path
    # is always newly created with the current binary while the original name
    # remains present for native_gpu_addon_mount()'s probe check.
    daemon_versioned_name = f'unixnu-anisetted-{daemon_cdhash[:8]}'
    daemon_versioned = libexec_dir / daemon_versioned_name
    shutil.copy2(daemon, daemon_versioned)
    daemon_versioned.chmod(0o755)

    sapd_bin = libexec_dir / 'unixnu-sapd'
    subprocess.run([
        sys.executable, str(AAS_ROOT / 'sapd/scripts/build-sapd.py'),
        '--cache-dir', str(cache_dir / 'unicorn-ios'),
        '--output', str(sapd_bin),
        '--pagesize', str(args.pagesize),
        '--sign',
    ], check=True)
    sapd_cdhash = cdhash_of(sapd_bin)

    fp_engines_dir = libexec_dir / 'unixnu-fp-engines'
    fp_engines_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run([
        sys.executable, str(AAS_ROOT / 'sapd/scripts/fetch-aoskit.py'),
        '--cache-dir', str(cache_dir / 'aoskit'),
        '--output', str(fp_engines_dir),
    ], check=True)
    subprocess.run([
        sys.executable, str(AAS_ROOT / 'sapd/scripts/fetch-fp-engines.py'),
        '--cache-dir', str(cache_dir / 'fp-engines'),
        '--output', str(fp_engines_dir),
    ], check=True)

    cdhashes = [dylib_cdhash, audio_sess_cdhash, sensors_hid_cdhash, daemon_cdhash, sapd_cdhash]
    addon_pairs = [
        'apple-auth-store/lib', str(compat_out / 'lib'),
        'apple-auth-store/libexec', str(libexec_dir),
    ]

    raw_launchd = extract_addon_entry(in_addon, 'xpc/launchd.plist')
    launchd_cdhash = None
    if raw_launchd is not None:
        merged = plistlib.loads(raw_launchd)
        launch_daemons = merged.setdefault('LaunchDaemons', {})
        job_plist = AAS_ROOT / 'anisetted/org.unixnu.anisetted.plist'
        ani_job = plistlib.loads(job_plist.read_bytes())
        ani_args = ani_job.get('ProgramArguments')
        if isinstance(ani_args, list) and ani_args and ani_args[0] == '/usr/libexec/unixnu-anisetted':
            ani_args[0] = f'/usr/libexec/{daemon_versioned_name}'
        launch_daemons['/System/Library/LaunchDaemons/org.unixnu.anisetted.plist'] = ani_job
        sapd_plist = AAS_ROOT / 'sapd/org.unixnu.sapd.plist'
        launch_daemons['/System/Library/LaunchDaemons/org.unixnu.sapd.plist'] = plistlib.loads(sapd_plist.read_bytes())
        # Match UniXNU-sheng/skip-setup: Metal IconRendering + CPU CoreImage avoids transparent 56 px Settings icons.
        icon_key = '/System/Library/LaunchDaemons/com.apple.iconservices.iconservicesagent.plist'
        icon_job = merged.get('LaunchDaemons', {}).get(icon_key)
        if isinstance(icon_job, dict):
            icon_env = icon_job.setdefault('EnvironmentVariables', {})
            icon_env['FORCE_SOFTWARE_RENDERER'] = '0'
            icon_env['CI_ENABLE_METAL_GPU'] = '0'
        # Allow spaceattributiond to load without ADT /filesystems/e-apfs so iPad Storage category sizing runs.
        sa_key = '/System/Library/LaunchDaemons/com.apple.spaceattributiond.plist'
        sa_job = merged.get('LaunchDaemons', {}).get(sa_key)
        if isinstance(sa_job, dict) and '_LimitLoadToDeviceTree' in sa_job:
            sa_job.pop('_LimitLoadToDeviceTree', None)
        # Prevent iOS/iPadOS 27 os_state AB-BA deadlock in locationd and cap respawn rate.
        loc_key = '/System/Library/LaunchDaemons/com.apple.locationd.plist'
        loc_job = merged.get('LaunchDaemons', {}).get(loc_key)
        if isinstance(loc_job, dict):
            loc_env = loc_job.setdefault('EnvironmentVariables', {})
            loc_env['OS_ACTIVITY_MODE'] = 'off'
            if not isinstance(loc_job.get('ThrottleInterval'), int) or loc_job['ThrottleInterval'] < 10:
                loc_job['ThrottleInterval'] = 10
        # Prevent mid-purchase Jetsam highwater kills on appstored when present in launchd.plist.
        appstored_key = '/System/Library/LaunchDaemons/com.apple.appstored.plist'
        appstored_job = merged.get('LaunchDaemons', {}).get(appstored_key)
        if isinstance(appstored_job, dict):
            jetsam = appstored_job.get('JetsamProperties')
            if isinstance(jetsam, dict):
                for jkey in ('ActiveHardMemoryLimit', 'ActiveSoftMemoryLimit', 'MemoryLimit'):
                    cur_lim = jetsam.get(jkey)
                    if isinstance(cur_lim, int) and 0 < cur_lim < 256:
                        jetsam[jkey] = 256
                if 'ActiveHardMemoryLimit' not in jetsam and 'MemoryLimit' not in jetsam:
                    jetsam['ActiveHardMemoryLimit'] = 256
        xpc_dir = work / 'xpc'
        xpc_dir.mkdir(parents=True, exist_ok=True)
        dst_plist = xpc_dir / 'launchd.plist'
        dst_sig = xpc_dir / 'launchd.plist.sig'
        dst_plist.write_bytes(plistlib.dumps(merged, fmt=plistlib.FMT_XML, sort_keys=False))
        subprocess.run(['plutil', '-convert', 'binary1', str(dst_plist)], check=True)
        subprocess.run([
            'codesign', '--force', '--sign', '-',
            '--pagesize', str(args.pagesize),
            '--digest-algorithm', 'sha256',
            '--identifier', 'org.unixnu.wifi.launchd-cache',
            '--detached', str(dst_sig),
            str(dst_plist),
        ], check=True)
        launchd_cdhash = cdhash_of(dst_plist, dst_sig)
        cdhashes.append(launchd_cdhash)
        addon_pairs.extend(['xpc', str(xpc_dir)])
    else:
        raise SystemExit(f'xpc/launchd.plist not found in input gpuaddon.bin ({in_addon}); refusing to ship without unixnu-anisetted LaunchDaemon')

    subprocess.run([
        sys.executable, str(unixnu / 'scripts/addon-add-dir.py'),
        str(in_addon), str(out_addon),
        *addon_pairs,
    ], check=True)

    # Merge the CDHashes into the kernel's static trust-cache module (module 0)
    # rather than appending a new engineering module: module 0 is the module
    # load_static_trust_cache() always loads as kTCTypeStatic, and AMFI's
    # ad-hoc signature fast path queries the static trust cache first.
    out_trust.write_bytes(merge_cdhashes_into_static_module(in_trust.read_bytes(), cdhashes))
    print(f'Merged {len(cdhashes)} CDHashes into the static trust cache module: {out_trust}')

    report = {
        'target': args.target,
        'pagesize': args.pagesize,
        'cdhashes': {
            'libunixnu_apple_auth_store.dylib': dylib_cdhash,
            'LiuqinAudioSession.dylib': audio_sess_cdhash,
            'LiuqinSensorsHID.dylib': sensors_hid_cdhash,
            'unixnu-anisetted': daemon_cdhash,
            'unixnu-sapd': sapd_cdhash,
            **({'xpc/launchd.plist': launchd_cdhash} if launchd_cdhash else {}),
        },
        'anisetted_exec': f'/usr/libexec/{daemon_versioned_name}',
        'out_addon': str(out_addon),
        'out_trust': str(out_trust),
    }
    (work / 'report.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(f'Staged AppleAuthStore ({len(cdhashes)} CDHashes): {out_addon}')


if __name__ == '__main__':
    main()
