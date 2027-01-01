#!/usr/bin/env python3
"""Device runtime builder wrapper for Xiaomi Pad 6 Pro (liuqin, iPadOS 27.0.1).

Runs UniXNU's build-boot-runtime.py first (handling Turnip/Metal, Audio HAL,
Bluetooth, AppSync, and base xpc/launchd.plist), then runs
scripts/stage-apple-auth-store.py LAST on top of the resulting gpuaddon.bin
and owner-trust.bundle so xpc/launchd.plist ALWAYS retains BOTH Bluetooth +
iconservicesagent overrides AND /System/Library/LaunchDaemons/org.unixnu.anisetted.plist.
"""
import argparse
import json
import os
import subprocess
import sys
from pathlib import Path


def resolve_device_root(request: dict) -> Path:
    for candidate in (request.get('device'), os.environ.get('UNIXNU_DEVICE')):
        if candidate:
            p = Path(candidate).expanduser().resolve()
            if (p / 'scripts/stage-apple-auth-store.py').is_file():
                return p
    return Path(__file__).resolve().parents[1]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--request', type=Path, required=True)
    args = parser.parse_args()

    request_path = args.request.resolve()
    request = json.loads(request_path.read_text(encoding='utf-8'))
    tree = Path(request['tree']).resolve()
    out = Path(request['output']).resolve()
    page_size = int(request.get('page_size') or os.environ.get('UNIXNU_PAGE_SIZE', '16384'))

    # 1. Run UniXNU's standard boot runtime builder (cold or cached --gpu-addon).
    subprocess.run(
        [sys.executable, str(tree / 'scripts/build-boot-runtime.py'), '--request', str(request_path)],
        cwd=str(tree),
        check=True,
    )

    report_path = out / 'generated.json'
    if not report_path.is_file():
        raise SystemExit(f'build-boot-runtime.py did not produce {report_path}')
    generated = json.loads(report_path.read_text(encoding='utf-8'))

    in_addon = generated.get('gpu_addon')
    in_trust = generated.get('trust_cache')
    if not in_addon or not in_trust:
        raise SystemExit(f'generated.json missing gpu_addon or trust_cache: {generated}')

    # 2. Stage AppleAuthStore + LiuqinAudioSession.dylib + merged xpc/launchd.plist LAST.
    out_addon = out / 'liuqin-final-gpuaddon.bin'
    out_trust = out / 'liuqin-final-owner-trust.bundle'
    work_dir = out / 'apple-auth-store-work'
    cache_env = os.environ.get('UNIXNU_ANISETTED_CACHE', '').strip()
    cache_dir = Path(cache_env).expanduser().resolve() if cache_env else (out / 'anisetted-deps')

    device_root = resolve_device_root(request)
    subprocess.run(
        [
            sys.executable, str(device_root / 'scripts/stage-apple-auth-store.py'),
            '--unixnu', str(tree),
            '--in-addon', str(in_addon),
            '--in-trust', str(in_trust),
            '--out-addon', str(out_addon),
            '--out-trust', str(out_trust),
            '--work-dir', str(work_dir),
            '--cache-dir', str(cache_dir),
            '--target', 'arm64e-apple-ios27.0',
            '--pagesize', str(page_size),
        ],
        cwd=str(tree),
        check=True,
    )

    generated['gpu_addon'] = str(out_addon)
    generated['trust_cache'] = str(out_trust)
    report_path.write_text(json.dumps(generated, indent=2) + '\n', encoding='utf-8')
    print(f'build-liuqin-runtime: finalized {out_addon} + {out_trust}', flush=True)


if __name__ == '__main__':
    main()
