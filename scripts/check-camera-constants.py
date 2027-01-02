#!/usr/bin/env python3
"""Static guard for SM8475 (liuqin) QcomCamera constants and safe board defaults."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
CPP = ROOT / 'drivers/QcomCamera/QcomCamera.cpp'
HDR = ROOT / 'drivers/QcomCamera/QcomCamera.h'
BOARD = ROOT / 'board.toml'


def main() -> int:
    cpp = CPP.read_text(encoding='utf-8')
    hdr = HDR.read_text(encoding='utf-8')
    board = BOARD.read_text(encoding='utf-8')

    required_cpp = [
        'kCamCc = 0x0ade0000',
        'kCci0 = 0x0ac15000',
        'kGdscTitanTop = 0x131dc',
        'kCsid0 = 0x0acb7000',
        'kVfe0 = 0x0ac62000',
        'kPinAvdd = 52',
        'kPinMclk = 102',
        'kPinReset = 126',
        'NativeSandboxGrantProcess',
        'liuqin_camera_probe',
    ]
    required_hdr = [
        'kCameraSensorId = 0x38e1',
        'kCameraWidth = 4080',
        'kCameraHeight = 3060',
        'kCameraStride = 5104',
    ]
    forbidden = [
        '0x0ac7b000',
        '0x0ac16000',
        '0x1134c',
        '0x14058',
        '0x3107',
        '0xc658',
        '0xd154',
        '0x563244',
    ]

    errors = []
    for needle in required_cpp:
        if needle not in cpp:
            errors.append(f'QcomCamera.cpp missing required constant: {needle}')
    for needle in required_hdr:
        if needle not in hdr:
            errors.append(f'QcomCamera.h missing required constant: {needle}')
    for needle in forbidden:
        if needle in cpp or needle in hdr:
            errors.append(f'Forbidden SM8550 constant present: {needle}')
    if 'cam=1' in board:
        errors.append('board.toml must not enable cam=1 by default')
    if 'native-ufs-partition=darwin' in board:
        errors.append('board.toml must not contain VM-only native-ufs-partition=darwin')

    if errors:
        for err in errors:
            print(f'FAIL: {err}', file=sys.stderr)
        return 1
    print('PASS: SM8475 camera constants verified and board.toml remains safe')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
