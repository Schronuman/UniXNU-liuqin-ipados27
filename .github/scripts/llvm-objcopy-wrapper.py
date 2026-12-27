#!/usr/bin/env python3
"""Compatibility wrapper for llvm-objcopy on macOS.

LLVM 18/19 implement --remove-section for Mach-O, but --globalize-symbol
was only added for Mach-O in LLVM 20.  This wrapper runs the real
llvm-objcopy without --globalize-symbol, then sets N_EXT on the named
symbols in the resulting Mach-O object.  All other invocations pass through
unchanged.
"""

import os
import struct
import subprocess
import sys
from pathlib import Path

MACHO64_MAGIC = 0xFEEDFACF
MH_OBJECT = 1
LC_SYMTAB = 0x2
N_EXT = 0x1


def fail(message):
    print(f"llvm-objcopy wrapper: {message}", file=sys.stderr)
    raise SystemExit(1)


def split_args(args):
    globalize = []
    passthrough = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--globalize-symbol":
            if i + 1 >= len(args):
                fail("--globalize-symbol requires a value")
            globalize.append(args[i + 1])
            i += 2
            continue
        if arg.startswith("--globalize-symbol="):
            globalize.append(arg.split("=", 1)[1])
            i += 1
            continue
        passthrough.append(arg)
        i += 1
    return globalize, passthrough


def patch_macho(path, symbols):
    data = bytearray(path.read_bytes())
    if len(data) < 32:
        fail(f"{path}: too short to be a Mach-O object")

    magic = struct.unpack_from("<I", data, 0)[0]
    if magic != MACHO64_MAGIC:
        fail(f"{path}: not a 64-bit little-endian Mach-O object")
    _, _, filetype, ncmds, _, _, _ = struct.unpack_from("<IIIIIII", data, 4)
    if filetype != MH_OBJECT:
        fail(f"{path}: expected MH_OBJECT, got filetype {filetype}")

    offset = 32
    symtab = None
    for _ in range(ncmds):
        if offset + 8 > len(data):
            fail(f"{path}: truncated load command")
        command, command_size = struct.unpack_from("<II", data, offset)
        if command_size < 8:
            fail(f"{path}: invalid load command size {command_size}")
        if command == LC_SYMTAB:
            if offset + 24 > len(data):
                fail(f"{path}: truncated LC_SYMTAB")
            symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", data, offset + 8)
            symtab = (symoff, nsyms, stroff, strsize)
            break
        offset += command_size

    if symtab is None:
        fail(f"{path}: LC_SYMTAB not found")

    symoff, nsyms, stroff, strsize = symtab
    if symoff + nsyms * 16 > len(data) or stroff + strsize > len(data):
        fail(f"{path}: symbol or string table is out of bounds")

    targets = set(symbols)
    found = set()
    for index in range(nsyms):
        entry = symoff + index * 16
        string_index = struct.unpack_from("<I", data, entry)[0]
        if string_index == 0 or string_index >= strsize:
            continue
        name_start = stroff + string_index
        name_end = data.find(b"\0", name_start, stroff + strsize)
        if name_end < 0:
            continue
        try:
            name = data[name_start:name_end].decode("utf-8")
        except UnicodeDecodeError:
            continue
        if name in targets:
            data[entry + 4] = data[entry + 4] | N_EXT
            found.add(name)

    missing = targets - found
    if missing:
        fail(f"{path}: symbols not found: {', '.join(sorted(missing))}")

    path.write_bytes(data)


def main():
    args = sys.argv[1:]
    real = Path(__file__).resolve().with_name("llvm-objcopy.real")
    if not real.is_file():
        fail(f"real binary not found at {real}")

    globalize, passthrough = split_args(args)
    if not globalize:
        os.execv(str(real), [str(real)] + args)

    file_args = [arg for arg in passthrough if not arg.startswith("-")]
    if len(file_args) < 2:
        # Not a form this wrapper understands; let the real tool report it.
        os.execv(str(real), [str(real)] + args)

    input_path = Path(file_args[-2])
    output_path = Path(file_args[-1])
    try:
        with input_path.open("rb") as stream:
            magic = struct.unpack("<I", stream.read(4))[0]
    except (OSError, struct.error):
        magic = None

    if magic != MACHO64_MAGIC:
        # Non-Mach-O inputs (e.g. ELF or COFF) may already support
        # --globalize-symbol in the real llvm-objcopy.
        os.execv(str(real), [str(real)] + args)

    result = subprocess.run([str(real)] + passthrough, check=False)
    if result.returncode != 0:
        raise SystemExit(result.returncode)

    try:
        patch_macho(output_path, globalize)
    except OSError as exc:
        fail(f"{output_path}: {exc}")


if __name__ == "__main__":
    main()
