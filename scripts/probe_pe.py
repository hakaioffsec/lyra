#!/usr/bin/env python3
# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Load the native Windows PE fixture at a relocated base and run its C oracle."""

import argparse
import ctypes
from pathlib import Path
import struct
import sys


ORACLE = "PE section probe: resources, TLS, unwind and pointers passed"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def image_layout(path):
    """Read only the DOS/COFF/optional fields needed for the reservation."""
    with path.open("rb") as source:
        size = source.seek(0, 2)
        source.seek(0)
        dos = source.read(64)
        require(len(dos) == 64 and dos[:2] == b"MZ", "not a DOS/PE image")
        pe_offset = struct.unpack_from("<I", dos, 60)[0]
        require(64 <= pe_offset <= size - 24, "invalid PE header offset")
        source.seek(pe_offset)
        coff = source.read(24)
        require(coff[:4] == b"PE\0\0", "invalid PE signature")
        machine = struct.unpack_from("<H", coff, 4)[0]
        optional_size, characteristics = struct.unpack_from("<HH", coff, 20)
        require(characteristics & 0x2000, "the probe requires a DLL, not an EXE")
        require(optional_size >= 64 and pe_offset + 24 + optional_size <= size,
                "truncated optional header")
        optional = source.read(64)
        magic = struct.unpack_from("<H", optional)[0]
        require(magic in (0x10B, 0x20B), "unsupported optional header magic")
        bits = 64 if magic == 0x20B else 32
        image_base = struct.unpack_from("<Q" if bits == 64 else "<I",
                                        optional, 24 if bits == 64 else 28)[0]
        image_size = struct.unpack_from("<I", optional, 56)[0]
        require(image_base > 0 and image_size > 0
                and image_base + image_size <= 1 << bits, "invalid image address range")
        require(image_base % 65536 == 0, "preferred ImageBase is not allocation-aligned")
        require(machine not in (0x8664, 0xAA64) or bits == 64, "invalid 64-bit optional header")
        return bits, image_base, image_size


def probe(path):
    require(sys.platform == "win32", "the PE runtime probe requires native Windows")
    bits, preferred_base, image_size = image_layout(path)
    require(ctypes.sizeof(ctypes.c_void_p) * 8 == bits,
            "Python and the DLL must have matching pointer widths")

    # WinAPI uses stdcall on x86; the exported Rust extern C oracle uses cdecl.
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t,
                                      ctypes.c_uint32, ctypes.c_uint32]
    kernel32.VirtualAlloc.restype = ctypes.c_void_p
    kernel32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]
    kernel32.VirtualFree.restype = ctypes.c_int32
    kernel32.LoadLibraryW.argtypes = [ctypes.c_wchar_p]
    kernel32.LoadLibraryW.restype = ctypes.c_void_p
    kernel32.GetProcAddress.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    kernel32.GetProcAddress.restype = ctypes.c_void_p
    kernel32.FreeLibrary.argtypes = [ctypes.c_void_p]
    kernel32.FreeLibrary.restype = ctypes.c_int32

    # Reserve (never commit or touch) exactly the DLL's preferred range. If it
    # is already occupied, the loader must still demonstrably choose elsewhere.
    reservation = kernel32.VirtualAlloc(preferred_base, image_size, 0x2000, 0x01)
    if not reservation:
        error = ctypes.get_last_error()
        if error != 487:  # ERROR_INVALID_ADDRESS: preferred range already occupied.
            raise ctypes.WinError(error)

    module = None
    try:
        require(not reservation or reservation == preferred_base,
                "VirtualAlloc did not reserve the requested preferred base")
        module = kernel32.LoadLibraryW(str(path))
        if not module:
            raise ctypes.WinError(ctypes.get_last_error())
        require(module != preferred_base, "DLL loaded without the required relocation")
        address = kernel32.GetProcAddress(module, b"pe_section_probe")
        if not address:
            raise ctypes.WinError(ctypes.get_last_error())
        entrypoint = ctypes.CFUNCTYPE(ctypes.c_uint32)(address)
        try:
            # Repeated calls also check that the shared probe leaves TLS usable.
            for _ in range(2):
                result = entrypoint()
                require(result == 0, f"PE section probe failed: {result}")
        finally:
            del entrypoint
    finally:
        # All Rust threads join before the oracle returns. Keep both the module
        # and our reservation alive until no code or TLS from the DLL is in use.
        try:
            if module and not kernel32.FreeLibrary(module):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            if reservation and not kernel32.VirtualFree(reservation, 0, 0x8000):
                raise ctypes.WinError(ctypes.get_last_error())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library", type=Path)
    args = parser.parse_args()
    probe(args.library.resolve())
    sys.stdout.buffer.write((ORACLE + "\n").encode("ascii"))


if __name__ == "__main__":
    main()
