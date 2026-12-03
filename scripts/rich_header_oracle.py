# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Independent stdlib oracle for real MSVC-linked Rich Header smoke artifacts."""

import hashlib
import struct


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def rotate_left(value, count):
    count %= 32
    return ((value << count) | (value >> ((32 - count) % 32))) & 0xffffffff


def pe_headers(image):
    require(len(image) >= 64 and image[:2] == b"MZ", "oracle: missing DOS header")
    pe = struct.unpack_from("<I", image, 0x3c)[0]
    require(64 <= pe <= 1024 * 1024 and pe + 24 <= len(image), "oracle: invalid PE offset")
    require(image[pe:pe + 4] == b"PE\0\0", "oracle: missing PE signature")
    optional = pe + 24
    optional_size = struct.unpack_from("<H", image, pe + 20)[0]
    require(optional_size >= 68 and optional + optional_size <= len(image),
            "oracle: truncated optional header")
    require(struct.unpack_from("<H", image, optional)[0] in (0x10b, 0x20b),
            "oracle: unsupported optional header")
    return pe, optional + 64


def rich_regions(image, pe):
    """Find checksum-authenticated records, not incidental literal Rich strings."""
    regions = []
    for trailer in range(64, pe - 7, 4):
        if image[trailer:trailer + 4] != b"Rich":
            continue
        key = struct.unpack_from("<I", image, trailer + 4)[0]
        for start in range(64, trailer - 15, 4):
            if (trailer - start - 16) % 8:
                continue
            header = struct.unpack_from("<4I", image, start)
            if tuple(word ^ key for word in header) != (0x536e6144, 0, 0, 0):
                continue
            total = start
            for index, byte in enumerate(memoryview(image)[:start]):
                if not 0x3c <= index < 0x40:
                    total += rotate_left(byte, index)
            for offset in range(start + 16, trailer, 8):
                compid, count = struct.unpack_from("<2I", image, offset)
                total += rotate_left(compid ^ key, count ^ key)
            if total & 0xffffffff == key:
                regions.append((start, trailer + 8))
    return regions


def pe_checksum(image, checksum_offset):
    """Internet-style 16-bit word sum, followed by the PE byte-length addition."""
    total = 0
    for offset in range(0, len(image), 2):
        if checksum_offset <= offset < checksum_offset + 4:
            continue
        word = image[offset]
        if offset + 1 < len(image):
            word |= image[offset + 1] << 8
        total += word
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (total + len(image)) & 0xffffffff


def compare_stripped(source, delivered, *, checksum_required):
    """Require a genuine positive transform and exact preservation everywhere else."""
    require(len(source) == len(delivered), "Rich stripping changed the file size")
    pe, checksum_offset = pe_headers(source)
    require(pe_headers(delivered) == (pe, checksum_offset), "Rich stripping moved PE headers")
    regions = rich_regions(source, pe)
    require(len(regions) == 1,
            f"positive MSVC fixture needs exactly one genuine Rich record, found {len(regions)}")
    start, end = regions[0]
    require(not rich_regions(delivered, pe), "delivered image still has a valid Rich record")
    require(not any(memoryview(delivered)[start:end]), "Rich record was not completely zeroed")
    original_checksum = struct.unpack_from("<I", source, checksum_offset)[0]
    actual_checksum = struct.unpack_from("<I", delivered, checksum_offset)[0]
    require(bool(original_checksum) == checksum_required,
            "MSVC fixture did not exercise the requested zero/nonzero checksum profile")
    if original_checksum:
        require(original_checksum == pe_checksum(source, checksum_offset), "source PE checksum is invalid")
        require(actual_checksum == pe_checksum(delivered, checksum_offset), "stripped PE checksum is invalid")
    else:
        require(actual_checksum == 0, "stripping changed a zero PE checksum")
    original, result = memoryview(source), memoryview(delivered)
    for first, last in ((0, start), (end, checksum_offset), (checksum_offset + 4, len(source))):
        require(original[first:last] == result[first:last],
                f"Rich stripping changed bytes outside its record/checksum in [{first}, {last})")
    return {"bytes": len(source), "rich_offset": start, "rich_bytes": end - start,
            "checksum_offset": checksum_offset, "source_checksum": original_checksum,
            "delivered_checksum": actual_checksum,
            "source_sha256": hashlib.sha256(source).hexdigest(),
            "delivered_sha256": hashlib.sha256(delivered).hexdigest()}
