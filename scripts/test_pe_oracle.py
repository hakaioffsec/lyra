# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Focused stdlib regressions for the independent PE byte oracle."""

import struct
import unittest

from pe_oracle import (CANONICAL_NAMES, check_section_report, compare_section_names,
                       compare_stripped, pe_headers, pe_sections)


def checksum(image):
    _, offset = pe_headers(image)
    image[offset:offset + 4] = b"\0" * 4
    padded = bytes(image) + (b"\0" if len(image) % 2 else b"")
    value = sum(struct.unpack("<" + "H" * (len(padded) // 2), padded))
    value = (value & 0xffff) + (value >> 16)
    value = (value & 0xffff) + (value >> 16)
    struct.pack_into("<I", image, offset, value + len(image))


def sample(names, *, rich=False, checked=False, pe32=False):
    image = bytearray(2049)  # Exercise the final odd checksum byte as well.
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3c, 128)
    image[128:132] = b"PE\0\0"
    struct.pack_into("<H", image, 134, len(names))
    optional_size = 224 if pe32 else 240
    struct.pack_into("<H", image, 148, optional_size)
    struct.pack_into("<H", image, 152, 0x10b if pe32 else 0x20b)
    table = 152 + optional_size
    for index, name in enumerate(names):
        if len(name) != 8:
            raise ValueError("test names must be exactly eight bytes")
        image[table + index * 40:table + index * 40 + 8] = name
        struct.pack_into("<I", image, table + index * 40 + 12, 0x1000 * (index + 1))
    image[-1] = 0x79
    if rich:
        # Empty authenticated DanS record at 64, with its trailer at 80.
        key = 64
        for index, byte in enumerate(image[:64]):
            if 0x3c <= index < 0x40:
                continue
            shift = index % 32
            key += ((byte << shift) | (byte >> ((32 - shift) % 32))) & 0xffffffff
        key &= 0xffffffff
        struct.pack_into("<4I", image, 64, 0x536e6144 ^ key, key, key, key)
        image[80:84] = b"Rich"
        struct.pack_into("<I", image, 84, key)
    if checked:
        checksum(image)
    return image


def renamed(source, *, strip_rich=False, checked=False):
    result = bytearray(source)
    table, names = pe_sections(source)
    for index, name in enumerate(names):
        if name in CANONICAL_NAMES:
            result[table + index * 40:table + index * 40 + 8] = f".s{index:06d}".encode()
    if strip_rich:
        result[64:88] = b"\0" * 24
    if checked:
        checksum(result)
    return result


def report(evidence):
    return (f'[lyra] PE section names: renamed {evidence["renamed"]}/{evidence["considered"]} sections; '
            f'preserved {evidence["preserved"]} names '
            f'(PE checksum updated: {str(evidence["checksum_updated"]).lower()})\n')


class PEOracleTests(unittest.TestCase):
    def test_exact_allowlist_and_opaque_names(self):
        names = sorted(CANONICAL_NAMES) + [b".tls\0\0\0\0", b".CRT\0\0\0\0", b".custom\0",
                                            b".TEXT\0\0\0", b".text\0x\0", b"/4\0\0\0\0\0\0"]
        for pe32 in (False, True):
            with self.subTest(pe32=pe32):
                source = sample(names, pe32=pe32)
                result = renamed(source)
                evidence = compare_section_names(source, result)
                self.assertEqual((evidence["considered"], evidence["renamed"], evidence["preserved"]),
                                 (len(names), len(CANONICAL_NAMES), 6))
                check_section_report(report(evidence), evidence)
                table, _ = pe_sections(source)
                for index in range(len(CANONICAL_NAMES), len(names)):
                    broken = bytearray(result)
                    broken[table + index * 40] ^= 1
                    with self.assertRaises(RuntimeError):
                        compare_section_names(source, broken)

    def test_rejects_names_with_bad_shape_and_collisions(self):
        source = sample([b".text\0\0\0", b".data\0\0\0", b".abc1234"])
        result = renamed(source)
        table, _ = pe_sections(source)
        for name in (b".text\0\0\0", b".ABC1234", b".abc1234", b".abc123\0", b".s000001"):
            with self.subTest(name=name):
                broken = bytearray(result)
                broken[table:table + 8] = name
                with self.assertRaises(RuntimeError):
                    compare_section_names(source, broken)

    def test_rejects_every_byte_outside_allowed_name_fields(self):
        source = sample([b".text\0\0\0", b".tls\0\0\0\0"])
        result = renamed(source)
        table, _ = pe_sections(source)
        for offset in range(len(source)):
            if table <= offset < table + 8:
                continue
            broken = bytearray(result)
            broken[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(RuntimeError):
                compare_section_names(source, broken)

    def test_names_only_does_not_interpret_malformed_rich(self):
        source = sample([b".text\0\0\0"], rich=True)
        source[84] ^= 1
        result = renamed(source)
        compare_section_names(source, result)
        result[64:88] = b"\0" * 24
        with self.assertRaises(RuntimeError):
            compare_section_names(source, result)

    def test_rich_composition_and_existing_checksum(self):
        source = sample([b".text\0\0\0", b".tls\0\0\0\0"], rich=True, checked=True)
        result = renamed(source, strip_rich=True, checked=True)
        evidence = compare_section_names(source, result, strip_rich=True, checksum_required=True)
        self.assertEqual((evidence["rich_offset"], evidence["rich_bytes"]), (64, 24))
        check_section_report(report(evidence) +
                             "[lyra] Rich header: stripped 24 bytes at file offset 0x40 "
                             "(PE checksum updated: true)\n", evidence, strip_rich=True)
        _, offset = pe_headers(result)
        result[offset] ^= 1
        with self.assertRaises(RuntimeError):
            compare_section_names(source, result, strip_rich=True, checksum_required=True)

    def test_absent_rich_still_counts_names_and_reprocessing_is_noop(self):
        source = sample([b".text\0\0\0", b".CRT\0\0\0\0"])
        result = renamed(source)
        evidence = compare_section_names(source, result, strip_rich=True)
        self.assertEqual((evidence["rich_bytes"], evidence["renamed"]), (0, 1))
        check_section_report(report(evidence) + "[lyra] Rich header: absent; no Rich bytes changed\n",
                             evidence, strip_rich=True)
        evidence = compare_section_names(result, result)
        self.assertEqual((evidence["renamed"], evidence["preserved"]), (0, 2))
        check_section_report(report(evidence), evidence)

    def test_rejects_false_or_duplicate_counters(self):
        source = sample([b".text\0\0\0", b".tls\0\0\0\0"])
        evidence = compare_section_names(source, renamed(source))
        valid = report(evidence)
        for invalid in (valid.replace("1/2", "0/2"), valid.replace("1/2", "1/3"),
                        valid.replace("preserved 1", "preserved 0"),
                        valid.replace("false", "true"), valid + valid):
            with self.subTest(summary=invalid), self.assertRaises(RuntimeError):
                check_section_report(invalid, evidence)

    def test_preserves_positive_rich_oracle(self):
        for checked in (False, True):
            with self.subTest(checked=checked):
                source = sample([b".text\0\0\0"], rich=True, checked=checked)
                result = bytearray(source)
                result[64:88] = b"\0" * 24
                if checked:
                    checksum(result)
                evidence = compare_stripped(source, result, checksum_required=checked)
                self.assertEqual((evidence["rich_offset"], evidence["rich_bytes"]), (64, 24))
                result[-1] ^= 1
                with self.assertRaises(RuntimeError):
                    compare_stripped(source, result, checksum_required=checked)


if __name__ == "__main__":
    unittest.main()
