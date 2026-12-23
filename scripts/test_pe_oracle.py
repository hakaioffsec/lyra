# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Focused stdlib regressions for the independent PE byte oracle."""

import struct
import unittest

from pe_oracle import (CANONICAL_NAMES, check_section_report, check_section_size_report,
                       compare_section_names, compare_section_sizes, compare_stripped,
                       pe_headers, pe_sections, section_size_budget)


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
    return (f'lyra::pe       ok    pe section names: renamed {evidence["renamed"]}/{evidence["considered"]} sections; '
            f'preserved {evidence["preserved"]} names '
            f'(pe checksum updated: {str(evidence["checksum_updated"]).lower()})\n')


def size_sample(*, pe32=False, checked=False, rich=False, virtual_size=384, raw_size=512):
    image = sample([b".text\0\0\0", b".reloc\0\0"], pe32=pe32, rich=rich)
    image = image[:1024] + bytearray(raw_size)
    table, _ = pe_sections(image)
    struct.pack_into("<I", image, 160, raw_size)  # SizeOfInitializedData
    struct.pack_into("<2I", image, 184, 4096, 512)
    span = (max(virtual_size, raw_size) + 4095) // 4096 * 4096
    struct.pack_into("<2I", image, 208, 8192 + span, 512)
    struct.pack_into("<H", image, 220, 3)  # IMAGE_SUBSYSTEM_WINDOWS_CUI
    struct.pack_into("<I", image, 152 + (92 if pe32 else 108), 16)
    struct.pack_into("<4I", image, table + 8, 400, 4096, 512, 512)
    struct.pack_into("<I", image, table + 36, 0x60000020)
    struct.pack_into("<4I", image, table + 48, virtual_size, 8192, raw_size, 1024)
    struct.pack_into("<I", image, table + 76, 0x42000040)
    image[512:1024] = bytes(range(256)) * 2
    image[1024:1536] = bytes(reversed(range(256))) * 2
    if checked:
        checksum(image)
    return image


def padded(source, delta=512, *, names=False, rich=False, checked=False):
    result = renamed(source, strip_rich=rich) if names else bytearray(source)
    if rich and not names:
        result[64:88] = b"\0" * 24
    table, _ = pe_sections(source)
    for field in (160, table + 56):
        struct.pack_into("<I", result, field, struct.unpack_from("<I", source, field)[0] + delta)
    result.extend(b"\0" * delta)
    if checked:
        checksum(result)
    return result


def size_report(evidence):
    return (f'lyra::pe       ok    pe section-size jitter: added {evidence["bytes_added"]} bytes to section '
            f'{evidence["section"]} (raw size {evidence["old_raw_size"]} -> '
            f'{evidence["new_raw_size"]}; pe checksum updated: '
            f'{str(evidence["checksum_updated"]).lower()})\n')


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
                             "lyra::pe       ok    rich header: stripped 24 bytes at file offset 0x40 "
                             "(pe checksum updated: true)\n", evidence, strip_rich=True)
        _, offset = pe_headers(result)
        result[offset] ^= 1
        with self.assertRaises(RuntimeError):
            compare_section_names(source, result, strip_rich=True, checksum_required=True)

    def test_absent_rich_still_counts_names_and_reprocessing_is_noop(self):
        source = sample([b".text\0\0\0", b".CRT\0\0\0\0"])
        result = renamed(source)
        evidence = compare_section_names(source, result, strip_rich=True)
        self.assertEqual((evidence["rich_bytes"], evidence["renamed"]), (0, 1))
        check_section_report(report(evidence) + "lyra::pe       info  rich header: absent; no rich bytes changed\n",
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


class PESectionSizeOracleTests(unittest.TestCase):
    def test_positive_padding_and_selected_metadata(self):
        for pe32 in (False, True):
            for checked in (False, True):
                for names, rich in ((False, False), (True, False), (False, True), (True, True)):
                    with self.subTest(pe32=pe32, checked=checked, names=names, rich=rich):
                        source = size_sample(pe32=pe32, checked=checked, rich=True)
                        result = padded(source, 1024, names=names, rich=rich, checked=checked)
                        evidence = compare_section_sizes(
                            source, result, randomize_names=names, strip_rich=rich,
                            checksum_required=checked)
                        self.assertEqual((evidence["section"], evidence["old_raw_size"],
                                          evidence["new_raw_size"], evidence["bytes_added"]),
                                         (1, 512, 1536, 1024))
                        summary = size_report(evidence)
                        if names:
                            summary += report(evidence)
                        if rich:
                            summary += ("lyra::pe       ok    rich header: stripped 24 bytes at file offset 0x40 "
                                        f'(pe checksum updated: {str(checked).lower()})\n')
                        check_section_size_report(summary, evidence, randomize_names=names,
                                                  strip_rich=rich)

    def test_all_canonical_data_tails_and_absent_rich(self):
        for name in (b".rdata", b".data", b".pdata", b".xdata", b".rsrc",
                     b".reloc", b".idata", b".edata"):
            source = size_sample()
            table, _ = pe_sections(source)
            source[table + 40:table + 48] = name.ljust(8, b"\0")
            with self.subTest(name=name):
                result = padded(source, names=True)
                evidence = compare_section_sizes(source, result, randomize_names=True,
                                                 strip_rich=True)
                check_section_size_report(
                    size_report(evidence) + report(evidence) +
                    "lyra::pe       info  rich header: absent; no rich bytes changed\n",
                    evidence, randomize_names=True, strip_rich=True)

    def test_native_guards_and_initialized_size_overflow(self):
        for field, value in ((150, 0x1000), (220, 1), (220, 10)):
            source = size_sample()
            struct.pack_into("<H", source, field, value)
            with self.subTest(field=field, value=value), self.assertRaises(RuntimeError):
                section_size_budget(source)
        source = size_sample()
        struct.pack_into("<I", source, 160, 0xffffff00)
        result = padded(size_sample())
        struct.pack_into("<I", result, 160, 0x100)
        with self.assertRaises(RuntimeError):
            compare_section_sizes(source, result)

    def test_composition_does_not_permit_unselected_metadata(self):
        source = size_sample(rich=True, checked=True)
        result = padded(source, names=True, rich=True, checked=True)
        table, _ = pe_sections(source)
        for offset in (table + 48, table + 60, 208, 264, 1024):
            broken = bytearray(result)
            broken[offset] ^= 1
            checksum(broken)
            with self.subTest(offset=offset), self.assertRaises(RuntimeError):
                compare_section_sizes(source, broken, randomize_names=True,
                                      strip_rich=True, checksum_required=True)
        with self.assertRaises(RuntimeError):
            compare_section_sizes(source, result, checksum_required=True)

    def test_rejects_every_unselected_original_byte(self):
        source = size_sample()
        result = padded(source)
        table, _ = pe_sections(source)
        for offset in range(len(source)):
            if 160 <= offset < 164 or table + 56 <= offset < table + 60:
                continue
            broken = bytearray(result)
            broken[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(RuntimeError):
                compare_section_sizes(source, broken)

    def test_rejects_movement_and_inconsistent_allowed_sizes(self):
        source = size_sample()
        result = padded(source)
        table, _ = pe_sections(source)
        # Includes raw pointers, RVAs, VirtualSize, image size, entry point,
        # directory RVA/size and both allowed size fields with incorrect deltas.
        for field in (table + 20, table + 60, table + 52, table + 48,
                      208, 168, 264, 268, 160, table + 56, table + 16):
            broken = bytearray(result)
            struct.pack_into("<I", broken, field, struct.unpack_from("<I", broken, field)[0] + 512)
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                compare_section_sizes(source, broken)
        inserted = result[:1024] + bytearray(512) + result[1024:-512]
        with self.assertRaises(RuntimeError):
            compare_section_sizes(source, inserted)

    def test_requires_positive_aligned_bounded_zero_padding(self):
        source = size_sample()
        for delta in (0, 1, 511, 513, 4096, 4608):
            with self.subTest(delta=delta), self.assertRaises(RuntimeError):
                compare_section_sizes(source, padded(source, delta))
        result = padded(source)
        result[-1] = 1
        with self.assertRaises(RuntimeError):
            compare_section_sizes(source, result)
        # A larger original raw extent can finish its current backed page.
        source = size_sample(virtual_size=4097, raw_size=4608)
        compare_section_sizes(source, padded(source, 3584))
        source = size_sample()
        struct.pack_into("<I", source, 184, 65536)
        table, _ = pe_sections(source)
        struct.pack_into("<I", source, table + 12, 65536)
        struct.pack_into("<I", source, table + 52, 131072)
        struct.pack_into("<I", source, 208, 196608)
        compare_section_sizes(source, padded(source, 3584))
        # Large SectionAlignment must not permit another raw-backed 4KiB page.
        with self.assertRaises(RuntimeError):
            compare_section_sizes(source, padded(source, 4096))
        full_page = padded(source, 3584)
        with self.assertRaises(RuntimeError):
            section_size_budget(full_page)
        with self.assertRaises(RuntimeError):
            compare_section_sizes(full_page, padded(full_page))

    def test_reprocessing_respects_remaining_budget(self):
        source = size_sample()
        first = padded(source, 3072)
        compare_section_sizes(source, first)
        self.assertEqual(section_size_budget(first)["capacity"], 512)
        final = padded(first, 512)
        compare_section_sizes(first, final)
        with self.assertRaises(RuntimeError):
            compare_section_sizes(first, padded(first, 1024))
        with self.assertRaises(RuntimeError):
            section_size_budget(final)

    def test_rejects_ineligible_source_even_with_matching_edits(self):
        original = size_sample()
        table, _ = pe_sections(original)
        mutations = (
            (184, 2048), (188, 768), (208, 0x2000), (212, 511),
            (table + 60, 512), (table + 52, 4096),  # raw/virtual overlap
            (table + 52, 0xfffff000), (table + 48, 513),
            (table + 48, 0), (table + 76, 0x60000060),
            (table + 76, 0x40000080), (table + 76, 0x40000000),
            (264 + 4 * 8, 1024), (264 + 14 * 8, 4096),
        )
        for offset, value in mutations:
            source = bytearray(original)
            struct.pack_into("<I", source, offset, value)
            with self.subTest(offset=offset, value=value), self.assertRaises(RuntimeError):
                compare_section_sizes(source, padded(source))
        for name in (b".text\0\0\0", b".tls\0\0\0\0", b".CRT\0\0\0\0", b".custom\0",
                     b".reloc\0x", b".RELOC\0\0"):
            source = bytearray(original)
            source[table + 40:table + 48] = name
            with self.subTest(name=name), self.assertRaises(RuntimeError):
                compare_section_sizes(source, padded(source))
        source = original + b"overlay"
        with self.assertRaises(RuntimeError):
            compare_section_sizes(source, padded(source))
        source = bytearray(original)
        struct.pack_into("<I", source, table + 12, 8192)
        struct.pack_into("<I", source, table + 52, 4096)
        with self.assertRaises(RuntimeError):
            compare_section_sizes(source, padded(source))

    def test_checks_final_checksum_and_preserves_zero(self):
        for checked in (False, True):
            source = size_sample(checked=checked)
            result = padded(source, checked=checked)
            _, offset = pe_headers(result)
            result[offset] ^= 1
            with self.subTest(checked=checked), self.assertRaises(RuntimeError):
                compare_section_sizes(source, result, checksum_required=checked)
        source = size_sample(checked=True)
        result = padded(source)  # Retaining a valid source checksum is not sufficient.
        with self.assertRaises(RuntimeError):
            compare_section_sizes(source, result, checksum_required=True)

    def test_rejects_inaccurate_duplicate_and_noop_reports(self):
        source = size_sample()
        evidence = compare_section_sizes(source, padded(source))
        valid = size_report(evidence)
        for invalid in (valid.replace("added 512", "added 0"),
                        valid.replace("section 1", "section 0"),
                        valid.replace("512 -> 1024", "512 -> 1536"),
                        valid.replace("false", "true"), valid + valid,
                        "lyra::pe       skip  pe section-size jitter: unchanged (no-padding-room)\n",
                        valid + "lyra::pe       info  rich header: absent; no rich bytes changed\n",
                        valid + report(evidence)):
            with self.subTest(summary=invalid), self.assertRaises(RuntimeError):
                check_section_size_report(invalid, evidence)


if __name__ == "__main__":
    unittest.main()
