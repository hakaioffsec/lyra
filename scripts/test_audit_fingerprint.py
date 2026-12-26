#!/usr/bin/env python3
# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit tests for scripts/audit_fingerprint.py."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_fingerprint as af


class AuditFingerprintUnitTests(unittest.TestCase):
    def test_scan_rodata_detects_adjacent_and_stride2_split_pairs(self) -> None:
        # Clean random-looking bytes have zero hits.
        clean = bytes(((i * 73 + 19) & 0xFF) for i in range(1024))
        rep_clean = af.scan_rodata_split_pairs(clean)
        self.assertEqual(rep_clean["adjacent_256b_xor_pairs"], 0)
        self.assertEqual(rep_clean["adjacent_256b_add_pairs"], 0)
        self.assertEqual(rep_clean["stride2_512b_xor_pairs"], 0)

        # Adjacent SplitA/SplitB where A[i] ^ B[i] == i is caught.
        a = bytes(((i * 37 + 11) & 0xFF) for i in range(256))
        b = bytes((a[i] ^ i) for i in range(256))
        rep_adj = af.scan_rodata_split_pairs(b"\xaa" * 17 + a + b + b"\xbb" * 19)
        self.assertEqual(rep_adj["adjacent_256b_xor_pairs"], 1)

        # Stride-2 interleaved without index-perm/bias is caught.
        interleaved = bytearray()
        for i in range(256):
            interleaved.append(a[i])
            interleaved.append(b[i])
        rep_s2 = af.scan_rodata_split_pairs(b"\xcc" * 7 + bytes(interleaved) + b"\xdd" * 9)
        self.assertEqual(rep_s2["stride2_512b_xor_pairs"], 1)

        # Interleaved WITH XOR-index permutation & non-zero share bias defeats both scans.
        hardened = bytearray(512)
        idx_xor = 0x5A
        bias = 0xC3
        for i in range(256):
            k = i ^ idx_xor
            r = (i * 53 + 7) & 0xFF
            hardened[2 * k] = r
            hardened[2 * k + 1] = (i ^ r ^ bias) & 0xFF
        rep_hard = af.scan_rodata_split_pairs(b"\x11" * 13 + bytes(hardened) + b"\x22" * 15)
        self.assertEqual(rep_hard["adjacent_256b_xor_pairs"], 0)
        self.assertEqual(rep_hard["adjacent_256b_add_pairs"], 0)
        self.assertEqual(rep_hard["stride2_512b_xor_pairs"], 0)

    def test_synthetic_hex_symbol_regex_and_ir_audit(self) -> None:
        self.assertIsNotNone(af.SYNTHETIC_HEX_SYM_RE.match("s_1a2b3c4d"))
        self.assertIsNotNone(af.SYNTHETIC_HEX_SYM_RE.match("_d_deadbeef"))
        self.assertIsNone(af.SYNTHETIC_HEX_SYM_RE.match("buf_step_14"))
        self.assertIsNone(af.SYNTHETIC_HEX_SYM_RE.match("ctx_node_fold"))

        sample_ir = """
        @tbl_row = private unnamed_addr constant [37 x i64] zeroinitializer
        @blk_map = private unnamed_addr constant [4 x [22 x i32]] zeroinitializer
        define internal i32 @buf_step(i32 %x) {
          %lyra.z.v2.or = or i64 0, 1
          %idx_mix.v4 = and i32 %x, 10
          ret i32 %idx_mix.v4
        }
        """
        rep = af.audit_ir_text(sample_ir)
        self.assertEqual(rep["ir_lyra_leaks"], [])
        self.assertEqual(rep["ir_synthetic_hex_symbols"], 0)
        self.assertEqual(rep["pf_table_word_counts"], [37])
        self.assertEqual(rep["vm_record_word_strides"], [22])
        self.assertEqual(rep["opaque_zero_variants_observed"], ["v2"])
        self.assertEqual(rep["tfunc_variants_observed"], ["v4"])

    def test_ks_shl16_x86_distinguishes_ks_xor_from_byte_packing_or(self) -> None:
        ks_legacy = "\timull\t%eax, %eax\n\tshll\t$0x10, %eax\n\txorl\t%eax, %ecx\n"
        byte_pack = "\tmovzbl\t0x8(%rdx,%r8,2), %r10d\n\tshll\t$0x10, %r10d\n\torq\t%r9, %r10\n"
        self.assertIsNotNone(af.KS_SHL16_X86_RE.search(ks_legacy))
        self.assertIsNone(af.KS_SHL16_X86_RE.search(byte_pack))

    def test_parse_section_names_across_elf_macho_and_coff(self) -> None:
        sample = """
Sections [
  Section {
    Index: 1
    Name: .text (2E 74 65 78 74 00 00 00)
  }
  Section {
    Index: 2
    Name: __unwind_info (5F 5F 75 6E 77 69 6E 64)
  }
  Section {
    Index: 3
    Name: .pdata
  }
  Section {
    Index: 4
    Name: .lyra.vm
  }
  Section {
    Index: 5
    Name: .text.lyra.preinit
  }
]
"""
        names = af.parse_section_names(sample)
        self.assertEqual(
            names,
            [".text", "__unwind_info", ".pdata", ".lyra.vm", ".text.lyra.preinit"],
        )
        meta = af.classify_section_metadata(names)
        # Opt-in preinit boundary section is allowed; .lyra.vm is flagged anomalous.
        self.assertEqual(meta["anomalous_lyra_sections"], [".lyra.vm"])
        self.assertEqual(meta["unwind_sections"], [".pdata", "__unwind_info"])

    def test_scan_rodata_lyra_leaks_detects_markers_and_passes_clean_bytes(self) -> None:
        self.assertEqual(af.scan_rodata_lyra_leaks(b"\x00normal_data\x00tbl_42\x00"), [])
        leaks = af.scan_rodata_lyra_leaks(b"\x00__lyra_ib_disp_0\x00.lyra.vm\x00")
        self.assertIn("__lyra_ib_disp_0", leaks)
        self.assertIn(".lyra.vm", leaks)

    def test_count_disasm_instructions_and_indbr(self) -> None:
        disasm = """
0000000000001000 <fn>:
    1000: d10043ff\tsub\tsp, sp, #16
    1004: d61f0100\tbr\tx8
    1008: d65f03c0\tret
"""
        total, indbr = af.count_disasm_instructions_and_indbr(disasm)
        self.assertEqual(total, 3)
        self.assertEqual(indbr, 1)

    def test_audit_ir_text_detects_leaks_and_hex_symbols(self) -> None:
        ir = """
@__lyra_vm_code = private constant [4 x i32] zeroinitializer
@s_deadbeef = private global i32 0
"""
        rep = af.audit_ir_text(ir)
        self.assertIn("__lyra_vm_code", rep["ir_lyra_leaks"])
        self.assertEqual(rep["ir_synthetic_hex_symbols"], 1)

    def test_rsa65537_local_window_detects_real_loop_without_stripped_false_positive(self) -> None:
        real_loop = "  cmp w8, #8\n  umulh x9, x10, x11\n  cmp w12, #17\n"
        self.assertTrue(af._has_local_rsa65537_loop(real_loop))
        distant = "  cmp w8, #8\n  umulh x9, x10, x11\n" + ("  nop\n" * 120) + "  cmp w12, #17\n"
        self.assertFalse(af._has_local_rsa65537_loop(distant))


if __name__ == "__main__":
    unittest.main()
