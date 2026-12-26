#!/usr/bin/env python3
# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit tests for scripts/audit_fingerprint.py."""

import unittest

import audit_fingerprint as af


class AuditFingerprintUnitTests(unittest.TestCase):
    def test_scan_rodata_detects_adjacent_and_stride2_split_pairs(self):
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

    def test_synthetic_hex_symbol_regex_and_ir_audit(self):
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

    def test_ks_shl16_x86_distinguishes_ks_xor_from_byte_packing_or(self):
        ks_legacy = "\timull\t%eax, %eax\n\tshll\t$0x10, %eax\n\txorl\t%eax, %ecx\n"
        byte_pack = "\tmovzbl\t0x8(%rdx,%r8,2), %r10d\n\tshll\t$0x10, %r10d\n\torq\t%r9, %r10\n"
        self.assertIsNotNone(af.KS_SHL16_X86_RE.search(ks_legacy))
        self.assertIsNone(af.KS_SHL16_X86_RE.search(byte_pack))


if __name__ == "__main__":
    unittest.main()
