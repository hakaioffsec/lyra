# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit tests for IEEE-754 canary detection in constant_blind_fp_smoke."""

import unittest

import constant_blind_fp_smoke as fp_smoke


class ConstantBlindFpCanaryTests(unittest.TestCase):
    def test_all_canaries_in_raw_rodata(self):
        raw = b"".join((*fp_smoke.F64_CANARIES, *fp_smoke.F32_CANARIES))
        self.assertTrue(fp_smoke._has_exposed_fp_literals(raw, ""))
        self.assertTrue(fp_smoke._has_any_exposed_fp_literal(raw, ""))

    def test_all_canaries_in_aarch64_disassembly(self):
        disasm = "\n".join(
            f"mov w8, {chunk}"
            for canary in (*fp_smoke.F64_CANARIES, *fp_smoke.F32_CANARIES)
            for chunk in fp_smoke._canary_chunks(canary)
        )
        self.assertTrue(fp_smoke._has_exposed_fp_literals(b"", disasm))
        self.assertTrue(fp_smoke._has_any_exposed_fp_literal(b"", disasm))

    def test_split_linux_arm64_f64_rodata_and_f32_immediates(self):
        raw = b"".join(fp_smoke.F64_CANARIES)
        disasm = (
            "mov w8, #0xfdb\n"
            "movk w8, #0x40c9, lsl #16\n"
            "mov w8, #0x7218\n"
            "movk w8, #0xbf31, lsl #16\n"
        )
        self.assertTrue(fp_smoke._has_exposed_fp_literals(raw, disasm))
        self.assertTrue(fp_smoke._has_any_exposed_fp_literal(raw, disasm))

    def test_blinded_object_exposes_no_canaries(self):
        self.assertFalse(fp_smoke._has_exposed_fp_literals(b"\x00" * 64, "mov w8, #0x1234\n"))
        self.assertFalse(fp_smoke._has_any_exposed_fp_literal(b"\x00" * 64, "mov w8, #0x1234\n"))
        # Partial chunk overlap must not false-positive as an exposed canary.
        self.assertFalse(fp_smoke._has_any_exposed_fp_literal(b"", "mov w8, #0xfdb\n"))


if __name__ == "__main__":
    unittest.main()
