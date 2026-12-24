#!/usr/bin/env python3
# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit tests for scripts/eval_trace_devirt.py."""

import importlib.util
import unittest

HAS_DEPS = (
    importlib.util.find_spec("unicorn") is not None
    and importlib.util.find_spec("z3") is not None
)


@unittest.skipUnless(HAS_DEPS, "unicorn and z3 required for trace-devirt tests")
class TraceDevirtUnitTests(unittest.TestCase):
    def setUp(self):
        import eval_trace_devirt as etd

        self.etd = etd

    def test_decode_bitmask_imm_common_aarch64_masks(self):
        # tst w10, #1 -> n=0, imms=0, immr=0, 32-bit
        self.assertEqual(self.etd.decode_bitmask_imm(0, 0, 0, 32), 1)
        # orr x12, x12, #1 -> n=1, imms=0, immr=0, 64-bit
        self.assertEqual(self.etd.decode_bitmask_imm(1, 0, 0, 64), 1)
        # and x0, x0, #0xff -> n=1, imms=7, immr=0, 64-bit
        self.assertEqual(self.etd.decode_bitmask_imm(1, 7, 0, 64), 0xFF)
        # and x0, x0, #0xffffffff -> n=1, imms=31, immr=0, 64-bit
        self.assertEqual(self.etd.decode_bitmask_imm(1, 31, 0, 64), 0xFFFF_FFFF)

    def test_ssa_graph_llvm_ir_and_z3_roundtrip_parity(self):
        g = self.etd.SSAGraph(2, [0x1122334455667788, 0x0102030405060708])
        a, b = g.arg_ids
        secret = 0x9E37_79B9_7F4A_7C15
        x = g.binop("xor", a, g.const(64, secret, 0), 0)
        y = g.ror(g.binop("add", x, b, 1), g.const(64, 13, 2), 2)
        out = g.binop("mul", y, g.const(64, 0xBF58_476D_1CE4_E5B9, 3), 3)

        ir, insns = g.to_llvm_ir(out)
        self.assertGreater(insns, 0)
        self.assertIn("define i64 @vtil_lifted", ir)

        res = self.etd.parse_opt_ir_metrics_and_z3(
            ir,
            [0x1122334455667788, 0x0102030405060708],
            g.val(out),
            [secret, 0xBF58_476D_1CE4_E5B9],
            solve_timeout_ms=2000,
        )
        self.assertTrue(res["opt_semantic_parity"])
        self.assertEqual(res["exposed_secret_count"], 2)
        self.assertGreater(res["z3_ast_nodes"], 0)
        self.assertEqual(res["z3_solve_status"], "sat")

        nodes, steps, live_args = g.backward_slice(out)
        self.assertEqual(live_args, {0, 1})
        self.assertEqual(steps, {0, 1, 2, 3})
        self.assertGreaterEqual(len(nodes), 5)

    def test_default_profiles_and_targets_schema(self):
        profs = self.etd.default_profiles(42)
        names = [p[0] for p in profs]
        self.assertEqual(names, ["plain", "vm-basic", "vm-hardened"])
        self.assertEqual(
            [s["name"] for s in self.etd.TARGET_SPECS],
            ["td_arx_mix", "td_tier_policy", "td_state_crc", "td_auth_gate"],
        )


if __name__ == "__main__":
    unittest.main()
