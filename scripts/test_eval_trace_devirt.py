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

    def test_fwd_bwd_slice_strips_pure_key_history(self):
        g = self.etd.SSAGraph(1, [0x1234])
        a = g.arg_ids[0]
        # Pure rolling-key computation unrelated to any input arg (steps 10..12)
        k = g.const(64, 0xCAFE, 10)
        k = g._add("xor", 64, (k, g.const(64, 0xBABE, 11)), 0xCAFE ^ 0xBABE, 11)
        k = g._add("mul", 64, (k, g.const(64, 0x1337, 12)), ((0xCAFE ^ 0xBABE) * 0x1337) & self.etd.MASK64, 12)
        out = g.binop("xor", a, k, 20)
        _bwd_n, bwd_steps, _ = g.backward_slice(out)
        _fb_n, fb_steps, live = g.forward_backward_slice(out)
        self.assertEqual(live, {0})
        self.assertIn(11, bwd_steps)
        self.assertIn(12, bwd_steps)
        self.assertEqual(fb_steps, {20})

    def test_rodata_tbl_load_ir_and_z3_parity(self):
        tbl_a = bytes((i * 73 + 19) & 0xFF for i in range(256))
        tbl_b = bytes(i ^ tbl_a[i] for i in range(256))
        g = self.etd.SSAGraph(1, [0x5A])
        a = g.arg_ids[0]
        idx = g.binop("and", a, g.const(64, 0xFF, 0), 0)
        la = g.zext(g.tbl_load(0x420000, idx, tbl_a, 1, tbl_a[0x5A], 1), 64, 1)
        lb = g.zext(g.tbl_load(0x420100, idx, tbl_b, 1, tbl_b[0x5A], 2), 64, 2)
        out = g.binop("xor", la, lb, 3)
        ir, _ = g.to_llvm_ir(out)
        self.assertIn("@.ro_tbl_420000_256", ir)
        self.assertIn("@.ro_tbl_420100_256", ir)
        res = self.etd.parse_opt_ir_metrics_and_z3(ir, [0x5A], 0x5A, [], solve_timeout_ms=2000)
        self.assertTrue(res["opt_semantic_parity"])
        self.assertEqual(res["z3_solve_status"], "sat")
        # LLVM c-string double-backslash literal (\\ -> 0x5C, not hex escape)
        self.assertEqual(self.etd._decode_llvm_c_string(r"\\A0\00\5C"), b"\\A0\x00\\")

    def test_simba_4pt_linear_probe_and_top_bit_flip_secret_scan(self):
        M = self.etd.MASK64
        # Linear MBA: 5*(x ^ y) + 7*(x & y) - 2*(x | y) + 11 (must be caught by 4-pt SiMBA!)
        lin_hit = self.etd.simba_4pt_linear_probe(
            lambda pt: (5 * (pt[0] ^ pt[1]) + 7 * (pt[0] & pt[1]) - 2 * (pt[0] | pt[1]) + 11) & M,
            2,
            64,
        )
        self.assertEqual(lin_hit, "simba_4pt_linear_2v_i64")
        # Nonlinear MBA: (x * y) ^ (x + 0x9e3779b9) (must resist 4-pt linear SiMBA!)
        nl_hit = self.etd.simba_4pt_linear_probe(
            lambda pt: (((pt[0] * pt[1]) & M) ^ ((pt[0] + 0x9E3779B9) & M)) & M,
            2,
            64,
        )
        self.assertIsNone(nl_hit)
        # Top-bit-flip and negation equivalences in constant scan
        sec = 0x9E37_79B9_7F4A_7C15
        flipped_neg = ((-sec) ^ (1 << 63)) & M
        ir = f"""
define i64 @vtil_lifted(i64 %arg0) {{
entry:
  %v = add i64 %arg0, {flipped_neg}
  ret i64 %v
}}
"""
        res = self.etd.parse_opt_ir_metrics_and_z3(ir, [1], (1 + flipped_neg) & M, [sec], solve_timeout_ms=2000)
        self.assertTrue(res["opt_semantic_parity"])
        self.assertEqual(res["exposed_secret_count"], 1)

    def test_default_profiles_and_targets_schema(self):
        profs = self.etd.default_profiles(42)
        names = [p[0] for p in profs]
        self.assertEqual(names, ["plain", "vm-basic", "vm-hardened"])
        profs_all = self.etd.default_profiles(42, include_non_vm=True)
        self.assertEqual(
            [p[0] for p in profs_all],
            ["plain", "vm-basic", "vm-hardened", "non-vm-mba-adv", "non-vm-mba-nl", "non-vm-full"],
        )
        self.assertEqual(
            [s["name"] for s in self.etd.TARGET_SPECS],
            ["td_arx_mix", "td_tier_policy", "td_state_crc", "td_auth_gate", "td_dense_dispatch"],
        )
        for spec in self.etd.TARGET_SPECS:
            self.assertGreaterEqual(len(spec.get("alt_args", [])), 2)
        non_vm_full = dict((p[0], p[1]) for p in profs_all)["non-vm-full"]
        self.assertIn("--array-encode", non_vm_full)
        self.assertIn("--array-encode-indexed", non_vm_full)

    def test_seed_mem_from_reads_preserves_pre_segment_stack_constants(self):
        # Minimal synthetic 2-step sub-trace: LDR W0, [SP, #0x10]; MUL W0, W1, W0
        # LDR W0, [SP, #0x10] = 0xB94013E0; MUL W0, W1, W0 = 0x1B007C20
        sp = self.etd.STACK_TOP - 0x40
        addr = sp + 0x10
        sub = [
            {
                "step": 100,
                "pc": 0x401000,
                "word": 0xB94013E0,
                "regs_before": [0, 7] + [0] * 29,
                "regs_after": [0x12345679, 7] + [0] * 29,
                "sp_before": sp,
                "sp_after": sp,
                "nzcv_before": 0,
                "nzcv_after": 0,
                "reads": [(addr, 4, 0x12345679)],
                "writes": [],
            },
            {
                "step": 101,
                "pc": 0x401004,
                "word": 0x1B007C20,
                "regs_before": [0x12345679, 7] + [0] * 29,
                "regs_after": [(7 * 0x12345679) & 0xFFFF_FFFF, 7] + [0] * 29,
                "sp_before": sp,
                "sp_after": sp,
                "nzcv_before": 0,
                "nzcv_after": 0,
                "reads": [],
                "writes": [],
            },
        ]

        class DummyElf:
            ro_bytes = {}

        res = self.etd.lift_trace_to_vtil_ssa(
            DummyElf(), sub, sub[0]["regs_before"][:29], verify_every_step=False, seed_mem_from_reads=True
        )
        self.assertEqual(res["graph"].val(res["final_regs"][0]), (7 * 0x12345679) & 0xFFFF_FFFF)

    def test_simba_rejects_clamped_nonzero_handler_when_observed_point_included(self):
        # A bounds-clamped nonlinear decoder returns 9 on its valid encoded input
        # (0x12345678) and 0 on all out-of-range inputs including 0, -1, and randoms.
        # Including the observed point must reject a bogus `f(x) == 0` SiMBA match.
        fn = lambda pt: 9 if pt[0] == 0x12345678 else 0
        verify_pts = [((0x12345678,), 9)] + [((i * 0x9E3779B9,), 0) for i in range(1, 9)]
        self.assertIsNone(self.etd.simba_4pt_linear_probe(fn, 1, 64, verify_points=verify_pts))

    def test_secret_scan_ignores_ssa_register_names_and_detects_mixed_width_subdags(self):
        # `%v1250` must NEVER trigger a false-positive hit for secret 1250,
        # while an actual immediate `1250` MUST still be caught.
        ir_clean = """
define i64 @vtil_lifted(i64 %arg0, i64 %arg1) {
entry:
  %v1249 = xor i64 %arg0, %arg1
  %v1250 = trunc i64 %v1249 to i32
  %v1251 = add i32 %v1250, 7
  %v1252 = zext i32 %v1251 to i64
  %v1253 = xor i64 %v1252, %arg1
  ret i64 %v1253
}
"""
        a0, a1 = 0x1122334455667788, 0x0102030405060708
        exp = ((((a0 ^ a1) + 7) & 0xFFFF_FFFF) ^ a1) & self.etd.MASK64
        res = self.etd.parse_opt_ir_metrics_and_z3(
            ir_clean,
            [a0, a1],
            exp,
            [1250],
            solve_timeout_ms=2000,
            alt_eval_pairs=[([a0 + 1, a1], ((((a0 + 1) ^ a1) + 7) & 0xFFFF_FFFF) ^ a1)],
        )
        self.assertTrue(res["opt_semantic_parity"])
        self.assertEqual(res["exposed_secret_count"], 0)
        self.assertGreaterEqual(res["mixed_width_subdag_roots"], 3)
        self.assertGreaterEqual(res["mixed_width_cast_chains"], 3)
        self.assertTrue(res["lifted_generalizes_to_alt_inputs"])
        self.assertEqual(res["tracelift_generalization_rate"], 1.0)

        # Now provide an alt pair that diverges (modeling implicit-flow control break)
        res_brk = self.etd.parse_opt_ir_metrics_and_z3(
            ir_clean,
            [a0, a1],
            exp,
            [1250],
            solve_timeout_ms=2000,
            alt_eval_pairs=[
                ([a0 + 1, a1], ((((a0 + 1) ^ a1) + 7) & 0xFFFF_FFFF) ^ a1),
                ([a0 + 2, a1], 0xDEADBEEF),
            ],
        )
        self.assertFalse(res_brk["lifted_generalizes_to_alt_inputs"])
        self.assertEqual(res_brk["tracelift_generalization_rate"], 0.5)

    def test_vmpredator_and_tracelift_summary_metrics(self):
        collapsed = self.etd.summarize_vmpredator_and_tracelift(
            unique_br_sites=1,
            br_total=200,
            top_br_share_pct=100.0,
            unique_handlers_traced=12,
            handlers_gt_depth6=0,
            value_only_frontier_blind=False,
            lifted_generalizes=True,
            tracelift_generalization_rate=1.0,
        )
        self.assertTrue(collapsed["pushan_static_dispatch_collapsed"])
        self.assertFalse(collapsed["tracelift_causal_slice_break"])
        self.assertEqual(collapsed["vmpredator_deep_handler_pct"], 0.0)

        hardened = self.etd.summarize_vmpredator_and_tracelift(
            unique_br_sites=48,
            br_total=120,
            top_br_share_pct=9.5,
            unique_handlers_traced=40,
            handlers_gt_depth6=32,
            value_only_frontier_blind=True,
            lifted_generalizes=False,
            tracelift_generalization_rate=0.0,
        )
        self.assertFalse(hardened["pushan_static_dispatch_collapsed"])
        self.assertTrue(hardened["tracelift_causal_slice_break"])
        self.assertEqual(hardened["vmpredator_deep_handler_pct"], 80.0)


if __name__ == "__main__":
    unittest.main()
