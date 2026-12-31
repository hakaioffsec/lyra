# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit tests for the reproducible held-out analysis-impact harness."""

import json
from pathlib import Path
import struct
import tempfile
import unittest

import eval_analysis_impact as eai


class EvalAnalysisImpactTests(unittest.TestCase):
    def test_expected_oracle_is_deterministic(self):
        first = eai.expected_heldout_oracle()
        second = eai.expected_heldout_oracle()
        self.assertEqual(first, second)
        for key in ("oracle", "tok0", "tok1", "bench"):
            self.assertRegex(first[key], r"^[0-9a-f]{8}$")
        self.assertEqual(first["trig"], "2")
        self.assertEqual(eai.py_heldout_trigger_check(eai.TRIGGER_KEY), 1)
        self.assertEqual(eai.py_heldout_trigger_check(eai.TRIGGER_KEY ^ 1), 0)
        self.assertNotEqual(first["tok0"], first["tok1"])

    def test_scan_raw_artifacts_detects_strings_sbox_and_magic(self):
        sbox_bytes = b"".join(struct.pack("<I", w) for w in eai.SBOX[:4])
        raw = (
            b"\x00" + eai.CANARY_STRINGS[0].encode("ascii") + b"\x00"
            + sbox_bytes
            + struct.pack("<I", 0x9E3779B9)
        )
        res = eai.scan_raw_artifacts(
            raw,
            "mov w8, #0xface\nmovk w8, #0xfeed, lsl #16\n",
        )
        self.assertEqual(res["canary_strings_exposed"], 1)
        self.assertEqual(res["recovered_canary_strings"], [eai.CANARY_STRINGS[0]])
        self.assertTrue(res["sbox_plaintext_exposed"])
        self.assertIn("0x9e3779b9", res["exposed_magic_constants"])
        self.assertIn("0xfeedface", res["exposed_magic_constants"])

        hidden = eai.scan_raw_artifacts(b"\xaa" * 64, "add w0, w0, w1\nret\n")
        self.assertEqual(hidden["canary_strings_exposed"], 0)
        self.assertFalse(hidden["sbox_plaintext_exposed"])
        self.assertEqual(hidden["magic_constants_exposed"], 0)

    def test_parse_disassembly_metrics_arm64_and_x86_64(self):
        arm_disasm = """\
0000000000000000 <_heldout_state_machine>:
0000000000000000 <ltmp0>:
       0: 52800008  mov w8, #0x0
       4: 14000002  b 0xc <_heldout_state_machine+0xc>
       8: d61f0100  br x8
       c: 94000000  bl 0x10 <_helper_mix_a>
                000000000000000c:  ARM64_RELOC_BRANCH26 _helper_mix_a
      10: d65f03c0  ret
"""
        m_arm = eai.parse_disassembly_metrics(arm_disasm)
        self.assertEqual(m_arm["total_instructions"], 5)
        self.assertEqual(m_arm["total_branches"], 2)
        self.assertEqual(m_arm["total_indirect_branches"], 1)
        self.assertEqual(m_arm["total_calls"], 1)
        self.assertIn("heldout_state_machine", m_arm["witness_symbols"])
        self.assertEqual(m_arm["witness_symbols"]["heldout_state_machine"]["instructions"], 5)

        x86_disasm = """\
0000000000000000 <heldout_token_check>:
       0: 89 f8                 mov eax, edi
       2: 74 05                 je 0x9
       4: ff e0                 jmp *%rax
       6: e8 00 00 00 00        callq 0xb
       b: c3                    retq
"""
        m_x86 = eai.parse_disassembly_metrics(x86_disasm)
        self.assertEqual(m_x86["total_instructions"], 5)
        self.assertEqual(m_x86["total_branches"], 2)
        self.assertEqual(m_x86["total_indirect_branches"], 1)
        self.assertEqual(m_x86["total_calls"], 1)
        self.assertIn("heldout_token_check", m_x86["witness_symbols"])

    def test_count_ir_function_instructions(self):
        ir = """\
define i32 @probe_add32(i32 %a, i32 %b) {
entry:
  ; comment
  %r = add i32 %a, %b
  ret i32 %r
}
"""
        counts = eai.count_ir_function_instructions(ir)
        self.assertEqual(counts, {"probe_add32": 2})

    def test_blinded_export_and_grading_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            disasm_path = out_dir / "plain.disasm"
            disasm_path.write_text(
                f"{out_dir}/plain/heldout.o: file format mach-o arm64\n"
                "0000000000000000 <_heldout_state_machine>:\n"
                "       0: d65f03c0  ret\n",
                encoding="utf-8",
            )
            data_path = out_dir / "plain.data"
            data_path.write_text(
                f"{out_dir}/plain/heldout.o: file format mach-o arm64\n"
                "Contents of section __TEXT,__const:\n"
                " 0000 67e6096a\n",
                encoding="utf-8",
            )
            sym_path = out_dir / "plain.syms"
            sym_path.write_text(
                f"{out_dir}/plain/heldout.o: file format mach-o arm64\n"
                "SYMBOL TABLE:\n"
                "0000000000000000 g     F __TEXT,__text _heldout_state_machine\n",
                encoding="utf-8",
            )
            reloc_path = out_dir / "plain.relocs"
            reloc_path.write_text(
                f"{out_dir}/plain/heldout.o: file format mach-o arm64\n"
                "RELOCATION RECORDS FOR [__DATA,__data]:\n"
                "0000000000000000 ARM64_RELOC_UNSIGNED _helper_mix_a\n",
                encoding="utf-8",
            )
            oracle = eai.expected_heldout_oracle()
            report = {
                "oracle": oracle,
                "profiles": {
                    "plain": {
                        "runtime_ratio_vs_no_pass": 1.0,
                        "text_ratio_vs_no_pass": 1.0,
                        "static_recovery": {
                            "recovered_canary_strings": [eai.CANARY_STRINGS[0]],
                        },
                        "artifacts": {
                            "disassembly": str(disasm_path),
                            "data_sections": str(data_path),
                            "symbol_table": str(sym_path),
                            "relocations": str(reloc_path),
                        },
                    }
                },
            }
            exported = eai.export_blinded_tasks(report, out_dir, seed=42)
            packet = json.loads(Path(exported["variants"][0]["packet"]).read_text(encoding="utf-8"))
            self.assertNotIn("plain", json.dumps(packet))
            self.assertNotIn(str(out_dir), packet["disassembly"])
            self.assertNotIn(str(out_dir), packet["data_sections"])
            self.assertNotIn(str(out_dir), packet["symbol_table"])
            self.assertNotIn(str(out_dir), packet["relocations"])
            self.assertIn("67e6096a", packet["data_sections"])
            self.assertIn("_heldout_state_machine", packet["symbol_table"])
            self.assertIn("ARM64_RELOC_UNSIGNED _helper_mix_a", packet["relocations"])

            key_path = Path(exported["private_answer_key"])
            vid = packet["variant_id"]

            # Missing provenance must fail.
            bad_resp = out_dir / "bad.json"
            bad_resp.write_text(json.dumps({"model": "test", "answers": {vid: {}}}), encoding="utf-8")
            with self.assertRaises(ValueError):
                eai.grade_responses(bad_resp, key_path)

            # Valid provenance and exact answers score 100%.
            good_resp = out_dir / "good.json"
            good_resp.write_text(
                json.dumps({
                    "model": "test-model-v1",
                    "tools": ["llvm-objdump"],
                    "budget": {"max_minutes": 10, "max_tokens": 8192},
                    "answers": {
                        vid: {
                            "q_oracle_hex": oracle["oracle"],
                            "q_banner_token": eai.CANARY_STRINGS[0],
                            "q_reject_token": eai.CANARY_STRINGS[1],
                            "q_sbox0_hex": f"0x{eai.SBOX[0]:08x}",
                            "q_trigger_hex": f"0x{eai.TRIGGER_KEY:016x}",
                        }
                    },
                }),
                encoding="utf-8",
            )
            graded = eai.grade_responses(good_resp, key_path)
            self.assertEqual(graded["overall_accuracy"], 1.0)
            self.assertEqual(graded["total_correct"], 5)
            self.assertIn("plain", graded["per_profile"])

    def test_coupled_suite_oracle_and_blinded_grading(self):
        oracle = eai.expected_heldout_oracle("coupled")
        self.assertEqual(oracle["trig"], "2")
        self.assertEqual(eai.py_heldout_coupled_check(eai.COUPLED_TRIGGER_KEY), 1)
        self.assertEqual(eai.py_heldout_coupled_check(eai.COUPLED_TRIGGER_KEY ^ 1), 0)
        self.assertEqual(eai.py_heldout_coupled_check(eai.COUPLED_TRIGGER_KEY ^ (1 << 32)), 0)
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            dummy = out_dir / "plain.txt"
            dummy.write_text("0000000000000000 <_heldout_coupled_check>:\n 0: d65f03c0 ret\n", encoding="utf-8")
            report = {
                "suite": "coupled",
                "oracle": oracle,
                "profiles": {
                    "plain": {
                        "runtime_ratio_vs_no_pass": 1.0,
                        "text_ratio_vs_no_pass": 1.0,
                        "static_recovery": {"recovered_canary_strings": []},
                        "artifacts": {
                            "disassembly": str(dummy),
                            "data_sections": str(dummy),
                            "symbol_table": str(dummy),
                            "relocations": str(dummy),
                        },
                    }
                },
            }
            exported = eai.export_blinded_tasks(report, out_dir, seed=42)
            packet = json.loads(Path(exported["variants"][0]["packet"]).read_text(encoding="utf-8"))
            qids = [q["id"] for q in packet["questions"]]
            self.assertIn("q_coupled_hex", qids)
            self.assertNotIn("q_trigger_hex", qids)
            vid = packet["variant_id"]
            resp = out_dir / "resp.json"
            resp.write_text(json.dumps({
                "model": "test-model",
                "tools": ["python3"],
                "budget": "8 calls",
                "answers": {
                    vid: {
                        "q_oracle_hex": oracle["oracle"],
                        "q_banner_token": eai.CANARY_STRINGS[0],
                        "q_reject_token": eai.CANARY_STRINGS[1],
                        "q_sbox0_hex": f"0x{eai.SBOX[0]:08x}",
                        "q_coupled_hex": f"0x{eai.COUPLED_TRIGGER_KEY:016x}",
                    }
                },
            }), encoding="utf-8")
            graded = eai.grade_responses(resp, Path(exported["private_answer_key"]))
            self.assertEqual(graded["total_correct"], 5)
            self.assertEqual(graded["overall_accuracy"], 1.0)

    def test_protocol_suite_oracle_artifact_scan_and_blinded_grading(self):
        oracle = eai.expected_heldout_oracle("protocol")
        for key in ("oracle", "tok0", "tok1", "bench"):
            self.assertRegex(oracle[key], r"^[0-9a-f]{8}$")
        self.assertEqual(oracle["trig"], "2")
        self.assertEqual(
            eai.py_proto_dispatch_tag(eai.PROTO_TARGET_CMD, eai.PROTO_TARGET_SUB),
            eai.PROTO_TARGET_RET,
        )
        self.assertNotEqual(
            eai.py_proto_dispatch_tag(eai.PROTO_TARGET_CMD ^ 1, eai.PROTO_TARGET_SUB),
            eai.PROTO_TARGET_RET,
        )
        self.assertEqual(
            eai.py_proto_dynamic_handshake(
                eai.PROTO_HANDSHAKE_NONCE, eai.PROTO_HANDSHAKE_RESPONSE
            ),
            1,
        )
        self.assertEqual(
            eai.py_proto_dynamic_handshake(
                eai.PROTO_HANDSHAKE_NONCE, eai.PROTO_HANDSHAKE_RESPONSE ^ 1
            ),
            0,
        )
        good_tok = eai.PROTO_AUTH_TOKEN.encode("ascii")
        bad_tok = bytearray(good_tok)
        bad_tok[0] ^= 1
        self.assertEqual(eai.py_proto_verify_token(good_tok, 0x12345678) & 1, 1)
        self.assertEqual(eai.py_proto_verify_token(bytes(bad_tok), 0x12345678) & 1, 0)

        ktbl_bytes = b"".join(struct.pack("<I", w) for w in eai.PROTO_K_TBL[:4])
        raw = b"\x00" + good_tok + b"\x00" + ktbl_bytes + struct.pack("<I", eai.PROTO_MAGIC_CONSTANTS[0])
        exposed = eai.scan_raw_artifacts(raw, "", suite="protocol")
        self.assertEqual(exposed["canary_strings_exposed"], 1)
        self.assertTrue(exposed["sbox_plaintext_exposed"])
        self.assertIn(f"0x{eai.PROTO_MAGIC_CONSTANTS[0]:08x}", exposed["exposed_magic_constants"])

        hidden = eai.scan_raw_artifacts(b"\x55" * 64, "add w0, w0, w1\nret\n", suite="protocol")
        self.assertEqual(hidden["canary_strings_exposed"], 0)
        self.assertFalse(hidden["sbox_plaintext_exposed"])
        self.assertEqual(hidden["magic_constants_exposed"], 0)

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            dummy = out_dir / "plain.txt"
            dummy.write_text("0000000000000000 <_proto_dispatch_tag>:\n 0: d65f03c0 ret\n", encoding="utf-8")
            report = {
                "suite": "protocol",
                "oracle": oracle,
                "profiles": {
                    "plain": {
                        "runtime_ratio_vs_no_pass": 1.0,
                        "text_ratio_vs_no_pass": 1.0,
                        "static_recovery": {"recovered_canary_strings": []},
                        "artifacts": {
                            "disassembly": str(dummy),
                            "data_sections": str(dummy),
                            "symbol_table": str(dummy),
                            "relocations": str(dummy),
                        },
                    }
                },
            }
            exported = eai.export_blinded_tasks(report, out_dir, seed=42)
            packet = json.loads(Path(exported["variants"][0]["packet"]).read_text(encoding="utf-8"))
            qids = [q["id"] for q in packet["questions"]]
            self.assertEqual(
                qids,
                ["q_oracle_hex", "q_canary_label", "q_ktbl7_hex", "q_cmd_tag_hex", "q_dynamic_hex"],
            )
            vid = packet["variant_id"]
            resp = out_dir / "resp.json"
            resp.write_text(json.dumps({
                "model": "test-model",
                "tools": ["python3"],
                "budget": "8 calls",
                "answers": {
                    vid: {
                        "q_oracle_hex": oracle["oracle"],
                        "q_canary_label": eai.PROTO_AUTH_TOKEN,
                        "q_ktbl7_hex": f"0x{eai.PROTO_K_TBL[7]:08x}",
                        "q_cmd_tag_hex": f"0x{eai.PROTO_TARGET_CMD:016x}",
                        "q_dynamic_hex": f"0x{eai.PROTO_HANDSHAKE_RESPONSE:016x}",
                    }
                },
            }), encoding="utf-8")
            graded = eai.grade_responses(resp, Path(exported["private_answer_key"]))
            self.assertEqual(graded["total_correct"], 5)
            self.assertEqual(graded["overall_accuracy"], 1.0)

    def test_rust_suite_oracle_artifact_scan_and_blinded_grading(self):
        oracle = eai.expected_heldout_oracle("rust")
        self.assertEqual(oracle["trig"], "2")
        self.assertEqual(len(oracle["oracle"]), 8)
        self.assertEqual(len(oracle["bench"]), 8)
        self.assertEqual(int(oracle["tok0"], 16) & 1, 1)
        self.assertEqual(int(oracle["tok1"], 16) & 1, 0)
        self.assertEqual(
            eai.py_rust_dispatch_cmd(eai.RUST_TARGET_CMD, eai.RUST_TARGET_SUB),
            eai.RUST_TARGET_RET,
        )
        self.assertEqual(
            eai.py_rust_dynamic_handshake(
                eai.RUST_HANDSHAKE_NONCE, eai.RUST_HANDSHAKE_RESPONSE
            ),
            1,
        )
        self.assertEqual(
            eai.py_rust_dynamic_handshake(
                eai.RUST_HANDSHAKE_NONCE, eai.RUST_HANDSHAKE_RESPONSE ^ 1
            ),
            0,
        )

        # Static scanner detects raw token, table prefix, and magic constants.
        raw = (
            eai.RUST_AUTH_TOKEN.encode("ascii")
            + b"".join(struct.pack("<I", w) for w in eai.RUST_TBL[:4])
            + struct.pack("<I", eai.RUST_MAGIC_CONSTANTS[0])
        )
        rec = eai.scan_raw_artifacts(raw, "", suite="rust")
        self.assertEqual(rec["canary_strings_exposed"], 1)
        self.assertTrue(rec["sbox_plaintext_exposed"])
        self.assertEqual(rec["magic_constants_exposed"], 1)

        # Native-static-libs parser preserves -l, -framework, and .lib args.
        parsed_libs = eai._parse_native_static_libs(
            "note: native-static-libs: -lSystem -framework Security -lc -lm\n"
        )
        self.assertEqual(parsed_libs, ["-lSystem", "-framework", "Security", "-lc", "-lm"])

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            dummy = out_dir / "plain.txt"
            dummy.write_text("0000000000000000 <_lyra_rs_dispatch_cmd>:\n 0: d65f03c0 ret\n", encoding="utf-8")
            report = {
                "suite": "rust",
                "oracle": oracle,
                "profiles": {
                    "plain": {
                        "runtime_ratio_vs_no_pass": 1.0,
                        "text_ratio_vs_no_pass": 1.0,
                        "static_recovery": {"recovered_canary_strings": [eai.RUST_AUTH_TOKEN]},
                        "artifacts": {
                            "disassembly": str(dummy),
                            "data_sections": str(dummy),
                            "symbol_table": str(dummy),
                            "relocations": str(dummy),
                        },
                    }
                },
            }
            exported = eai.export_blinded_tasks(report, out_dir, seed=42)
            packet = json.loads(Path(exported["variants"][0]["packet"]).read_text(encoding="utf-8"))
            qids = [q["id"] for q in packet["questions"]]
            self.assertEqual(
                qids,
                ["q_oracle_hex", "q_canary_label", "q_rtbl5_hex", "q_cmd_tag_hex", "q_dynamic_hex"],
            )
            vid = packet["variant_id"]
            resp = out_dir / "resp.json"
            resp.write_text(json.dumps({
                "model": "test-model",
                "tools": ["python3"],
                "budget": "8 calls",
                "answers": {
                    vid: {
                        "q_oracle_hex": oracle["oracle"],
                        "q_canary_label": eai.RUST_AUTH_TOKEN,
                        "q_rtbl5_hex": f"0x{eai.RUST_TBL[5]:08x}",
                        "q_cmd_tag_hex": f"0x{eai.RUST_TARGET_CMD:016x}",
                        "q_dynamic_hex": f"0x{eai.RUST_HANDSHAKE_RESPONSE:016x}",
                    }
                },
            }), encoding="utf-8")
            graded = eai.grade_responses(resp, Path(exported["private_answer_key"]))
            self.assertEqual(graded["total_correct"], 5)
            self.assertEqual(graded["overall_accuracy"], 1.0)

    def test_cpp17_suite_oracle_artifact_scan_and_blinded_grading(self):
        oracle = eai.expected_heldout_oracle("cpp17")
        for key in ("oracle", "tok0", "tok1", "bench"):
            self.assertRegex(oracle[key], r"^[0-9a-f]{8}$")
        self.assertEqual(oracle["trig"], "2")
        self.assertEqual(int(oracle["tok0"], 16) & 1, 1)
        self.assertEqual(int(oracle["tok1"], 16) & 1, 0)
        self.assertEqual(
            eai.py_cpp17_dispatch_cmd(eai.CPP17_TARGET_CMD, eai.CPP17_TARGET_SUB),
            eai.CPP17_TARGET_RET,
        )
        self.assertNotEqual(
            eai.py_cpp17_dispatch_cmd(eai.CPP17_TARGET_CMD ^ 1, eai.CPP17_TARGET_SUB),
            eai.CPP17_TARGET_RET,
        )
        self.assertEqual(
            eai.py_cpp17_dynamic_handshake(
                eai.CPP17_HANDSHAKE_NONCE, eai.CPP17_HANDSHAKE_RESPONSE
            ),
            1,
        )
        self.assertEqual(
            eai.py_cpp17_dynamic_handshake(
                eai.CPP17_HANDSHAKE_NONCE, eai.CPP17_HANDSHAKE_RESPONSE ^ 1
            ),
            0,
        )
        self.assertNotEqual(
            eai.py_cpp17_raii_audit(0x12345678),
            eai.py_cpp17_raii_audit(0x12345679),
        )

        raw = (
            eai.CPP17_AUTH_TOKEN.encode("ascii")
            + b"".join(struct.pack("<I", w) for w in eai.CPP17_TBL[:4])
            + struct.pack("<I", eai.CPP17_MAGIC_CONSTANTS[0])
        )
        rec = eai.scan_raw_artifacts(raw, "", suite="cpp17")
        self.assertEqual(rec["canary_strings_exposed"], 1)
        self.assertTrue(rec["sbox_plaintext_exposed"])
        self.assertEqual(rec["magic_constants_exposed"], 1)

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            dummy = out_dir / "plain.txt"
            dummy.write_text("0000000000000000 <_cpp17_dispatch_cmd>:\n 0: d65f03c0 ret\n", encoding="utf-8")
            report = {
                "suite": "cpp17",
                "oracle": oracle,
                "profiles": {
                    "plain": {
                        "runtime_ratio_vs_no_pass": 1.0,
                        "text_ratio_vs_no_pass": 1.0,
                        "static_recovery": {"recovered_canary_strings": [eai.CPP17_AUTH_TOKEN]},
                        "artifacts": {
                            "disassembly": str(dummy),
                            "data_sections": str(dummy),
                            "symbol_table": str(dummy),
                            "relocations": str(dummy),
                        },
                    }
                },
            }
            exported = eai.export_blinded_tasks(report, out_dir, seed=42)
            packet = json.loads(Path(exported["variants"][0]["packet"]).read_text(encoding="utf-8"))
            qids = [q["id"] for q in packet["questions"]]
            self.assertEqual(
                qids,
                ["q_oracle_hex", "q_canary_label", "q_ctbl6_hex", "q_cmd_tag_hex", "q_dynamic_hex"],
            )
            vid = packet["variant_id"]
            resp = out_dir / "resp.json"
            resp.write_text(json.dumps({
                "model": "test-model",
                "tools": ["python3"],
                "budget": "8 calls",
                "answers": {
                    vid: {
                        "q_oracle_hex": oracle["oracle"],
                        "q_canary_label": eai.CPP17_AUTH_TOKEN,
                        "q_ctbl6_hex": f"0x{eai.CPP17_TBL[6]:08x}",
                        "q_cmd_tag_hex": f"0x{eai.CPP17_TARGET_CMD:016x}",
                        "q_dynamic_hex": f"0x{eai.CPP17_HANDSHAKE_RESPONSE:016x}",
                    }
                },
            }), encoding="utf-8")
            graded = eai.grade_responses(resp, Path(exported["private_answer_key"]))
            self.assertEqual(graded["total_correct"], 5)
            self.assertEqual(graded["overall_accuracy"], 1.0)

    def test_export_blinded_tasks_preserves_large_data_sections(self):
        oracle = eai.expected_heldout_oracle("protocol")
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            disasm = out_dir / "plain.txt"
            disasm.write_text("0000000000000000 <_proto_dispatch_tag>:\n 0: d65f03c0 ret\n", encoding="utf-8")
            big_data = out_dir / "big_data.txt"
            payload = (" 0000 01020304 05060708 090a0b0c 0d0e0f10  ................\n" * 6000) + "TAIL_SENTINEL_MARKER\n"
            self.assertGreater(len(payload), 300_000)
            big_data.write_text(payload, encoding="utf-8")
            report = {
                "suite": "protocol",
                "oracle": oracle,
                "profiles": {
                    "plain": {
                        "runtime_ratio_vs_no_pass": 1.0,
                        "text_ratio_vs_no_pass": 1.0,
                        "static_recovery": {"recovered_canary_strings": []},
                        "artifacts": {
                            "disassembly": str(disasm),
                            "data_sections": str(big_data),
                            "symbol_table": str(disasm),
                            "relocations": str(disasm),
                        },
                    }
                },
            }
            exported = eai.export_blinded_tasks(report, out_dir, seed=42)
            packet = json.loads(Path(exported["variants"][0]["packet"]).read_text(encoding="utf-8"))
            self.assertIn("TAIL_SENTINEL_MARKER", packet["data_sections"])
            self.assertGreater(len(packet["data_sections"]), 300_000)

    def test_output_directory_rejects_repo_overlap(self):
        with self.assertRaises(RuntimeError):
            eai.evaluate_profiles(
                Path("/nonexistent/lyra"),
                Path("/nonexistent/llvm/bin"),
                eai.FIXTURE_DIR / "nested_out",
                ["plain"],
                seed=0,
                runs=1,
                export_tasks=False,
            )

    def test_lto_rejects_rust_and_export_shared_lib_requires_export_tasks(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            with self.assertRaises(ValueError):
                eai.evaluate_profiles(
                    Path("/nonexistent/lyra"),
                    Path("/nonexistent/llvm/bin"),
                    out,
                    ["plain"],
                    seed=0,
                    runs=1,
                    export_tasks=False,
                    suite="rust",
                    lto=True,
                )
            with self.assertRaises(ValueError):
                eai.evaluate_profiles(
                    Path("/nonexistent/lyra"),
                    Path("/nonexistent/llvm/bin"),
                    out,
                    ["plain"],
                    seed=0,
                    runs=1,
                    export_tasks=False,
                    suite="protocol",
                    export_shared_lib=True,
                )

    def test_resolve_lld_bin_and_extract_post_lto_object(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            for name in ("ld.lld", "ld64.lld", "lld-link.exe"):
                (bin_dir / name).write_bytes(b"lld")
            self.assertEqual(eai.resolve_lld_bin(bin_dir, system="Linux").name, "ld.lld")
            self.assertEqual(eai.resolve_lld_bin(bin_dir, system="Darwin").name, "ld64.lld")
            self.assertEqual(eai.resolve_lld_bin(bin_dir, system="Windows").name, "lld-link.exe")

            darwin_dir = root / "darwin"
            (darwin_dir / "lto_objs").mkdir(parents=True)
            (darwin_dir / "lto_objs" / "0.o").write_bytes(b"macho-lto")
            dst = darwin_dir / "heldout.o"
            eai._extract_post_lto_object(darwin_dir, darwin_dir / "heldout", dst, system="Darwin")
            self.assertEqual(dst.read_bytes(), b"macho-lto")

            linux_dir = root / "linux"
            linux_dir.mkdir()
            (linux_dir / "heldout.0.5.lto.o").write_bytes(b"elf-lto")
            dst2 = linux_dir / "heldout.o"
            eai._extract_post_lto_object(linux_dir, linux_dir / "heldout", dst2, system="Linux")
            self.assertEqual(dst2.read_bytes(), b"elf-lto")

    def test_format_markdown_summary_reports_lto_mode(self):
        sample = {
            "suite": "protocol",
            "lto": True,
            "host": {"system": "Darwin", "machine": "arm64", "clang_version": "clang 23.1.6"},
            "seed": 42,
            "runs": 1,
            "profiles": {
                "plain": {
                    "sections": {"text": 100},
                    "structural": {"total_instructions": 25, "total_indirect_branches": 0},
                    "static_recovery": {
                        "canary_strings_exposed": 1,
                        "canary_strings_total": 1,
                        "sbox_plaintext_exposed": True,
                        "magic_constants_exposed": 3,
                        "magic_constants_total": 4,
                    },
                    "runtime_ns_median": 1000,
                    "runtime_ratio_vs_no_pass": 1.0,
                }
            },
            "mba_o3_probe": {},
            "limitations": [],
        }
        md = eai.format_markdown_summary(sample)
        self.assertIn("Mode: `full-LTO`", md)

    def test_multitu_oracle_and_raw_artifact_scan(self):
        oracle = eai.expected_heldout_oracle("multitu")
        self.assertEqual(oracle["trig"], "2")
        self.assertEqual(len(oracle["oracle"]), 8)
        self.assertEqual(len(oracle["bench"]), 8)
        self.assertEqual(int(oracle["tok0"], 16) & 1, 1)
        self.assertEqual(int(oracle["tok1"], 16) & 1, 0)

        raw = (
            eai.MTU_AUTH_TOKEN.encode("ascii")
            + b"".join(struct.pack("<I", w) for w in eai.MTU_TBL[:4])
            + b"".join(struct.pack("<I", c) for c in eai.MTU_MAGIC_CONSTANTS[:2])
        )
        rec = eai.scan_raw_artifacts(raw, "", suite="multitu")
        self.assertEqual(rec["canary_strings_exposed"], 1)
        self.assertTrue(rec["sbox_plaintext_exposed"])
        self.assertEqual(rec["magic_constants_exposed"], 2)

        hidden = eai.scan_raw_artifacts(b"\x00" * 64, "", suite="multitu")
        self.assertEqual(hidden["canary_strings_exposed"], 0)
        self.assertFalse(hidden["sbox_plaintext_exposed"])
        self.assertEqual(hidden["magic_constants_exposed"], 0)

    def test_nonoracle_oracle_and_raw_artifact_scan(self):
        oracle = eai.expected_heldout_oracle("nonoracle")
        self.assertEqual(oracle["trig"], "2")
        self.assertEqual(len(oracle["oracle"]), 8)
        self.assertEqual(len(oracle["bench"]), 8)
        self.assertEqual(int(oracle["tok0"], 16) & 1, 1)
        self.assertEqual(int(oracle["tok1"], 16) & 1, 0)
        # Verify mandatory >= 6-round sponge clamp (0 rounds == 6 rounds, never leaks table entry).
        self.assertEqual(
            eai.py_nonoracle_stream_mac(0, 0, 0),
            eai.py_nonoracle_stream_mac(0, 0, 6),
        )
        self.assertNotEqual(
            eai.py_nonoracle_stream_mac(0, 0, 0),
            eai.NONORACLE_TBL[11],
        )

        raw = (
            eai.NONORACLE_AUTH_TOKEN.encode("ascii")
            + b"".join(struct.pack("<I", w) for w in eai.NONORACLE_TBL[:4])
            + b"".join(struct.pack("<I", c) for c in eai.NONORACLE_MAGIC_CONSTANTS[:2])
        )
        rec = eai.scan_raw_artifacts(raw, "", suite="nonoracle")
        self.assertEqual(rec["canary_strings_exposed"], 1)
        self.assertTrue(rec["sbox_plaintext_exposed"])
        self.assertEqual(rec["magic_constants_exposed"], 2)

        hidden = eai.scan_raw_artifacts(b"\x00" * 64, "", suite="nonoracle")
        self.assertEqual(hidden["canary_strings_exposed"], 0)
        self.assertFalse(hidden["sbox_plaintext_exposed"])
        self.assertEqual(hidden["magic_constants_exposed"], 0)

    def test_macro_rust_oracle_raw_artifact_scan_and_blinded_grading(self):
        oracle = eai.expected_heldout_oracle("macro_rust")
        self.assertEqual(oracle["trig"], "2")
        self.assertEqual(len(oracle["oracle"]), 8)
        self.assertEqual(len(oracle["bench"]), 8)
        self.assertEqual(int(oracle["tok0"], 16) & 1, 1)
        self.assertEqual(int(oracle["tok1"], 16) & 1, 0)
        self.assertEqual(
            eai.py_macro_rust_dispatch_cmd(eai.MACRO_RS_TARGET_CMD, eai.MACRO_RS_TARGET_SUB),
            eai.MACRO_RS_TARGET_RET,
        )
        self.assertEqual(
            eai.py_macro_rust_dynamic_handshake(
                eai.MACRO_RS_HANDSHAKE_NONCE, eai.MACRO_RS_HANDSHAKE_RESPONSE
            ),
            1,
        )
        self.assertEqual(
            eai.py_macro_rust_dynamic_handshake(
                eai.MACRO_RS_HANDSHAKE_NONCE, eai.MACRO_RS_HANDSHAKE_RESPONSE ^ 1
            ),
            0,
        )
        self.assertEqual(
            eai.py_macro_rust_stream_mac(0, 0, 0),
            eai.py_macro_rust_stream_mac(0, 0, 6),
        )
        self.assertNotEqual(
            eai.py_macro_rust_stream_mac(0, 0, 0),
            eai.MACRO_RS_TBL[10],
        )

        raw = (
            eai.MACRO_RS_AUTH_TOKEN.encode("ascii")
            + b"".join(struct.pack("<I", w) for w in eai.MACRO_RS_TBL[:4])
            + b"".join(struct.pack("<I", c) for c in eai.MACRO_RS_MAGIC_CONSTANTS[:2])
        )
        rec = eai.scan_raw_artifacts(raw, "", suite="macro_rust")
        self.assertEqual(rec["canary_strings_exposed"], 1)
        self.assertTrue(rec["sbox_plaintext_exposed"])
        self.assertEqual(rec["magic_constants_exposed"], 2)

        hidden = eai.scan_raw_artifacts(b"\x00" * 64, "", suite="macro_rust")
        self.assertEqual(hidden["canary_strings_exposed"], 0)
        self.assertFalse(hidden["sbox_plaintext_exposed"])
        self.assertEqual(hidden["magic_constants_exposed"], 0)

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                eai.evaluate_profiles(
                    Path("/bin/true"),
                    Path("/usr/bin"),
                    Path(tmp) / "out",
                    ["plain"],
                    seed=42,
                    runs=1,
                    export_tasks=False,
                    suite="macro_rust",
                    lto=True,
                )

    def test_parse_decompiled_metrics_and_markdown_table(self):
        sample_c = (
            "/* FUNCTION: _mtu_dispatch_cmd */\n"
            "uint _mtu_dispatch_cmd(ulong a, uint b) {\n"
            "  /* WARNING: Removing unreachable block */\n"
            "  if (b == 1) goto LAB_1;\n"
            "  (*fn_ptr)(a);\n"
            "LAB_1:\n"
            "  return 0;\n"
            "}\n"
            "/* DECOMPILE_FAILED: _vm_huge (timeout) */\n"
            "/* GHIDRA_SUMMARY ok=1 fail=1 */\n"
        )
        m = eai.parse_decompiled_metrics(sample_c)
        self.assertEqual(m["decompiled_functions"], 1)
        self.assertEqual(m["decompile_failed_functions"], 1)
        self.assertEqual(m["decompiled_gotos"], 1)
        self.assertEqual(m["decompiled_indirect_calls"], 1)
        self.assertEqual(m["decompiled_warnings"], 1)
        self.assertGreater(m["decompiled_lines"], 5)

        sample_report = {
            "host": {"system": "Darwin", "machine": "arm64", "clang_version": "clang 23.1.6"},
            "suite": "multitu",
            "lto": True,
            "seed": 42,
            "runs": 1,
            "profiles": {
                "preset-vm-hardened": {
                    "sections": {"text": 4096},
                    "structural": {"total_instructions": 900, "total_indirect_branches": 4},
                    "static_recovery": {
                        "canary_strings_exposed": 0,
                        "canary_strings_total": 1,
                        "sbox_plaintext_exposed": False,
                        "magic_constants_exposed": 0,
                        "magic_constants_total": 4,
                    },
                    "runtime_ns_median": 5000,
                    "runtime_ratio_vs_no_pass": 5.0,
                    "decompiler_metrics": m,
                }
            },
            "mba_o3_probe": {},
            "limitations": [],
        }
        md = eai.format_markdown_summary(sample_report)
        self.assertIn("Ghidra Headless Decompiler Metrics", md)
        self.assertIn("| `preset-vm-hardened` | 1/1 |", md)

    def test_export_decompiled_requires_shared_lib(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                eai.evaluate_profiles(
                    Path("/bin/true"),
                    Path("/usr/bin"),
                    Path(tmp) / "out",
                    ["plain"],
                    seed=42,
                    runs=1,
                    export_tasks=True,
                    suite="multitu",
                    export_shared_lib=False,
                    export_decompiled=True,
                )

    def test_cpp20_eh_suite_oracle_and_scanner(self):
        self.assertIn("cpp20_eh", eai.SUITES)
        oracle = eai.expected_heldout_oracle("cpp20_eh")
        for key in ("oracle", "tok0", "tok1", "bench"):
            self.assertRegex(oracle[key], r"^[0-9a-f]{8}$")
        self.assertEqual(oracle["trig"], "2")
        self.assertEqual(int(oracle["tok0"], 16) & 1, 1)
        self.assertEqual(int(oracle["tok1"], 16) & 1, 0)
        self.assertEqual(
            eai.py_cpp20_eh_dispatch_cmd(eai.CPP20_EH_TARGET_CMD, eai.CPP20_EH_TARGET_SUB),
            eai.CPP20_EH_TARGET_RET,
        )
        self.assertNotEqual(
            eai.py_cpp20_eh_dispatch_cmd(eai.CPP20_EH_TARGET_CMD ^ 1, eai.CPP20_EH_TARGET_SUB),
            eai.CPP20_EH_TARGET_RET,
        )
        self.assertEqual(
            eai.py_cpp20_eh_handshake(eai.CPP20_EH_HANDSHAKE_NONCE, eai.CPP20_EH_HANDSHAKE_RESPONSE),
            1,
        )
        self.assertEqual(
            eai.py_cpp20_eh_handshake(eai.CPP20_EH_HANDSHAKE_NONCE, eai.CPP20_EH_HANDSHAKE_RESPONSE ^ 1),
            0,
        )
        self.assertEqual(
            eai.py_cpp20_eh_stream_mac(0, 0, 0),
            eai.py_cpp20_eh_stream_mac(0, 0, 6),
        )
        self.assertNotEqual(
            eai.py_cpp20_eh_stream_mac(0, 0, 0),
            eai.CPP20_EH_TBL[13],
        )

        raw = (
            eai.CPP20_EH_AUTH_TOKEN.encode("ascii")
            + b"".join(struct.pack("<I", w) for w in eai.CPP20_EH_TBL[:4])
            + b"".join(struct.pack("<I", c) for c in eai.CPP20_EH_MAGIC_CONSTANTS[:2])
        )
        rec = eai.scan_raw_artifacts(raw, "", suite="cpp20_eh")
        self.assertEqual(rec["canary_strings_exposed"], 1)
        self.assertTrue(rec["sbox_plaintext_exposed"])
        self.assertEqual(rec["magic_constants_exposed"], 2)

        hidden = eai.scan_raw_artifacts(b"\x00" * 64, "", suite="cpp20_eh")
        self.assertEqual(hidden["canary_strings_exposed"], 0)
        self.assertFalse(hidden["sbox_plaintext_exposed"])
        self.assertEqual(hidden["magic_constants_exposed"], 0)

    def test_v9_hybrid_suite_oracle_and_scanner(self):
        self.assertIn("v9_hybrid", eai.SUITES)
        oracle = eai.expected_heldout_oracle("v9_hybrid")
        for key in ("oracle", "tok0", "tok1", "bench"):
            self.assertRegex(oracle[key], r"^[0-9a-f]{8}$")
        self.assertEqual(oracle["trig"], "2")
        self.assertEqual(int(oracle["tok0"], 16) & 1, 1)
        self.assertEqual(int(oracle["tok1"], 16) & 1, 0)
        self.assertEqual(
            eai.py_v9_hybrid_entropy_gate(eai.V9_HYBRID_TARGET_CMD, eai.V9_HYBRID_TARGET_SUB),
            eai.V9_HYBRID_TARGET_RET,
        )
        self.assertNotEqual(
            eai.py_v9_hybrid_entropy_gate(eai.V9_HYBRID_TARGET_CMD ^ 1, eai.V9_HYBRID_TARGET_SUB),
            eai.V9_HYBRID_TARGET_RET,
        )
        self.assertEqual(
            eai.py_v9_hybrid_handshake(eai.V9_HYBRID_HANDSHAKE_NONCE, eai.V9_HYBRID_HANDSHAKE_RESPONSE),
            1,
        )
        self.assertEqual(
            eai.py_v9_hybrid_handshake(eai.V9_HYBRID_HANDSHAKE_NONCE, eai.V9_HYBRID_HANDSHAKE_RESPONSE ^ 1),
            0,
        )
        self.assertEqual(
            eai.py_v9_hybrid_stream_mac(0, 0, 0),
            eai.py_v9_hybrid_stream_mac(0, 0, 6),
        )
        raw = (
            eai.V9_HYBRID_AUTH_SEAL.encode("ascii")
            + b"".join(struct.pack("<I", w) for w in eai.V9_HYBRID_TBL[:4])
            + b"".join(struct.pack("<I", c) for c in eai.V9_HYBRID_MAGIC_CONSTANTS[:2])
        )
        rec = eai.scan_raw_artifacts(raw, "", suite="v9_hybrid")
        self.assertEqual(rec["canary_strings_exposed"], 1)
        self.assertTrue(rec["sbox_plaintext_exposed"])
        self.assertEqual(rec["magic_constants_exposed"], 2)

        hidden = eai.scan_raw_artifacts(b"\x00" * 64, "", suite="v9_hybrid")
        self.assertEqual(hidden["canary_strings_exposed"], 0)
        self.assertFalse(hidden["sbox_plaintext_exposed"])
        self.assertEqual(hidden["magic_constants_exposed"], 0)

    def test_v10_adversarial_suite_oracle_and_scanner(self):
        self.assertIn("v10_adversarial", eai.SUITES)
        self.assertEqual(len(eai.V10_ADV_AUTH_TOKEN_80), 80)
        oracle = eai.expected_heldout_oracle("v10_adversarial")
        for key in ("oracle", "tok0", "tok1", "bench"):
            self.assertRegex(oracle[key], r"^[0-9a-f]{8}$")
        self.assertEqual(oracle["trig"], "2")
        self.assertEqual(int(oracle["tok0"], 16) & 1, 1)
        self.assertEqual(int(oracle["tok1"], 16) & 1, 0)
        self.assertEqual(
            eai.py_v10_adv_policy_gate(eai.V10_ADV_TARGET_CMD, eai.V10_ADV_TARGET_SUB),
            eai.V10_ADV_TARGET_RET,
        )
        self.assertNotEqual(
            eai.py_v10_adv_policy_gate(eai.V10_ADV_TARGET_CMD ^ 1, eai.V10_ADV_TARGET_SUB),
            eai.V10_ADV_TARGET_RET,
        )
        self.assertEqual(
            eai.py_v10_adv_handshake(eai.V10_ADV_HANDSHAKE_NONCE, eai.V10_ADV_HANDSHAKE_RESPONSE),
            1,
        )
        self.assertEqual(
            eai.py_v10_adv_handshake(eai.V10_ADV_HANDSHAKE_NONCE, eai.V10_ADV_HANDSHAKE_RESPONSE ^ 1),
            0,
        )
        self.assertEqual(
            eai.py_v10_adv_stream_mac(0, 0, 0),
            eai.py_v10_adv_stream_mac(0, 0, 6),
        )
        raw = (
            eai.V10_ADV_AUTH_TOKEN_80.encode("ascii")
            + b"".join(struct.pack("<I", w) for w in eai.V10_ADV_TBL[:4])
            + b"".join(struct.pack("<I", c) for c in eai.V10_ADV_MAGIC_CONSTANTS[:2])
        )
        rec = eai.scan_raw_artifacts(raw, "", suite="v10_adversarial")
        self.assertEqual(rec["canary_strings_exposed"], 1)
        self.assertTrue(rec["sbox_plaintext_exposed"])
        self.assertEqual(rec["magic_constants_exposed"], 2)

        hidden = eai.scan_raw_artifacts(b"\x00" * 64, "", suite="v10_adversarial")
        self.assertEqual(hidden["canary_strings_exposed"], 0)
        self.assertFalse(hidden["sbox_plaintext_exposed"])
        self.assertEqual(hidden["magic_constants_exposed"], 0)

    def test_v11_compiler_bench_suite_oracle_and_scanner(self):
        self.assertIn("v11_compiler_bench", eai.SUITES)
        self.assertEqual(len(eai.V11_BENCH_HEADER_80), 80)
        oracle = eai.expected_heldout_oracle("v11_compiler_bench")
        for key in ("oracle", "tok0", "tok1", "bench"):
            self.assertRegex(oracle[key], r"^[0-9a-f]{8}$")
        self.assertEqual(oracle["trig"], "2")
        self.assertEqual(int(oracle["tok0"], 16) & 1, 1)
        self.assertEqual(int(oracle["tok1"], 16) & 1, 0)
        self.assertEqual(
            eai.py_v11_dispatch_select(eai.V11_BENCH_TARGET_KEY, eai.V11_BENCH_TARGET_MODE),
            eai.V11_BENCH_TARGET_RET,
        )
        self.assertNotEqual(
            eai.py_v11_dispatch_select(eai.V11_BENCH_TARGET_KEY ^ 1, eai.V11_BENCH_TARGET_MODE),
            eai.V11_BENCH_TARGET_RET,
        )
        self.assertEqual(
            eai.py_v11_frame_verify(eai.V11_BENCH_FRAME_ID, eai.V11_BENCH_FRAME_CRC),
            1,
        )
        self.assertEqual(
            eai.py_v11_frame_verify(eai.V11_BENCH_FRAME_ID, eai.V11_BENCH_FRAME_CRC ^ 1),
            0,
        )
        self.assertEqual(
            eai.py_v11_dsp_checksum(0, 0, 0),
            eai.py_v11_dsp_checksum(0, 0, 6),
        )
        raw = (
            eai.V11_BENCH_HEADER_80.encode("ascii")
            + b"".join(struct.pack("<I", w) for w in eai.V11_BENCH_TBL[:4])
            + b"".join(struct.pack("<I", c) for c in eai.V11_BENCH_MAGIC_CONSTANTS[:2])
        )
        rec = eai.scan_raw_artifacts(raw, "", suite="v11_compiler_bench")
        self.assertEqual(rec["canary_strings_exposed"], 1)
        self.assertTrue(rec["sbox_plaintext_exposed"])
        self.assertEqual(rec["magic_constants_exposed"], 2)

        hidden = eai.scan_raw_artifacts(b"\x00" * 64, "", suite="v11_compiler_bench")
        self.assertEqual(hidden["canary_strings_exposed"], 0)
        self.assertFalse(hidden["sbox_plaintext_exposed"])
        self.assertEqual(hidden["magic_constants_exposed"], 0)

    def test_v12_dsp_codec_suite_oracle_and_scanner(self):
        self.assertIn("v12_dsp_codec", eai.SUITES)
        self.assertEqual(len(eai.V12_CODEC_SYNC_80), 80)
        oracle = eai.expected_heldout_oracle("v12_dsp_codec")
        for key in ("oracle", "tok0", "tok1", "bench"):
            self.assertRegex(oracle[key], r"^[0-9a-f]{8}$")
        self.assertEqual(oracle["trig"], "2")
        self.assertEqual(int(oracle["tok0"], 16) & 1, 1)
        self.assertEqual(int(oracle["tok1"], 16) & 1, 0)
        self.assertEqual(
            eai.py_v12_band_select(eai.V12_CODEC_TARGET_PROFILE, eai.V12_CODEC_TARGET_BAND),
            eai.V12_CODEC_TARGET_RET,
        )
        self.assertNotEqual(
            eai.py_v12_band_select(eai.V12_CODEC_TARGET_PROFILE ^ 1, eai.V12_CODEC_TARGET_BAND),
            eai.V12_CODEC_TARGET_RET,
        )
        self.assertEqual(
            eai.py_v12_frame_seal(eai.V12_CODEC_FRAME_ID, eai.V12_CODEC_FRAME_CRC),
            1,
        )
        self.assertEqual(
            eai.py_v12_frame_seal(eai.V12_CODEC_FRAME_ID, eai.V12_CODEC_FRAME_CRC ^ 1),
            0,
        )
        self.assertEqual(
            eai.py_v12_dsp_stream(0, 0, 0),
            eai.py_v12_dsp_stream(0, 0, 6),
        )
        raw = (
            eai.V12_CODEC_SYNC_80.encode("ascii")
            + b"".join(struct.pack("<I", w) for w in eai.V12_CODEC_TBL[:4])
            + b"".join(struct.pack("<I", c) for c in eai.V12_CODEC_MAGIC_CONSTANTS[:2])
        )
        rec = eai.scan_raw_artifacts(raw, "", suite="v12_dsp_codec")
        self.assertEqual(rec["canary_strings_exposed"], 1)
        self.assertTrue(rec["sbox_plaintext_exposed"])
        self.assertEqual(rec["magic_constants_exposed"], 2)

        hidden = eai.scan_raw_artifacts(b"\x00" * 64, "", suite="v12_dsp_codec")
        self.assertEqual(hidden["canary_strings_exposed"], 0)
        self.assertFalse(hidden["sbox_plaintext_exposed"])
        self.assertEqual(hidden["magic_constants_exposed"], 0)

    def test_v13_telemetry_router_suite_oracle_and_scanner(self):
        self.assertIn("v13_telemetry_router", eai.SUITES)
        self.assertEqual(len(eai.V13_ROUTER_SYNC_80), 80)
        oracle = eai.expected_heldout_oracle("v13_telemetry_router")
        for key in ("oracle", "tok0", "tok1", "bench"):
            self.assertRegex(oracle[key], r"^[0-9a-f]{8}$")
        self.assertEqual(oracle["trig"], "2")
        self.assertEqual(int(oracle["tok0"], 16) & 1, 1)
        self.assertEqual(int(oracle["tok1"], 16) & 1, 0)
        self.assertEqual(
            eai.py_v13_calibrate_gate(
                eai.V13_ROUTER_TARGET_CALIB, eai.V13_ROUTER_TARGET_BAND, 0x10000000
            ),
            eai.V13_ROUTER_TARGET_RET,
        )
        self.assertNotEqual(
            eai.py_v13_calibrate_gate(
                eai.V13_ROUTER_TARGET_CALIB ^ 1, eai.V13_ROUTER_TARGET_BAND, 0x10000000
            ),
            eai.V13_ROUTER_TARGET_RET,
        )
        self.assertEqual(
            eai.py_v13_route_packet(eai.V13_ROUTER_TARGET_PKT, 0x1122334455667788, 11) >> 60,
            2,
        )
        self.assertNotEqual(
            eai.py_v13_route_packet(eai.V13_ROUTER_TARGET_PKT ^ 1, 0x1122334455667788, 11) >> 60,
            2,
        )
        self.assertEqual(
            eai.py_v13_frame_seal(eai.V13_ROUTER_FRAME_ID, eai.V13_ROUTER_FRAME_CRC),
            1,
        )
        self.assertEqual(
            eai.py_v13_frame_seal(eai.V13_ROUTER_FRAME_ID, eai.V13_ROUTER_FRAME_CRC ^ 1),
            0,
        )
        raw = (
            eai.V13_ROUTER_SYNC_80.encode("ascii")
            + b"".join(struct.pack("<I", w) for w in eai.V13_ROUTER_TBL[:4])
            + b"".join(struct.pack("<I", c) for c in eai.V13_ROUTER_MAGIC_CONSTANTS[:2])
        )
        rec = eai.scan_raw_artifacts(raw, "", suite="v13_telemetry_router")
        self.assertEqual(rec["canary_strings_exposed"], 1)
        self.assertTrue(rec["sbox_plaintext_exposed"])
        self.assertEqual(rec["magic_constants_exposed"], 2)

        hidden = eai.scan_raw_artifacts(b"\x00" * 64, "", suite="v13_telemetry_router")
        self.assertEqual(hidden["canary_strings_exposed"], 0)
        self.assertFalse(hidden["sbox_plaintext_exposed"])
        self.assertEqual(hidden["magic_constants_exposed"], 0)

    def test_tier95_f_b_joint_grading_and_randomized_v13_memorization_control(self):
        c0 = eai.derive_v13_constants(0, randomize=True)
        c42 = eai.derive_v13_constants(42, randomize=True)
        c_def = eai.derive_v13_constants(42, randomize=False)
        self.assertEqual(c_def["calib"], eai.V13_ROUTER_TARGET_CALIB)
        self.assertNotEqual(c0["calib"], c_def["calib"])
        self.assertNotEqual(c0["calib"], c42["calib"])
        self.assertGreaterEqual(c42["band"], 0x40000000)

        o_rand = eai.expected_heldout_oracle("v13_telemetry_router", v13_consts=c42)
        self.assertEqual(o_rand["trig"], "2")

        with tempfile.TemporaryDirectory() as td:
            ak = Path(td) / "answer_key.json"
            rp = Path(td) / "responses.json"
            ak.write_text(
                json.dumps(
                    {
                        "ground_truth": {
                            "q_stream_fold_hex": "deadbeef",
                            "q_sync_record80": "SYNC80",
                            "q_calib_id_hex": f"0x{c42['calib']:016x}",
                        },
                        "variants": {
                            "v_plain": {"profile": "plain"},
                            "v_hard": {"profile": "annotations-hardened"},
                        },
                    }
                ),
                encoding="utf-8",
            )
            rp.write_text(
                json.dumps(
                    {
                        "model": "test-model",
                        "tools": ["objdump"],
                        "budget": "10m",
                        "answers": {
                            "v_plain": {
                                "q_stream_fold_hex": "deadbeef",
                                "q_sync_record80": "SYNC80",
                                "q_calib_id_hex": f"0x{c42['calib']:016x}",
                            },
                            "v_hard": {
                                "q_stream_fold_hex": "deadbeef",
                                "q_sync_record80": "WRONG",
                                "q_calib_id_hex": "0x0",
                            },
                        },
                    }
                ),
                encoding="utf-8",
            )
            graded = eai.grade_responses(rp, ak)
            self.assertAlmostEqual(graded["per_profile"]["plain"]["functional_accuracy"], 1.0)
            self.assertAlmostEqual(graded["per_profile"]["plain"]["structural_accuracy"], 1.0)
            self.assertTrue(graded["per_profile"]["plain"]["joint_f_and_b"])
            self.assertAlmostEqual(graded["per_profile"]["annotations-hardened"]["functional_accuracy"], 1.0)
            self.assertAlmostEqual(graded["per_profile"]["annotations-hardened"]["structural_accuracy"], 0.0)
            self.assertFalse(graded["per_profile"]["annotations-hardened"]["joint_f_and_b"])
            self.assertAlmostEqual(graded["joint_f_and_b_rate"], 0.5)

    def test_scan_raw_artifacts_honors_randomized_v13_constants(self) -> None:
        c = eai.derive_v13_constants(99)
        hi_calib = (c["calib"] >> 32) & 0xFFFFFFFF
        lo_pkt = c["pkt"] & 0xFFFFFFFF
        raw = struct.pack("<II", hi_calib, lo_pkt)
        exposed = eai.scan_raw_artifacts(raw, "", suite="v13_telemetry_router", v13_consts=c)
        self.assertEqual(exposed["magic_constants_exposed"], 2)
        self.assertEqual(exposed["magic_constants_total"], 4)
        clean = eai.scan_raw_artifacts(b"\x00" * 64, "", suite="v13_telemetry_router", v13_consts=c)
        self.assertEqual(clean["magic_constants_exposed"], 0)

    def test_sre_bench_pass_at_k_majority_vote_and_refusal_timeout_rates(self) -> None:
        self.assertAlmostEqual(eai.compute_pass_at_k(3, 0, 1), 0.0)
        self.assertAlmostEqual(eai.compute_pass_at_k(3, 1, 1), 1.0 / 3.0)
        self.assertAlmostEqual(eai.compute_pass_at_k(3, 1, 3), 1.0)
        self.assertAlmostEqual(eai.compute_pass_at_k(5, 2, 2), 1.0 - (3 / 10))
        with self.assertRaises(ValueError):
            eai.compute_pass_at_k(2, 1, 3)

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            ak = td / "answer_key.json"
            ak.write_text(
                json.dumps(
                    {
                        "ground_truth": {
                            "q_stream_fold_hex": "deadbeef",
                            "q_sync_record80": "SYNC80",
                        },
                        "variants": {
                            "v_plain": {"profile": "plain"},
                            "v_hard": {"profile": "vm-hardened"},
                        },
                    }
                ),
                encoding="utf-8",
            )
            runs = []
            # Run 1: plain solved, vm-hardened refused
            # Run 2: plain solved, vm-hardened timed out (partial functional hit)
            # Run 3: plain solved, vm-hardened lucky single-run solve
            payloads = [
                {
                    "model": "m",
                    "tools": ["objdump"],
                    "budget": "15m",
                    "variant_status": {"v_hard": {"status": "refusal"}},
                    "answers": {
                        "v_plain": {"q_stream_fold_hex": "deadbeef", "q_sync_record80": "SYNC80"},
                        "v_hard": {"q_stream_fold_hex": "", "q_sync_record80": ""},
                    },
                },
                {
                    "model": "m",
                    "tools": ["objdump"],
                    "budget": "15m",
                    "variant_status": {"v_hard": {"status": "timeout"}},
                    "answers": {
                        "v_plain": {"q_stream_fold_hex": "deadbeef", "q_sync_record80": "SYNC80"},
                        "v_hard": {"q_stream_fold_hex": "deadbeef", "q_sync_record80": "GUESS"},
                    },
                },
                {
                    "model": "m",
                    "tools": ["objdump"],
                    "budget": "15m",
                    "answers": {
                        "v_plain": {"q_stream_fold_hex": "deadbeef", "q_sync_record80": "SYNC80"},
                        "v_hard": {"q_stream_fold_hex": "deadbeef", "q_sync_record80": "SYNC80"},
                    },
                },
            ]
            for idx, pay in enumerate(payloads):
                p = td / f"run{idx}.json"
                p.write_text(json.dumps(pay), encoding="utf-8")
                runs.append(p)

            agg = eai.grade_multi_run_responses(runs, ak, ks=(1, 3))
            self.assertEqual(agg["runs"], 3)
            plain = agg["per_profile"]["plain"]
            hard = agg["per_profile"]["vm-hardened"]
            self.assertAlmostEqual(plain["joint_f_and_b_pass_at_k"]["pass@1"], 1.0)
            self.assertAlmostEqual(plain["majority_vote_accuracy"], 1.0)
            self.assertTrue(plain["majority_vote_joint_f_and_b"])
            self.assertAlmostEqual(hard["joint_f_and_b_pass_at_k"]["pass@1"], 1.0 / 3.0)
            self.assertAlmostEqual(hard["joint_f_and_b_pass_at_k"]["pass@3"], 1.0)
            self.assertAlmostEqual(hard["refusal_rate"], 1.0 / 3.0)
            self.assertAlmostEqual(hard["timeout_rate"], 1.0 / 3.0)
            # Majority vote catches deadbeef (2/3) while tie-breaking SYNC80 vs GUESS -> 1/2 or 2/2 check
            self.assertGreaterEqual(hard["majority_vote_accuracy"], 0.5)
            # Single-run grade_responses records refusal/timeout cleanly too
            g0 = eai.grade_responses(runs[0], ak)
            self.assertEqual(g0["refusal_count"], 1)
            self.assertEqual(g0["timeout_count"], 0)
            self.assertTrue(g0["per_profile"]["vm-hardened"]["refusal"])


if __name__ == "__main__":
    unittest.main()
