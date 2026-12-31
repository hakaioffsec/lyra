# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit tests for parallel Runner task execution, intermediate pruning, and SDK receipt hashing."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

import build_llvm
import ci_smoke

ROOT = Path(__file__).resolve().parents[1]


class CiSmokeParallelTests(unittest.TestCase):
    def test_nonpositive_jobs_rejected_without_creating_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for value in ("0", "-2"):
                with self.subTest(jobs=value):
                    output = root / f"out-{value}"
                    result = subprocess.run(
                        [
                            sys.executable,
                            str(ROOT / "scripts/ci_smoke.py"),
                            "--suite", "smoke",
                            "--jobs", value,
                            "--output", str(output),
                        ],
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn("--jobs must be positive", result.stderr)
                    self.assertFalse(output.exists())

    def test_run_tasks_isolates_env_and_merges_in_registration_order(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "out"
            output.mkdir()
            runner = ci_smoke.Runner(output, output, output / "lyra", jobs=4)
            seen_envs = {}

            def make_task(idx, delay):
                def task(r):
                    r.env["LYRA_COVERAGE"] = f"task-{idx}"
                    time.sleep(delay)
                    seen_envs[idx] = r.env["LYRA_COVERAGE"]
                    r.report[f"suite_{idx}"] = {"idx": idx}
                    r.case(f"suite-{idx}/case-0", lambda d: (d / "ok.log").write_text("ok\n", encoding="utf-8"))
                return task

            # Task 2 has highest priority and shortest delay, task 0 slowest;
            # merged report order must still be [0, 1, 2, 3].
            delays = [0.06, 0.04, 0.01, 0.03]
            weights = [10, 20, 90, 50]
            tasks = [make_task(i, delays[i]) for i in range(4)]
            runner.run_tasks(tasks, priority=lambda i: weights[i])

            self.assertEqual(seen_envs, {0: "task-0", 1: "task-1", 2: "task-2", 3: "task-3"})
            self.assertNotIn("LYRA_COVERAGE", runner.env)
            self.assertEqual(
                [row["name"] for row in runner.report["results"]],
                [f"suite-{i}/case-0" for i in range(4)],
            )
            for i in range(4):
                self.assertEqual(runner.report[f"suite_{i}"], {"idx": i})
            report = json.loads((output / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(len(report["results"]), 4)
            self.assertTrue((output / "junit.xml").is_file())

    def test_prune_passed_intermediates_keeps_logs_and_failed_cases(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "out"
            output.mkdir()
            runner = ci_smoke.Runner(output, output, output / "lyra", prune_passed=True)

            def pass_case(directory):
                (directory / "compile.stdout.log").write_text("ok\n", encoding="utf-8")
                (directory / "compile.command.json").write_text("{}\n", encoding="utf-8")
                (directory / "unit.o").write_bytes(b"\x00" * 64)
                (directory / "unit.ll").write_text("; ir\n", encoding="utf-8")
                (directory / "libfoo.a.before").write_bytes(b"!<arch>\n" + b"\x00" * 32)
                (directory / "libfoo.a.after").write_bytes(b"!<arch>\n" + b"\x00" * 32)
                (directory / "oracle").write_bytes(b"\x7fELF" + b"\x00" * 32)
                (directory / "tmp").mkdir()
                (directory / "tmp" / "scratch.o").write_bytes(b"\x00" * 16)

            def fail_case(directory):
                (directory / "compile.stderr.log").write_text("boom\n", encoding="utf-8")
                (directory / "broken.o").write_bytes(b"\x00" * 64)
                (directory / "broken_bin").write_bytes(b"\x7fELF" + b"\x00" * 32)
                raise RuntimeError("intentional failure")

            self.assertTrue(runner.case("group-pass/case-0", pass_case))
            self.assertFalse(runner.case("group-fail/case-0", fail_case))
            runner.save_report()
            runner.prune_passed_intermediates()

            pass_dir = output / "group-pass/case-0"
            self.assertTrue((pass_dir / "compile.stdout.log").is_file())
            self.assertTrue((pass_dir / "compile.command.json").is_file())
            self.assertFalse((pass_dir / "unit.o").exists())
            self.assertFalse((pass_dir / "unit.ll").exists())
            self.assertFalse((pass_dir / "libfoo.a.before").exists())
            self.assertFalse((pass_dir / "libfoo.a.after").exists())
            self.assertFalse((pass_dir / "oracle").exists())
            self.assertFalse((pass_dir / "tmp").exists())

            fail_dir = output / "group-fail/case-0"
            self.assertTrue((fail_dir / "failure.log").is_file())
            self.assertTrue((fail_dir / "compile.stderr.log").is_file())
            self.assertTrue((fail_dir / "broken.o").is_file())
            self.assertTrue((fail_dir / "broken_bin").is_file())

    def test_provider_digest_normalizes_homebrew_install_receipt_timestamps(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            r1 = root / "a" / "INSTALL_RECEIPT.json"
            r2 = root / "b" / "INSTALL_RECEIPT.json"
            r3 = root / "c" / "INSTALL_RECEIPT.json"
            r1.parent.mkdir()
            r2.parent.mkdir()
            r3.parent.mkdir()
            base = {"built_as_bottle": True, "poured_from_bottle": True, "stdlib": "libc++"}
            r1.write_text(json.dumps({**base, "time": 1000, "homebrew_version": "4.0.0"}), encoding="utf-8")
            r2.write_text(json.dumps({**base, "time": 2000, "homebrew_version": "4.1.0"}), encoding="utf-8")
            r3.write_text(json.dumps({**base, "stdlib": "libstdc++", "time": 1000}), encoding="utf-8")

            self.assertEqual(build_llvm._provider_digest(r1), build_llvm._provider_digest(r2))
            self.assertNotEqual(build_llvm._provider_digest(r1), build_llvm._provider_digest(r3))

    def test_provider_digest_normalizes_homebrew_sbom_spdx_creation_info(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            s1 = root / "a" / "sbom.spdx.json"
            s2 = root / "b" / "sbom.spdx.json"
            s3 = root / "c" / "sbom.spdx.json"
            for p in (s1, s2, s3):
                p.parent.mkdir()
            base = {
                "SPDXID": "SPDXRef-DOCUMENT",
                "spdxVersion": "SPDX-2.3",
                "name": "SBOM-SPDX-llvm-23.1.6",
                "packages": [{"name": "llvm", "versionInfo": "23.1.6"}],
            }
            s1.write_text(
                json.dumps({**base, "creationInfo": {"created": "2026-12-01T00:00:00Z", "creators": ["Tool: brew@1"]}}),
                encoding="utf-8",
            )
            s2.write_text(
                json.dumps({**base, "creationInfo": {"created": "2026-12-31T23:59:59Z", "creators": ["Tool: brew@2"]}}),
                encoding="utf-8",
            )
            s3.write_text(
                json.dumps({
                    **base,
                    "packages": [{"name": "llvm", "versionInfo": "23.1.7"}],
                    "creationInfo": {"created": "2026-12-01T00:00:00Z", "creators": ["Tool: brew@1"]},
                }),
                encoding="utf-8",
            )
            self.assertEqual(build_llvm._provider_digest(s1), build_llvm._provider_digest(s2))
            self.assertNotEqual(build_llvm._provider_digest(s1), build_llvm._provider_digest(s3))

    def test_clang_smoke_nonpositive_jobs_rejected_without_creating_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "out-clang-0"
            result = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts/clang_smoke.py"),
                    "--jobs", "0",
                    "--output", str(output),
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("--jobs must be positive", result.stderr)
            self.assertFalse(output.exists())

    def test_clang_smoke_parallel_run_suite_preserves_order_and_shares_reference(self):
        import clang_smoke
        from unittest import mock

        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "out-clang-par"
            output.mkdir()
            runner = ci_smoke.Runner(output, output, output / "lyra", jobs=4)
            seen_refs = []

            def fake_preflight(self, directory):
                self.sdk = "/fake/sdk"

            def fake_project(self, directory, flags, seed, *, launcher=True, incremental=False):
                if not launcher:
                    self.reference = b"clang native: 1 revision=7\n"
                else:
                    time.sleep(0.01 if seed == 0 else 0.0)
                    seen_refs.append((self.reference, self.sdk, getattr(self.runner, "_is_child", False)))

            with (
                mock.patch.object(clang_smoke.ClangSuite, "preflight", fake_preflight),
                mock.patch.object(clang_smoke.ClangSuite, "project", fake_project),
                mock.patch.object(clang_smoke.ClangSuite, "manual", lambda self, d: None),
                mock.patch.object(clang_smoke.ClangSuite, "constructor_modes", lambda self, d: None),
                mock.patch.object(clang_smoke.ClangSuite, "imports", lambda self, d: None),
                mock.patch.object(clang_smoke.ClangSuite, "compile_commands", lambda self, d: None),
                mock.patch.object(clang_smoke.ClangSuite, "shim_and_compile_link", lambda self, d: None),
            ):
                clang_smoke.run_suite(runner, full=False)

            names = [r["name"] for r in runner.report["results"]]
            self.assertEqual(names[0], "clang/preflight")
            self.assertEqual(names[1], "clang/plain")
            self.assertEqual(names[2], "clang/no-pass")
            self.assertEqual(names[-1], "clang/shim-and-compile-link")
            self.assertTrue(all(r["status"] == "passed" for r in runner.report["results"]))
            self.assertTrue(seen_refs)
            self.assertTrue(all(ref == b"clang native: 1 revision=7\n" and sdk == "/fake/sdk" and is_c
                                for ref, sdk, is_c in seen_refs))


if __name__ == "__main__":
    unittest.main()
