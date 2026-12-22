# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Reject misleading target/CRT claims before creating qualification output."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from clang_toolchain import TARGETS, crt_imports

ROOT = Path(__file__).resolve().parents[1]


class ClangToolchainTests(unittest.TestCase):
    def test_cli_rejects_incomplete_or_inapplicable_configuration_without_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cases = [(["--clang-target", TARGETS[0]], "must be supplied together"),
                     (["--mingw-prefix", str(root)], "must be supplied together"),
                     (["--clang-target", TARGETS[0], "--mingw-prefix", "relative"], "must be absolute"),
                     (["--clang-target", TARGETS[0], "--mingw-prefix", str(root / "missing")],
                      "must be an existing directory")]
            if os.name != "nt":
                cases.append((["--clang-target", TARGETS[0], "--mingw-prefix", str(root)],
                              "requires native x86-64 Windows execution"))
            for script, suites in (("ci_smoke.py", ("clang", "pch", "wide-strings", "string-lazy", "flatten-keyed", "indirect-global-extended", "shuffle-layout", "vm-bit-intrinsics", "vm-scalar-intrinsics", "vm-handler-diversify", "nonlinear-mba", "function-merge", "outline-regions", "block-duplicate", "gep-dynamic")),
                                   ("clang_smoke.py", (None,))):
                for suite in suites:
                    selected = cases + ([(["--suite", "full", "--clang-target", TARGETS[0],
                                           "--mingw-prefix", str(root)],
                                          "supports only --suite clang, pch, wide-strings, string-lazy, flatten-keyed, indirect-global-extended, shuffle-layout, vm-bit-intrinsics, vm-scalar-intrinsics, vm-handler-diversify, nonlinear-mba, function-merge, outline-regions, block-duplicate, or gep-dynamic")]
                                        if script == "ci_smoke.py" else [])
                    for index, (flags, diagnostic) in enumerate(selected):
                        with self.subTest(script=script, suite=suite, flags=flags):
                            output = root / f"{script}-{suite}-{index}"
                            command = [sys.executable, ROOT / "scripts" / script,
                                       "--output", output]
                            if suite is not None:
                                command += ["--suite", suite]
                            result = subprocess.run([*map(str, command), *flags], capture_output=True,
                                                    text=True, timeout=10)
                            self.assertEqual(result.returncode, 2, result.stderr)
                            self.assertIn(diagnostic, result.stderr)
                            self.assertFalse(output.exists())

    def test_bit_intrinsic_cost_bounds_reject_without_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cases = (("vm-bit-intrinsics", "-1", "must be between 0 and 9"),
                     ("vm-bit-intrinsics", "10", "must be between 0 and 9"),
                     ("clang", "1", "requires --suite vm-bit-intrinsics, smoke, or full"))
            for index, (suite, count, diagnostic) in enumerate(cases):
                with self.subTest(suite=suite, count=count):
                    output = root / str(index)
                    result = subprocess.run(
                        [sys.executable, str(ROOT / "scripts/ci_smoke.py"), "--suite", suite,
                         "--vm-bit-intrinsics-cost-runs", count, "--output", str(output)],
                        capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn(diagnostic, result.stderr)
                    self.assertFalse(output.exists())

    def test_handler_diversify_cost_bounds_reject_without_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cases = (("vm-handler-diversify", "-1", "must be between 0 and 9"),
                     ("vm-handler-diversify", "10", "must be between 0 and 9"),
                     ("clang", "1", "requires --suite vm-handler-diversify, smoke, or full"))
            for index, (suite, count, diagnostic) in enumerate(cases):
                with self.subTest(suite=suite, count=count):
                    output = root / str(index)
                    result = subprocess.run(
                        [sys.executable, str(ROOT / "scripts/ci_smoke.py"), "--suite", suite,
                         "--vm-handler-diversify-cost-runs", count, "--output", str(output)],
                        capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn(diagnostic, result.stderr)
                    self.assertFalse(output.exists())

    def test_scalar_intrinsic_cost_bounds_reject_without_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cases = (("vm-scalar-intrinsics", "-1", "must be between 0 and 9"),
                     ("vm-scalar-intrinsics", "10", "must be between 0 and 9"),
                     ("clang", "1", "requires --suite vm-scalar-intrinsics, smoke, or full"))
            for index, (suite, count, diagnostic) in enumerate(cases):
                with self.subTest(suite=suite, count=count):
                    output = root / str(index)
                    result = subprocess.run(
                        [sys.executable, str(ROOT / "scripts/ci_smoke.py"), "--suite", suite,
                         "--vm-scalar-intrinsics-cost-runs", count, "--output", str(output)],
                        capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn(diagnostic, result.stderr)
                    self.assertFalse(output.exists())

    def test_nonlinear_mba_cost_bounds_reject_without_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cases = (("nonlinear-mba", "-1", "must be between 0 and 9"),
                     ("nonlinear-mba", "10", "must be between 0 and 9"),
                     ("clang", "1", "requires --suite nonlinear-mba, smoke, or full"))
            for index, (suite, count, diagnostic) in enumerate(cases):
                with self.subTest(suite=suite, count=count):
                    output = root / str(index)
                    result = subprocess.run(
                        [sys.executable, str(ROOT / "scripts/ci_smoke.py"), "--suite", suite,
                         "--nonlinear-mba-cost-runs", count, "--output", str(output)],
                        capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn(diagnostic, result.stderr)
                    self.assertFalse(output.exists())

    def test_function_merge_cost_bounds_reject_without_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cases = (("function-merge", "-1", "must be between 0 and 9"),
                     ("function-merge", "10", "must be between 0 and 9"),
                     ("clang", "1", "requires --suite function-merge, smoke, or full"))
            for index, (suite, count, diagnostic) in enumerate(cases):
                with self.subTest(suite=suite, count=count):
                    output = root / str(index)
                    result = subprocess.run(
                        [sys.executable, str(ROOT / "scripts/ci_smoke.py"), "--suite", suite,
                         "--function-merge-cost-runs", count, "--output", str(output)],
                        capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn(diagnostic, result.stderr)
                    self.assertFalse(output.exists())

    def test_outline_regions_cost_bounds_reject_without_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cases = (("outline-regions", "-1", "must be between 0 and 9"),
                     ("outline-regions", "10", "must be between 0 and 9"),
                     ("clang", "1", "requires --suite outline-regions, smoke, or full"))
            for index, (suite, count, diagnostic) in enumerate(cases):
                with self.subTest(suite=suite, count=count):
                    output = root / str(index)
                    result = subprocess.run(
                        [sys.executable, str(ROOT / "scripts/ci_smoke.py"), "--suite", suite,
                         "--outline-regions-cost-runs", count, "--output", str(output)],
                        capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn(diagnostic, result.stderr)
                    self.assertFalse(output.exists())

    def test_block_duplicate_cost_bounds_reject_without_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cases = (("block-duplicate", "-1", "must be between 0 and 9"),
                     ("block-duplicate", "10", "must be between 0 and 9"),
                     ("clang", "1", "requires --suite block-duplicate, smoke, or full"))
            for index, (suite, count, diagnostic) in enumerate(cases):
                with self.subTest(suite=suite, count=count):
                    output = root / str(index)
                    result = subprocess.run(
                        [sys.executable, str(ROOT / "scripts/ci_smoke.py"), "--suite", suite,
                         "--block-duplicate-cost-runs", count, "--output", str(output)],
                        capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn(diagnostic, result.stderr)
                    self.assertFalse(output.exists())

    def test_gep_dynamic_cost_bounds_reject_without_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cases = (("gep-dynamic", "-1", "must be between 0 and 9"),
                     ("gep-dynamic", "10", "must be between 0 and 9"),
                     ("clang", "1", "requires --suite gep-dynamic, smoke, or full"))
            for index, (suite, count, diagnostic) in enumerate(cases):
                with self.subTest(suite=suite, count=count):
                    output = root / str(index)
                    result = subprocess.run(
                        [sys.executable, str(ROOT / "scripts/ci_smoke.py"), "--suite", suite,
                         "--gep-dynamic-cost-runs", count, "--output", str(output)],
                        capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn(diagnostic, result.stderr)
                    self.assertFalse(output.exists())

    def test_string_lazy_cost_bounds_reject_without_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cases = (("string-lazy", "-1", "must be between 0 and 9"),
                     ("string-lazy", "10", "must be between 0 and 9"),
                     ("clang", "1", "requires --suite string-lazy, smoke, or full"))
            for index, (suite, count, diagnostic) in enumerate(cases):
                with self.subTest(suite=suite, count=count):
                    output = root / str(index)
                    result = subprocess.run(
                        [sys.executable, str(ROOT / "scripts/ci_smoke.py"), "--suite", suite,
                         "--string-lazy-cost-runs", count, "--output", str(output)],
                        capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn(diagnostic, result.stderr)
                    self.assertFalse(output.exists())
    def test_flatten_keyed_cost_bounds_reject_without_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cases = (("flatten-keyed", "-1", "must be between 0 and 9"),
                     ("flatten-keyed", "10", "must be between 0 and 9"),
                     ("clang", "1", "requires --suite flatten-keyed, smoke, or full"))
            for index, (suite, count, diagnostic) in enumerate(cases):
                with self.subTest(suite=suite, count=count):
                    output = root / str(index)
                    result = subprocess.run(
                        [sys.executable, str(ROOT / "scripts/ci_smoke.py"), "--suite", suite,
                         "--flatten-keyed-cost-runs", count, "--output", str(output)],
                        capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn(diagnostic, result.stderr)
                    self.assertFalse(output.exists())

    def test_indirect_global_extended_cost_bounds_reject_without_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cases = (("indirect-global-extended", "-1", "must be between 0 and 9"),
                     ("indirect-global-extended", "10", "must be between 0 and 9"),
                     ("clang", "1", "requires --suite indirect-global-extended, smoke, or full"))
            for index, (suite, count, diagnostic) in enumerate(cases):
                with self.subTest(suite=suite, count=count):
                    output = root / str(index)
                    result = subprocess.run(
                        [sys.executable, str(ROOT / "scripts/ci_smoke.py"), "--suite", suite,
                         "--indirect-global-extended-cost-runs", count, "--output", str(output)],
                        capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn(diagnostic, result.stderr)
                    self.assertFalse(output.exists())

    def test_shuffle_layout_cost_bounds_reject_without_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cases = (("shuffle-layout", "-1", "must be between 0 and 9"),
                     ("shuffle-layout", "10", "must be between 0 and 9"),
                     ("clang", "1", "requires --suite shuffle-layout, smoke, or full"))
            for index, (suite, count, diagnostic) in enumerate(cases):
                with self.subTest(suite=suite, count=count):
                    output = root / str(index)
                    result = subprocess.run(
                        [sys.executable, str(ROOT / "scripts/ci_smoke.py"), "--suite", suite,
                         "--shuffle-layout-cost-runs", count, "--output", str(output)],
                        capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn(diagnostic, result.stderr)
                    self.assertFalse(output.exists())


    def test_crt_identity_distinguishes_the_two_target_labels(self):
        self.assertEqual(crt_imports(["KERNEL32.dll", "MSVCRT.dll"], TARGETS[0]), ["MSVCRT.dll"])
        for target in (TARGETS[1], TARGETS[2]):
            for name in ("ucrtbase.dll", "api-ms-win-crt-runtime-l1-1-0.dll"):
                self.assertEqual(crt_imports(["KERNEL32.dll", name], target), [name])

    def test_wrong_missing_and_mixed_crts_fail(self):
        for target, imports in ((TARGETS[0], ["ucrtbase.dll"]),
                                (TARGETS[1], ["msvcrt.dll"]),
                                (TARGETS[2], ["msvcrt.dll"]),
                                (TARGETS[0], ["KERNEL32.dll"]),
                                (TARGETS[1], ["KERNEL32.dll"]),
                                (TARGETS[2], ["KERNEL32.dll"]),
                                (TARGETS[0], ["msvcrt.dll", "ucrtbase.dll"]),
                                (TARGETS[1], ["msvcrt.dll", "api-ms-win-crt-stdio-l1-1-0.dll"]),
                                (TARGETS[2], ["msvcrt.dll", "api-ms-win-crt-stdio-l1-1-0.dll"])):
            with self.subTest(target=target, imports=imports):
                with self.assertRaisesRegex(RuntimeError, "wrong or missing CRT imports"):
                    crt_imports(imports, target)

    def test_arm64_clang_target_requires_native_arm64_windows(self):
        if os.name == "nt":
            return
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "arm64-out"
            result = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts/ci_smoke.py"),
                    "--suite",
                    "clang",
                    "--clang-target",
                    TARGETS[2],
                    "--mingw-prefix",
                    str(root),
                    "--output",
                    str(output),
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("requires native ARM64 Windows execution", result.stderr)
            self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
