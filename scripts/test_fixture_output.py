# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise CLI path rejection without allowing compiler or recursive-copy work."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parent


class FixtureOutputTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.checkout = self.root / "checkout"
        shutil.copytree(SCRIPTS, self.checkout / "scripts",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        self.sdk = self.root / "empty-sdk"
        self.sdk.mkdir()

    def run_cli(self, script, output, *options):
        # An empty SDK and absent Lyra bound regressions to preflight even if a
        # path guard disappears. No compiler substitutes or real fixture copies.
        return subprocess.run(
            [sys.executable, str(self.checkout / "scripts" / script),
             "--output", str(output), "--llvm-bin", str(self.sdk),
             "--lyra", str(self.root / "absent-lyra"), *options],
            cwd=self.root, env=os.environ | {"PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True, text=True, timeout=10)

    def fixture(self, name):
        directory = self.checkout / name
        directory.mkdir(parents=True, exist_ok=True)
        sentinel = directory / "source-sentinel.txt"
        sentinel.write_bytes(b"source fixture must remain unchanged\x00\xff")
        return directory, sentinel

    def alias(self, path, target):
        if os.name == "nt":
            subprocess.run(["cmd", "/d", "/c", "mklink", "/J", str(path), str(target)],
                           check=True, capture_output=True, timeout=10)
        else:
            path.symlink_to(target, target_is_directory=True)

    def test_nested_fixture_outputs_are_rejected_before_parent_creation(self):
        for suite, fixture in (("pch", "tests/pch_native"),
                               ("pch", "tests/pch_cmake_project"),
                               ("lto", "tests/lto_native"),
                               ("policy", "tests/function_policy_project"),
                               ("dylib", "tests/rust_dylib_project"),
                               ("clang", "tests/clang_project"),
                               ("smoke", "tests/test_project")):
            with self.subTest(suite=suite, fixture=fixture):
                source, sentinel = self.fixture(fixture)
                before = sentinel.read_bytes()
                output = source / "fresh" / "diagnostics"
                result = self.run_cli("ci_smoke.py", output, "--suite", suite)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("source", result.stderr)
                self.assertFalse(output.parent.exists())
                self.assertEqual(sentinel.read_bytes(), before)
        source, sentinel = self.fixture("tests/function_policy_project")
        output = source / "policy-fresh" / "diagnostics"
        before = sentinel.read_bytes()
        result = self.run_cli("function_policy_smoke.py", output)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("source fixture", result.stderr)
        self.assertFalse(output.parent.exists())
        self.assertEqual(sentinel.read_bytes(), before)

    def test_aliases_into_fixtures_are_rejected(self):
        for script, fixture, options in (
                ("ci_smoke.py", "tests/pch_native", ("--suite", "pch")),
                ("function_policy_smoke.py", "tests/function_policy_project", ())):
            with self.subTest(script=script):
                source, sentinel = self.fixture(fixture)
                before = sentinel.read_bytes()
                alias = self.root / (script + "-alias")
                self.alias(alias, source)
                output = alias / "fresh" / "diagnostics"
                result = self.run_cli(script, output, *options)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse((source / "fresh").exists())
                self.assertEqual(sentinel.read_bytes(), before)

    def test_existing_and_relative_outputs_remain_rejected(self):
        existing = self.root / "existing"
        existing.mkdir()
        sentinel = existing / "retained.txt"
        sentinel.write_bytes(b"preserve existing evidence")
        for script in ("ci_smoke.py", "function_policy_smoke.py"):
            for output in (existing, Path("relative") / "diagnostics"):
                with self.subTest(script=script, output=output):
                    result = self.run_cli(script, output)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertEqual(sentinel.read_bytes(), b"preserve existing evidence")
                    self.assertFalse((existing / "report.json").exists())
                    self.assertFalse((self.root / "relative").exists())

    def test_external_alias_still_reaches_bounded_tool_preflight(self):
        external = self.root / "external"
        external.mkdir()
        alias = self.root / "external-alias"
        self.alias(alias, external)
        result = self.run_cli("ci_smoke.py", alias / "diagnostics", "--suite", "clang")
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads((external / "diagnostics/report.json").read_text(encoding="utf-8"))
        self.assertEqual([(row["name"], row["status"]) for row in report["results"]],
                         [("clang/preflight", "failed")])
        self.assertIn("missing Lyra executable", report["results"][0]["error"])


if __name__ == "__main__":
    unittest.main()
