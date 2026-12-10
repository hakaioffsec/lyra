"""Portable filesystem safeguards; these fixtures never qualify a native SDK."""

import errno
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from clang_sdk import apply_patch, publish
from clang_driver_regress import regress


class ClangPublicationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.prefix = self.root / "private SDK"
        self.stock = self.root / "stock SDK"
        self.build = self.root / "private build"
        for root in (self.prefix, self.stock):
            for name in ("bin", "lib"):
                (root / name).mkdir(parents=True)
        self.build.mkdir()
        self.suffix = ".exe" if os.name == "nt" else ""
        self.archive_name = "clangDriver.lib" if os.name == "nt" else "libclangDriver.a"
        self.compiler = self.build / ("clang" + self.suffix)
        self.archive = self.build / self.archive_name
        self.compiler.write_bytes(b"compiler publication fixture, not executable proof")
        self.compiler.chmod(0o755)
        self.archive.write_bytes(b"private driver archive fixture")
        self.stock_compiler = self.stock / "bin" / self.compiler.name
        self.stock_archive = self.stock / "lib" / self.archive.name
        self.stock_compiler.write_bytes(b"stock compiler must survive")
        self.stock_archive.write_bytes(b"stock archive must survive")

    def directory_link(self, link, target):
        if os.name == "nt":
            # Junctions do not need Windows Developer Mode or symlink privileges.
            result = subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(link), str(target)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        else:
            link.symlink_to(target, target_is_directory=True)

    def assert_stock_preserved(self):
        self.assertEqual(self.stock_compiler.read_bytes(), b"stock compiler must survive")
        self.assertEqual(self.stock_archive.read_bytes(), b"stock archive must survive")

    def test_publishes_all_modes_and_existing_version_aliases_without_mutating_stock(self):
        aliases = [name + self.suffix for name in
                   ("clang", "clang++", "clang-cl", "clang-cpp", "clang-23", "clang-23.1.6")]
        for name in aliases:
            os.link(self.stock_compiler, self.prefix / "bin" / name)
        os.link(self.stock_archive, self.prefix / "lib" / self.archive_name)
        unrelated = self.prefix / "bin" / ("clang-format" + self.suffix)
        os.link(self.stock_compiler, unrelated)
        outputs = publish(self.prefix, self.compiler, self.archive)
        expected = {"bin/" + name: self.compiler for name in aliases}
        expected["lib/" + self.archive_name] = self.archive
        self.assertEqual(set(outputs), set(expected))
        for relative, built in expected.items():
            with self.subTest(relative=relative):
                destination = self.prefix / relative
                self.assertEqual(destination.read_bytes(), built.read_bytes())
                self.assertEqual(outputs[relative], hashlib.sha256(built.read_bytes()).hexdigest())
                self.assertTrue(destination.resolve().is_relative_to(self.prefix))
                stock = self.stock_archive if relative.startswith("lib/") else self.stock_compiler
                self.assertFalse(os.path.samefile(destination, stock))
                self.assertFalse(os.path.samefile(destination, built))
                if os.name != "nt" and relative.startswith("bin/"):
                    self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o755)
        self.assert_stock_preserved()
        self.assertTrue(os.path.samefile(unrelated, self.stock_compiler))
        self.assertFalse((self.prefix / "bin" / ("clang-99" + self.suffix)).exists())

    def test_missing_modes_are_created_without_replacing_unrelated_tools(self):
        unrelated = self.prefix / "bin" / ("llvm-ar" + self.suffix)
        unrelated.write_bytes(b"unrelated archive tool")
        publish(self.prefix, self.compiler, self.archive)
        for name in ("clang", "clang++", "clang-cl", "clang-cpp"):
            self.assertEqual((self.prefix / "bin" / (name + self.suffix)).read_bytes(),
                             self.compiler.read_bytes())
        self.assertEqual(unrelated.read_bytes(), b"unrelated archive tool")
        self.assert_stock_preserved()

    def test_target_aliases_are_rebuilt_but_similarly_named_wrappers_are_preserved(self):
        primary = self.prefix / "bin" / ("clang" + self.suffix)
        os.link(self.stock_compiler, primary)
        alias = self.prefix / "bin" / ("aarch64-test-clang" + self.suffix)
        alias.write_bytes(self.stock_compiler.read_bytes())
        wrapper = self.prefix / "bin" / ("wrapper-clang" + self.suffix)
        wrapper.write_bytes(b"custom compiler wrapper must survive")
        foreign = self.prefix / "bin" / ("clang-99" + self.suffix)
        foreign.write_bytes(b"a different compiler must survive")
        outputs = publish(self.prefix, self.compiler, self.archive)
        self.assertEqual(alias.read_bytes(), self.compiler.read_bytes())
        self.assertIn("bin/" + alias.name, outputs)
        self.assertEqual(wrapper.read_bytes(), b"custom compiler wrapper must survive")
        self.assertEqual(foreign.read_bytes(), b"a different compiler must survive")
        self.assertNotIn("bin/" + wrapper.name, outputs)
        self.assertNotIn("bin/" + foreign.name, outputs)
        self.assert_stock_preserved()

    def test_private_copy_fallback_preserves_stock_when_hard_links_are_unavailable(self):
        with mock.patch("clang_sdk.os.link", side_effect=OSError(errno.ENOTSUP, "no hard links")):
            outputs = publish(self.prefix, self.compiler, self.archive)
        for relative in outputs:
            expected = self.archive if relative.startswith("lib/") else self.compiler
            self.assertEqual((self.prefix / relative).read_bytes(), expected.read_bytes())
            self.assertFalse(os.path.samefile(self.prefix / relative, expected))
        self.assert_stock_preserved()

    def test_linked_regression_logs_are_rejected_before_writing_foreign_files(self):
        logs = self.root / "linked-logs"
        self.directory_link(logs, self.stock)
        original = set(self.stock.iterdir())
        try:
            with self.assertRaises(RuntimeError):
                regress(self.prefix, logs)
            self.assertEqual(set(self.stock.iterdir()), original)
            self.assert_stock_preserved()
        finally:
            if os.name == "nt":
                logs.rmdir()
            else:
                logs.unlink()

    def test_linked_bin_or_lib_is_rejected_before_either_container_is_modified(self):
        for linked in ("bin", "lib"):
            with self.subTest(linked=linked):
                prefix = self.root / ("linked-" + linked)
                prefix.mkdir()
                other = "lib" if linked == "bin" else "bin"
                (prefix / other).mkdir()
                self.directory_link(prefix / linked, self.stock / linked)
                preserved = prefix / other / (self.archive_name if other == "lib" else self.compiler.name)
                preserved.write_bytes(b"private output must survive failed preflight")
                with self.assertRaises(RuntimeError):
                    publish(prefix, self.compiler, self.archive)
                self.assertEqual(preserved.read_bytes(), b"private output must survive failed preflight")
                self.assertEqual(list((prefix / other).iterdir()), [preserved])
                self.assert_stock_preserved()
                # Remove the junction itself before TemporaryDirectory cleanup on Windows.
                if os.name == "nt":
                    (prefix / linked).rmdir()
                else:
                    (prefix / linked).unlink()

    def test_linked_prefix_is_rejected_without_writing_stock(self):
        prefix = self.root / "linked-prefix"
        self.directory_link(prefix, self.stock)
        try:
            with self.assertRaises(RuntimeError):
                publish(prefix, self.compiler, self.archive)
            self.assert_stock_preserved()
            self.assertEqual(set((self.stock / "bin").iterdir()), {self.stock_compiler})
            self.assertEqual(set((self.stock / "lib").iterdir()), {self.stock_archive})
        finally:
            if os.name == "nt":
                prefix.rmdir()
            else:
                prefix.unlink()

    def test_missing_input_is_rejected_before_any_publication(self):
        for missing in ("compiler", "archive"):
            with self.subTest(missing=missing):
                existing = self.prefix / "bin" / self.compiler.name
                existing.write_bytes(b"previous private compiler")
                compiler = self.build / "missing compiler" if missing == "compiler" else self.compiler
                archive = self.build / "missing archive" if missing == "archive" else self.archive
                with self.assertRaises((RuntimeError, FileNotFoundError)):
                    publish(self.prefix, compiler, archive)
                self.assertEqual(existing.read_bytes(), b"previous private compiler")
                self.assertEqual(list((self.prefix / "lib").iterdir()), [])
                self.assertEqual(list((self.prefix / "bin").iterdir()), [existing])
                self.assert_stock_preserved()

    def test_unexpected_archive_name_is_rejected_without_publishing_compiler(self):
        unexpected = self.build / "unrelated.a"
        unexpected.write_bytes(b"not the private clangDriver archive")
        with self.assertRaises(RuntimeError):
            publish(self.prefix, self.compiler, unexpected)
        self.assertEqual(list((self.prefix / "bin").iterdir()), [])
        self.assertEqual(list((self.prefix / "lib").iterdir()), [])
        self.assert_stock_preserved()

    def test_file_symlinks_are_replaced_without_writing_their_stock_targets(self):
        for name in ("clang", "clang++", "clang-cl", "clang-cpp"):
            (self.prefix / "bin" / (name + self.suffix)).symlink_to(self.stock_compiler)
        (self.prefix / "lib" / self.archive_name).symlink_to(self.stock_archive)
        outputs = publish(self.prefix, self.compiler, self.archive)
        for relative in outputs:
            destination = self.prefix / relative
            self.assertTrue(destination.resolve().is_relative_to(self.prefix))
            self.assertEqual(destination.read_bytes(),
                             self.archive.read_bytes() if relative.startswith("lib/") else
                             self.compiler.read_bytes())
        self.assert_stock_preserved()


class ExactDriverPatchTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.source = root / "source"
        self.source.mkdir()
        self.relative = "clang/lib/Driver/Driver.cpp"
        self.target = self.source / self.relative
        self.target.parent.mkdir(parents=True)
        self.patch = root / "driver.patch"
        self.patch.write_text(
            "--- a/clang/lib/Driver/Driver.cpp\n"
            "+++ b/clang/lib/Driver/Driver.cpp\n"
            "@@ -2,3 +2,4 @@\n"
            " context before\n"
            "-old statement\n"
            "+new guarded statement\n"
            "+new continuation\n"
            " context after\n", encoding="utf-8")
        self.original = b"prefix\ncontext before\nold statement\ncontext after\nsuffix\n"

    def test_single_exact_context_is_replaced_and_other_bytes_preserved(self):
        self.target.write_bytes(self.original)
        apply_patch(self.source, self.patch, self.relative)
        self.assertEqual(self.target.read_bytes(),
                         b"prefix\ncontext before\nnew guarded statement\nnew continuation\ncontext after\nsuffix\n")

    def test_missing_or_ambiguous_context_does_not_change_source(self):
        for contents in (self.original.replace(b"old statement", b"different statement"),
                         self.original + self.original):
            with self.subTest(contents=contents):
                self.target.write_bytes(contents)
                with self.assertRaises(RuntimeError):
                    apply_patch(self.source, self.patch, self.relative)
                self.assertEqual(self.target.read_bytes(), contents)

    def test_multiple_hunks_are_rejected_before_modifying_source(self):
        self.target.write_bytes(self.original)
        with self.patch.open("a", encoding="utf-8") as patch:
            patch.write("@@ -5,1 +6,1 @@\n-suffix\n+changed suffix\n")
        with self.assertRaises(RuntimeError):
            apply_patch(self.source, self.patch, self.relative)
        self.assertEqual(self.target.read_bytes(), self.original)

    def test_wrong_target_is_rejected_before_modifying_source(self):
        self.target.write_bytes(self.original)
        self.patch.write_text(self.patch.read_text(encoding="utf-8").replace(
            "clang/lib/Driver/Driver.cpp", "llvm/lib/Other.cpp"), encoding="utf-8")
        with self.assertRaises(RuntimeError):
            apply_patch(self.source, self.patch, self.relative)
        self.assertEqual(self.target.read_bytes(), self.original)


if __name__ == "__main__":
    unittest.main()
