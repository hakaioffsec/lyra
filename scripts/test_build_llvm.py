"""Private SDK configuration and filesystem regressions."""
import io
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tarfile
import tempfile
import unittest

from build_llvm import (VERSION, _extract_source, _filesystem_path, clone_sdk,
                        replacement_flags, write_msvc_response)


class SdkConfigurationTests(unittest.TestCase):
    def test_noble_relwithdebinfo_preserves_abi_rtti_and_eh_flags(self):
        # LLVM 23.1.6 noble: RelWithDebInfo, assertions OFF, RTTI ON, EH OFF.
        stock = ["-I/sdk/include", "-std=c++17", "-fno-exceptions",
                 "-D_GNU_SOURCE", "-D_GLIBCXX_USE_CXX11_ABI=1",
                 "-D__STDC_CONSTANT_MACROS", "-D__STDC_FORMAT_MACROS",
                 "-D__STDC_LIMIT_MACROS"]
        flags = replacement_flags({"build_mode": "RelWithDebInfo", "assertions": "OFF",
                                   "cxxflags": " ".join(stock)}, False)
        self.assertEqual(flags[:len(stock)], stock)
        self.assertIn("-DNDEBUG", flags)
        self.assertNotIn("-fno-rtti", flags)
        self.assertNotIn("-fexceptions", flags)
        self.assertIn("-O2", flags)
        self.assertIn("-g", flags)

    def test_assertion_mode_controls_ndebug_for_each_optimized_mode(self):
        for mode in ("Release", "RelWithDebInfo", "MinSizeRel"):
            for windows in (False, True):
                for assertions in ("ON", "OFF"):
                    with self.subTest(mode=mode, windows=windows, assertions=assertions):
                        flags = replacement_flags({"build_mode": mode, "assertions": assertions,
                                                   "cxxflags": ""}, windows)
                        prefix = "/" if windows else "-"
                        self.assertIn(prefix + ("UNDEBUG" if assertions == "ON" else "DNDEBUG"), flags)
                        self.assertNotIn(prefix + ("DNDEBUG" if assertions == "ON" else "UNDEBUG"), flags)

    def test_build_mode_case_preserves_optimization_and_debug_flags(self):
        for canonical in ("Release", "RelWithDebInfo", "MinSizeRel"):
            for mode in (canonical, canonical.upper(), canonical.lower()):
                for windows in (False, True):
                    with self.subTest(mode=mode, windows=windows):
                        flags = replacement_flags({"build_mode": mode, "assertions": "OFF",
                                                   "cxxflags": ""}, windows)
                        size = canonical == "MinSizeRel"
                        optimization = ("/O1" if size else "/O2") if windows else ("-Os" if size else "-O2")
                        self.assertIn(optimization, flags)
                        self.assertEqual("/Zi" in flags if windows else "-g" in flags,
                                         canonical == "RelWithDebInfo")

    def test_preserves_reported_rtti_and_exception_configuration(self):
        stock = "-std=c++17 -fno-rtti -fexceptions -D_GLIBCXX_USE_CXX11_ABI=0"
        flags = replacement_flags({"build_mode": "Release", "assertions": "ON",
                                   "cxxflags": stock}, False)
        self.assertEqual(flags[:4], stock.split())
        self.assertNotIn("-fno-exceptions", flags)
        self.assertNotIn("-frtti", flags)

    def test_unsupported_configuration_has_actionable_error(self):
        for mode, assertions in (("Debug", "ON"), ("DEBUG", "OFF"), ("release-extra", "OFF"),
                                 ("", "OFF"), ("Release", "UNKNOWN")):
            with self.subTest(mode=mode, assertions=assertions):
                with self.assertRaisesRegex(RuntimeError, "omit --base-prefix"):
                    replacement_flags({"build_mode": mode, "assertions": assertions,
                                       "cxxflags": ""}, False)

    def test_msvc_response_keeps_linker_arguments_on_driver_line(self):
        command = [Path("C:/build dir/llc.obj"), "/MT", "/FeC:/build dir/llc.exe",
                   "/link", "-LIBPATH:C:/private SDK/lib",
                   Path("C:/private SDK/lib/LLVMCodeGen.lib"), "zs.lib"]
        with tempfile.TemporaryDirectory() as directory:
            response = Path(directory) / "link.rsp"
            write_msvc_response(response, command)
            text = response.read_text(encoding="utf-8")
        self.assertEqual(text, subprocess.list2cmdline(list(map(str, command))) + "\n")
        self.assertEqual(len(text.splitlines()), 1)
        self.assertIn('/link "-LIBPATH:C:/private SDK/lib"', text)
        self.assertTrue(text.endswith("zs.lib\n"))


@unittest.skipIf(os.name == "nt", "Unix overlay; Windows uses private copies")
class SdkOverlayTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name).resolve()
        self.base = root / "stock"
        self.prefix = root / "private"
        self.prefix.mkdir()
        for directory in ("bin", "lib", "include", "share"):
            (self.base / directory).mkdir(parents=True)
        for name in ("bin/llvm-config", "bin/llc", "lib/LLVMCodeGen.a", "lib/Other.a"):
            (self.base / name).write_bytes(b"stock contents")
        (self.base / "bin/llvm-config").chmod(0o755)
        (self.base / "include/header.h").write_text("header", encoding="utf-8")

    def test_replacing_outputs_cannot_modify_stock_sdk(self):
        clone_sdk(self.base, self.prefix)
        self.assertTrue(os.path.samefile(self.base / "lib/Other.a", self.prefix / "lib/Other.a"))
        self.assertTrue(os.path.samefile(self.base / "include/header.h", self.prefix / "include/header.h"))
        config = self.prefix / "bin/llvm-config"
        self.assertFalse(config.is_symlink())
        self.assertEqual(stat.S_IMODE(config.stat().st_mode), 0o755)
        config.write_bytes(b"private config")
        self.assertEqual((self.base / "bin/llvm-config").read_bytes(), b"stock contents")
        for name in ("bin/llc", "lib/LLVMCodeGen.a"):
            replacement = self.prefix / "replacement"
            replacement.write_bytes(b"patched contents")
            replacement.replace(self.prefix / name)
            self.assertEqual((self.prefix / name).read_bytes(), b"patched contents")
            self.assertEqual((self.base / name).read_bytes(), b"stock contents")
        licenses = self.prefix / "share/lyra-llvm-source-licenses"
        licenses.mkdir()
        (licenses / "LICENSE").write_text("notice", encoding="utf-8")
        self.assertFalse((self.base / "share/lyra-llvm-source-licenses").exists())

    def test_cyclic_provider_alias_is_not_expanded(self):
        (self.base / "build").symlink_to(self.base, target_is_directory=True)
        clone_sdk(self.base, self.prefix)
        self.assertTrue((self.prefix / "build").is_symlink())
        self.assertEqual((self.prefix / "build").resolve(), self.base)
        self.assertEqual((self.prefix / "include/header.h").read_text(encoding="utf-8"), "header")

    def test_refuses_writable_container_linked_to_stock(self):
        (self.prefix / "bin").symlink_to(self.base / "bin", target_is_directory=True)
        with self.assertRaisesRegex(RuntimeError, "real directory"):
            clone_sdk(self.base, self.prefix)
        self.assertEqual((self.base / "bin/llvm-config").read_bytes(), b"stock contents")


class SourceExtractionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.addCleanup(self.cleanup)
        self.work = self.root / "work"
        self.work.mkdir()
        self.source = self.work / f"llvm-project-{VERSION}.src"
        self.archive = self.root / "source.tar.xz"

    def cleanup(self):
        shutil.rmtree(_filesystem_path(self.root))
        self.temporary.cleanup()

    def write_archive(self, members, *, directory_headers=False):
        with tarfile.open(self.archive, "w:xz") as archive:
            directories = set()
            for name, content in members:
                if directory_headers:
                    parts = name.split("/")
                    for end in range(1, len(parts)):
                        directory_name = "/".join(parts[:end])
                        if directory_name not in directories:
                            directory = tarfile.TarInfo(directory_name)
                            directory.type = tarfile.DIRTYPE
                            directory.mtime = 1_700_000_000
                            archive.addfile(directory)
                            directories.add(directory_name)
                member = tarfile.TarInfo(name)
                member.size = len(content)
                archive.addfile(member, io.BytesIO(content))

    def test_extracts_long_members_and_cleans_incomplete_source(self):
        relative = "/".join(["long-directory-" + "x" * 24] * 8) + "/payload.bin"
        destination = self.source / relative
        self.assertGreater(len(str(destination)), 260)
        payload = b"exact archived bytes\x00\xff\n"
        self.write_archive([(f"{self.source.name}/{relative}", payload)], directory_headers=True)
        _extract_source(self.archive, self.source, False)
        self.assertEqual(Path(_filesystem_path(destination)).read_bytes(), payload)
        self.assertEqual(Path(_filesystem_path(destination.parent)).stat().st_mtime,
                         1_700_000_000)

        self.write_archive([(f"{self.source.name}/replacement.bin", b"new source")])
        _extract_source(self.archive, self.source, False)
        self.assertFalse(os.path.exists(_filesystem_path(destination)))
        self.assertEqual((self.source / "replacement.bin").read_bytes(), b"new source")

    def test_extracts_valid_internal_symbolic_and_hard_links(self):
        payload = b"shared source bytes\x00\xff\n"
        with tarfile.open(self.archive, "w:xz") as archive:
            directory = tarfile.TarInfo(f"{self.source.name}/nested")
            directory.type = tarfile.DIRTYPE
            archive.addfile(directory)
            member = tarfile.TarInfo(f"{self.source.name}/nested/value.bin")
            member.size = len(payload)
            archive.addfile(member, io.BytesIO(payload))
            for name, target, kind in (
                    ("nested/hard.bin", f"{self.source.name}/nested/value.bin", tarfile.LNKTYPE),
                    ("alias.bin", "nested/value.bin", tarfile.SYMTYPE),
                    ("nested/parent-alias.bin", "../nested/value.bin", tarfile.SYMTYPE)):
                member = tarfile.TarInfo(f"{self.source.name}/{name}")
                member.type = kind
                member.linkname = target
                archive.addfile(member)
        _extract_source(self.archive, self.source, False)
        for name in ("nested/value.bin", "nested/hard.bin", "alias.bin", "nested/parent-alias.bin"):
            self.assertEqual(Path(_filesystem_path(self.source / name)).read_bytes(), payload)
        for name in ("alias.bin", "nested/parent-alias.bin"):
            self.assertTrue(Path(_filesystem_path(self.source / name)).is_symlink())
        self.assertTrue(Path(_filesystem_path(self.source / "nested/hard.bin")).samefile(
            self.source / "nested/value.bin"))

    def test_rejects_traversal_without_overwriting_sibling(self):
        outside = self.root / "outside.bin"
        outside.write_bytes(b"preserve sibling")
        self.write_archive([(f"{self.source.name}/../../outside.bin", b"overwrite")])
        with self.assertRaises(tarfile.OutsideDestinationError):
            _extract_source(self.archive, self.source, False)
        self.assertEqual(outside.read_bytes(), b"preserve sibling")

    def test_rejects_escaping_link(self):
        outside = self.root / "outside.bin"
        outside.write_bytes(b"preserve sibling")
        with tarfile.open(self.archive, "w:xz") as archive:
            member = tarfile.TarInfo(f"{self.source.name}/escape")
            member.type = tarfile.SYMTYPE
            member.linkname = "../../outside.bin"
            archive.addfile(member)
        with self.assertRaises(tarfile.LinkOutsideDestinationError):
            _extract_source(self.archive, self.source, False)
        self.assertEqual(outside.read_bytes(), b"preserve sibling")
        self.assertFalse(os.path.lexists(_filesystem_path(self.source / "escape")))

    def test_rejects_unexpected_archive_root(self):
        self.write_archive([("other-root/file.bin", b"unexpected")])
        with self.assertRaisesRegex(RuntimeError, "Unexpected source archive entry"):
            _extract_source(self.archive, self.source, False)
        self.assertFalse((self.work / "other-root").exists())

    @unittest.skipUnless(os.name == "nt", "Windows namespace paths")
    def test_drive_unc_and_extended_paths(self):
        for original, expected in (
                ("C:\\source\\tree", "\\\\?\\C:\\source\\tree"),
                ("\\\\server\\share\\tree", "\\\\?\\UNC\\server\\share\\tree"),
                ("\\\\?\\C:\\source\\tree", "\\\\?\\C:\\source\\tree"),
                ("\\\\?\\UNC\\server\\share\\tree", "\\\\?\\UNC\\server\\share\\tree")):
            with self.subTest(path=original):
                self.assertEqual(_filesystem_path(original), expected)


if __name__ == "__main__":
    unittest.main()
