"""Private SDK configuration and filesystem regressions."""
import io
import os
from pathlib import Path
import shutil
import shlex
import stat
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

from build_llvm import (VERSION, _extract_source, _filesystem_path, claim, clone_sdk,
                        lld_dependencies, lld_link_evidence, lld_options,
                        lld_targets, lto_paths, lto_receipt, private_lld_cmake,
                        planned_linker_path, publish_lld, replace_path, replacement_flags,
                        validate_cached_lto, validate_lto_plan, write_msvc_response)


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


    def test_private_cmake_materializes_parent_and_leaf_symlinks(self):
        cmake = self.base / "lib/cmake/llvm"
        cmake.mkdir(parents=True)
        stock = cmake / "LLVMConfig.cmake"
        stock.write_text('set(LLVM_LINK_LLVM_DYLIB ON)\n'
                         'set(CMAKE_MSVC_RUNTIME_LIBRARY )\n'
                         'set(LLVM_ENABLE_ASSERTIONS ON)\n', encoding="utf-8")
        (cmake / "LLVMExports.cmake").symlink_to(stock)
        stock.chmod(0o444)
        clone_sdk(self.base, self.prefix)
        private = private_lld_cmake(self.prefix)
        self.assertEqual(stock.read_text(encoding="utf-8"),
                         'set(LLVM_LINK_LLVM_DYLIB ON)\n'
                         'set(CMAKE_MSVC_RUNTIME_LIBRARY )\n'
                         'set(LLVM_ENABLE_ASSERTIONS ON)\n')
        for name in ("LLVMConfig.cmake", "LLVMExports.cmake"):
            self.assertFalse((private / name).is_symlink())
            self.assertTrue((private / name).resolve().is_relative_to(self.prefix))
            self.assertFalse(os.path.samefile(private / name, stock))
        text = (private / "LLVMConfig.cmake").read_text(encoding="utf-8")
        self.assertIn("set(LLVM_LINK_LLVM_DYLIB OFF)", text)
        self.assertIn("set(CMAKE_MSVC_RUNTIME_LIBRARY MultiThreaded)", text)
        self.assertIn("set(LLVM_ENABLE_ASSERTIONS ON)", text)

    def test_publishing_lld_replaces_stock_aliases_without_following_them(self):
        stock = self.base / "bin/lld"
        stock.write_bytes(b"stock linker")
        _, name, flavors = lto_paths()
        for relative in flavors.values():
            (self.base / relative).symlink_to(stock)
        clone_sdk(self.base, self.prefix)
        built = self.prefix / "built-lld"
        built.write_bytes(b"built linker bytes")
        built.chmod(0o755)
        publish_lld(self.prefix, built)
        self.assertEqual(stock.read_bytes(), b"stock linker")
        for relative in (name, *flavors.values()):
            self.assertEqual((self.prefix / relative).read_bytes(), built.read_bytes())
            self.assertFalse((self.prefix / relative).is_symlink())
            self.assertFalse(os.path.samefile(self.prefix / relative, stock))
            self.assertEqual(stat.S_IMODE((self.prefix / relative).stat().st_mode), 0o755)

    def test_prepared_base_license_directory_remains_owned_by_base(self):
        stock = self.base / "share/lyra-llvm-source-licenses"
        stock.mkdir()
        (stock / "LICENSE").write_bytes(b"old prepared license")
        clone_sdk(self.base, self.prefix)
        private = self.prefix / stock.relative_to(self.base)
        self.assertFalse(private.exists())
        private.mkdir()
        (private / "LICENSE").write_bytes(b"new license")
        self.assertEqual((stock / "LICENSE").read_bytes(), b"old prepared license")


class LldQualificationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.prefix = self.root / "private SDK"
        for directory in ("bin", "lib"):
            (self.prefix / directory).mkdir(parents=True)
        self.build = self.root / "lld build"
        self.build.mkdir()
        self.archive = self.prefix / lto_paths()[0]
        self.archive.write_bytes(b"archive fixture")
        self.linker = self.build / "bin" / Path(lto_paths()[1]).name
        self.linker.parent.mkdir()

    def command(self, tokens):
        return (subprocess.list2cmdline(list(map(str, tokens))) if os.name == "nt"
                else shlex.join(list(map(str, tokens))))

    def outputs(self):
        archive, linker, flavors = lto_paths()
        return {archive: "a" * 64, **{name: "b" * 64 for name in (linker, *flavors.values())}}

    def test_private_cmake_supplies_omitted_static_link_settings(self):
        for index, settings in enumerate(("", "set(LLVM_LINK_LLVM_DYLIB OFF)\n",
                                          "set(CMAKE_MSVC_RUNTIME_LIBRARY )\n")):
            with self.subTest(settings=settings):
                prefix = self.root / f"metadata {index}"
                directory = prefix / "lib/cmake/llvm"
                directory.mkdir(parents=True)
                (directory / "LLVMConfig.cmake").write_text(
                    settings + "set(LLVM_ENABLE_ASSERTIONS ON)\n", encoding="utf-8")
                private = private_lld_cmake(prefix)
                consumer = prefix / "consumer.cmake"
                consumer.write_text(
                    f'include("{(private / "LLVMConfig.cmake").as_posix()}")\n'
                    'if(LLVM_LINK_LLVM_DYLIB OR NOT CMAKE_MSVC_RUNTIME_LIBRARY STREQUAL "MultiThreaded" '
                    'OR NOT LLVM_ENABLE_ASSERTIONS)\n'
                    '  message(FATAL_ERROR "private SDK changed ABI or selected shared LLVM")\n'
                    'endif()\n', encoding="utf-8")
                result = subprocess.run(["cmake", "-P", consumer], text=True, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_lto_paths_are_portable_receipt_paths(self):
        for windows in (False, True):
            with self.subTest(windows=windows):
                archive, linker, flavors = lto_paths(windows)
                self.assertEqual(archive, "lib/LLVMCodeGen.lib" if windows else "lib/libLLVMCodeGen.a")
                self.assertEqual(linker, "bin/lld.exe" if windows else "bin/lld")
                self.assertEqual(flavors["macho"], "bin/ld64.lld" + (".exe" if windows else ""))
                self.assertEqual(set(flavors), {"elf", "macho", "coff"})
                self.assertTrue(all("\\" not in value for value in flavors.values()))

    def test_receipt_rejects_missing_or_different_flavor_hashes(self):
        for relative in self.outputs():
            with self.subTest(relative=relative):
                outputs = self.outputs()
                del outputs[relative]
                with self.assertRaisesRegex(RuntimeError, "Incomplete LTO"):
                    lto_receipt(outputs)
        outputs = self.outputs()
        outputs[lto_paths()[2]["coff"]] = "c" * 64
        with self.assertRaisesRegex(RuntimeError, "flavor differs"):
            lto_receipt(outputs)

    def test_cached_receipt_must_agree_with_recorded_outputs(self):
        outputs = self.outputs()
        receipt = lto_receipt(outputs)
        validate_cached_lto(self.prefix, {"outputs": outputs, "lto": receipt})
        for field in ("codegen_sha256", "llvm_linkage", "regressions", "schema", "flavors"):
            with self.subTest(field=field):
                modified = dict(receipt)
                modified[field] = None
                with self.assertRaisesRegex(RuntimeError, "receipt"):
                    validate_cached_lto(self.prefix, {"outputs": outputs, "lto": modified})
        with self.assertRaisesRegex(RuntimeError, "receipt"):
            validate_cached_lto(self.prefix, {"outputs": outputs})

    @unittest.skipIf(os.name == "nt", "Unprivileged Unix symlinks")
    def test_cached_identical_stock_alias_is_not_owned(self):
        stock = self.root / "stock-lld"
        stock.write_bytes(b"same bytes")
        (self.prefix / lto_paths()[1]).symlink_to(stock)
        outputs = self.outputs()
        with self.assertRaisesRegex(RuntimeError, "escapes"):
            validate_cached_lto(self.prefix, {"outputs": outputs, "lto": lto_receipt(outputs)})

    def test_optional_component_is_part_of_claimed_identity(self):
        path = self.root / "claimed"
        identity = {"schema": 4, "mode": "targeted"}
        claim(path, identity)
        with self.assertRaisesRegex(RuntimeError, "identity mismatch"):
            claim(path, {**identity, "with_lld": True})

    def test_private_cmake_breaks_hardlinks_before_changing_metadata(self):
        stock = self.root / "stock-config.cmake"
        original = ('set(LLVM_LINK_LLVM_DYLIB ON)\n'
                    'set(CMAKE_MSVC_RUNTIME_LIBRARY "")\n')
        stock.write_text(original, encoding="utf-8")
        cmake = self.prefix / "lib/cmake/llvm"
        cmake.mkdir(parents=True)
        os.link(stock, cmake / "LLVMConfig.cmake")
        private_lld_cmake(self.prefix)
        self.assertEqual(stock.read_text(encoding="utf-8"), original)
        self.assertFalse(os.path.samefile(stock, cmake / "LLVMConfig.cmake"))

    def test_ambiguous_cmake_setting_fails_without_modifying_original(self):
        cmake = self.prefix / "lib/cmake/llvm"
        cmake.mkdir(parents=True)
        original = ("set(LLVM_LINK_LLVM_DYLIB ON)\n" * 2
                    + "set(CMAKE_MSVC_RUNTIME_LIBRARY )\n")
        (cmake / "LLVMConfig.cmake").write_text(original, encoding="utf-8")
        with self.assertRaises(RuntimeError):
            private_lld_cmake(self.prefix)
        self.assertEqual((cmake / "LLVMConfig.cmake").read_text(encoding="utf-8"), original)

    def test_lld_configuration_keeps_base_abi_and_optimized_mode(self):
        metadata = {"build_mode": "RELWITHDEBINFO", "assertions": "ON", "rtti": "YES",
                    "cxxflags": "-D_GLIBCXX_USE_CXX11_ABI=0 -fexceptions"}
        options = lld_options(metadata, False)
        self.assertIn("-DCMAKE_BUILD_TYPE=RelWithDebInfo", options)
        self.assertIn("-DLLVM_ENABLE_ASSERTIONS=ON", options)
        self.assertIn("-DLLVM_ENABLE_RTTI=ON", options)
        flags = shlex.split(next(option.split("=", 1)[1] for option in options
                                 if option.startswith("-DCMAKE_CXX_FLAGS=")))
        self.assertIn("-D_GLIBCXX_USE_CXX11_ABI=0", flags)
        self.assertIn("-fexceptions", flags)
        self.assertNotIn("-fno-exceptions", flags)
        self.assertIn("-UNDEBUG", flags)
        self.assertIn("-g", flags)

    def test_lld_windows_configuration_never_selects_dynamic_crt(self):
        options = lld_options({"build_mode": "MinSizeRel", "assertions": "OFF",
                               "rtti": "NO", "cxxflags": ""}, True)
        self.assertIn("-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded", options)
        self.assertIn("-DLLVM_USE_CRT_MINSIZEREL=MT", options)
        self.assertIn("-DLLVM_ENABLE_RTTI=OFF", options)
        flags = next(option for option in options if option.startswith("-DCMAKE_CXX_FLAGS="))
        self.assertIn("/MT", flags)
        self.assertNotIn("/MD", flags)

    def test_configured_target_cannot_redirect_to_stock_archive(self):
        records = self.build / "lyra-lld-targets.txt"
        records.write_text(f"{self.root / self.archive.name}\n{self.linker}\nOFF\nON\n",
                           encoding="utf-8")
        with self.assertRaisesRegex(RuntimeError, "different LLVMCodeGen"):
            lld_targets(self.build, archive=self.archive)
        records.write_text(f"{self.archive}\n{self.linker}\nOFF\nON\n", encoding="utf-8")
        with self.assertRaisesRegex(RuntimeError, "assertion/RTTI"):
            lld_targets(self.build, {"assertions": "ON", "rtti": "YES"}, self.archive)

    def test_link_evidence_requires_both_archive_path_and_used_member(self):
        native_map = self.build / "lyra-lld.map"
        native_map.write_text(f"{self.archive}(CodeGenPrepare.cpp.o)\n", encoding="utf-8")
        with mock.patch("build_llvm.capture", return_value=self.command(["c++", self.archive])):
            self.assertIn(self.archive.name, lld_link_evidence(
                self.build, self.archive, self.linker))
        stock = self.root / self.archive.name
        with mock.patch("build_llvm.capture", return_value=self.command(["c++", stock])):
            with self.assertRaisesRegex(RuntimeError, "exactly the patched"):
                lld_link_evidence(self.build, self.archive, self.linker)
        native_map.write_text(f"{self.archive}(Other.cpp.o)\n", encoding="utf-8")
        with mock.patch("build_llvm.capture", return_value=self.command(["c++", self.archive])):
            with self.assertRaisesRegex(RuntimeError, "CodeGenPrepare archive member"):
                lld_link_evidence(self.build, self.archive, self.linker)

    def test_link_evidence_reads_kept_native_response_file(self):
        response = self.build / "link inputs.rsp"
        response.write_text(self.command([self.archive]), encoding="utf-8")
        (self.build / "lyra-lld.map").write_text(
            f"{self.archive.stem}:CodeGenPrepare.cpp.obj\n", encoding="utf-8")
        with mock.patch("build_llvm.capture",
                        return_value=self.command(["link", "@" + str(response)])):
            lld_link_evidence(self.build, self.archive, self.linker)

    def test_link_evidence_unwraps_cmake_cmd_without_using_post_link_inputs(self):
        response = self.build / "link inputs.rsp"
        native_map = self.build / "lyra-lld.map"
        native_map.write_text(f"{self.archive.stem}:CodeGenPrepare.cpp.obj\n", encoding="utf-8")
        link = subprocess.list2cmdline([
            str(self.root / "SDK && tools" / "cmake.exe"), "-E", "vs_link_exe",
            "--", "link.exe", "@" + str(response)])
        post = subprocess.list2cmdline(["copy", str(self.archive), "unused-copy.lib"])
        command = f'C:\\Windows\\system32\\cmd.exe /C "cd . && {link} && cmd.exe /C "cd . && {post}""'
        response.write_text(self.command([self.archive]), encoding="utf-8-sig")
        with mock.patch("build_llvm.capture", return_value=command):
            lld_link_evidence(self.build, self.archive, self.linker)
        for wrong in (self.root / self.archive.name, self.root / "Other.lib"):
            response.write_text(self.command([wrong]), encoding="utf-8")
            with mock.patch("build_llvm.capture", return_value=command):
                with self.assertRaisesRegex(RuntimeError, "exactly the patched"):
                    lld_link_evidence(self.build, self.archive, self.linker)

    def test_link_evidence_rejects_unknown_shell_working_directory(self):
        command = 'cmd.exe /C "cd /D elsewhere && link.exe @inputs.rsp"'
        with mock.patch("build_llvm.capture", return_value=command):
            with self.assertRaises(RuntimeError):
                lld_link_evidence(self.build, self.archive, self.linker)

    def test_link_plan_rejects_ir_recompilation_and_wrong_linker(self):
        # Clang quotes driver jobs even on Unix; -lto_library is obsolete in LLD.
        selected = self.prefix / lto_paths()[2]["macho"]
        plan = f' "{selected}" "a.o" "b.o" "-lto_library" "/stock/libLTO.dylib"\n'
        validate_lto_plan(plan, selected)
        for invalid in (' "clang" "-cc1" "-emit-llvm-bc" "a.bc"\n' + plan,
                        f' "{self.root / "stock-lld"}" "a.o" "b.o"\n', ""):
            with self.subTest(plan=invalid):
                with self.assertRaisesRegex(RuntimeError, "directly"):
                    validate_lto_plan(invalid, selected)

    def test_windows_plan_resolves_only_the_same_explicit_executable(self):
        for name in ("lld-link", "ld.lld", "ld64.lld"):
            planned = self.prefix / "bin" / name
            executable = planned.with_name(name + ".exe")
            executable.write_bytes(b"prepared executable fixture")
            self.assertEqual(planned_linker_path(planned, windows=True), executable.resolve())
            self.assertEqual(planned_linker_path(executable, windows=True), executable.resolve())
            planned.write_bytes(b"ambiguous extensionless file")
            with self.assertRaises(RuntimeError):
                planned_linker_path(planned, windows=True)
        with self.assertRaises(RuntimeError):
            planned_linker_path("lld-link", windows=True)

    def test_native_dependencies_reject_shared_codegen_and_msvc_runtime(self):
        for dependency in ("libLLVM.so.23", "/sdk/libLLVM.23.1.dylib",
                           "LLVM-C.dll", "libLTO.dylib"):
            with self.subTest(dependency=dependency), mock.patch(
                    "build_llvm.capture", return_value=dependency):
                with self.assertRaisesRegex(RuntimeError, "shared LLVM"):
                    lld_dependencies(self.prefix, self.root)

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

    def targeted_members(self):
        return [(f"{self.source.name}/" + name, name.encode()) for name in (
            "llvm/lib/CodeGen/CodeGenPrepare.cpp", "llvm/tools/llc/llc.cpp",
            "llvm/tools/llc/NewPMDriver.cpp", "llvm/tools/llc/NewPMDriver.h",
            "lld/CMakeLists.txt", "lld/ELF/Driver.cpp", "lld/docs/CMakeLists.txt",
            "lld/docs/large.rst", "lld/test/large.test", "lld/unittests/Test.cpp",
            "cmake/Modules/CMakePolicy.cmake", "clang/lib/Unneeded.cpp",
            "clang/lib/Driver/Driver.cpp", "clang/lib/Driver/ToolChains/Arch/AArch64.h",
            "clang/tools/driver/driver.cpp", "clang/tools/driver/cc1_main.cpp",
            "clang/tools/driver/cc1as_main.cpp", "clang/tools/driver/cc1gen_reproducer_main.cpp",
            "clang/tools/driver/CMakeLists.txt", "clang/tools/driver/driver.h",
            "clang/test/Driver/unneeded.c", "clang/LICENSE.TXT",
            "libunwind/include/mach-o/compact_unwind_encoding.h",
            "llvm/lib/Unneeded.cpp", "llvm/LICENSE.TXT")]

    def test_targeted_lld_extracts_only_build_inputs_and_licenses(self):
        self.write_archive(self.targeted_members(), directory_headers=True)
        _extract_source(self.archive, self.source, True, with_lld=True, windows_repair=False)
        for relative in ("lld/ELF/Driver.cpp", "lld/docs/CMakeLists.txt",
                         "cmake/Modules/CMakePolicy.cmake", "llvm/LICENSE.TXT",
                         "libunwind/include/mach-o/compact_unwind_encoding.h",
                         "llvm/lib/CodeGen/CodeGenPrepare.cpp"):
            self.assertEqual((self.source / relative).read_bytes(), relative.encode())
        for relative in ("lld/test/large.test", "lld/unittests/Test.cpp",
                         "lld/docs/large.rst", "clang/lib/Unneeded.cpp"):
            self.assertFalse((self.source / relative).exists())
        self.assertFalse((self.source / "llvm/lib/Unneeded.cpp").exists())

    def test_ordinary_targeted_sdk_does_not_extract_lld(self):
        self.write_archive(self.targeted_members())
        _extract_source(self.archive, self.source, True)
        self.assertFalse((self.source / "lld").exists())
        self.assertTrue((self.source / "llvm/tools/llc/llc.cpp").is_file())
        self.assertEqual((self.source / "llvm/lib/Unneeded.cpp").exists(), os.name == "nt")

    def test_targeted_sdk_extracts_private_driver_trees_and_license(self):
        self.write_archive(self.targeted_members(), directory_headers=True)
        _extract_source(self.archive, self.source, True, windows_repair=False)
        for relative in (
                "clang/lib/Driver/Driver.cpp", "clang/lib/Driver/ToolChains/Arch/AArch64.h",
                "clang/tools/driver/driver.cpp", "clang/tools/driver/cc1_main.cpp",
                "clang/tools/driver/cc1as_main.cpp", "clang/tools/driver/cc1gen_reproducer_main.cpp",
                "clang/tools/driver/CMakeLists.txt", "clang/tools/driver/driver.h",
                "clang/LICENSE.TXT"):
            self.assertEqual((self.source / relative).read_bytes(), relative.encode())
        for relative in ("clang/lib/Unneeded.cpp", "clang/test/Driver/unneeded.c",
                         "llvm/lib/Unneeded.cpp"):
            self.assertFalse((self.source / relative).exists())

    def test_targeted_sdk_requires_every_driver_translation_unit(self):
        for missing in ("clang/lib/Driver/Driver.cpp", "clang/tools/driver/driver.cpp",
                        "clang/tools/driver/cc1_main.cpp", "clang/tools/driver/cc1as_main.cpp",
                        "clang/tools/driver/cc1gen_reproducer_main.cpp"):
            with self.subTest(missing=missing):
                self.write_archive([(name, data) for name, data in self.targeted_members()
                                    if name != f"{self.source.name}/{missing}"])
                with self.assertRaisesRegex(RuntimeError, "lacks targeted compiler sources"):
                    _extract_source(self.archive, self.source, True, windows_repair=False)

    def test_targeted_driver_rejects_escaping_private_header_link(self):
        outside = self.root / "outside.h"
        outside.write_bytes(b"preserve outside header")
        members = self.targeted_members()
        with tarfile.open(self.archive, "w:xz") as archive:
            for name, data in members:
                member = tarfile.TarInfo(name)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
            link = tarfile.TarInfo(f"{self.source.name}/clang/lib/Driver/escape.h")
            link.type = tarfile.SYMTYPE
            link.linkname = "../../../../../outside.h"
            archive.addfile(link)
        with self.assertRaises(tarfile.LinkOutsideDestinationError):
            _extract_source(self.archive, self.source, True, windows_repair=False)
        self.assertEqual(outside.read_bytes(), b"preserve outside header")
        self.assertFalse(os.path.lexists(self.source / "clang/lib/Driver/escape.h"))

    def test_targeted_lld_requires_common_configuration_sources(self):
        self.write_archive([(name, data) for name, data in self.targeted_members()
                            if not name.endswith("CMakePolicy.cmake")])
        with self.assertRaisesRegex(RuntimeError, "lacks targeted compiler sources"):
            _extract_source(self.archive, self.source, True, with_lld=True)

    def test_targeted_lld_requires_pinned_compact_unwind_header(self):
        self.write_archive([(name, data) for name, data in self.targeted_members()
                            if not name.endswith("compact_unwind_encoding.h")])
        with self.assertRaisesRegex(RuntimeError, "lacks targeted compiler sources"):
            _extract_source(self.archive, self.source, True, with_lld=True, windows_repair=False)

    def test_targeted_lld_rejects_escaping_source_link(self):
        self.write_archive(self.targeted_members())
        # Repack the small fixture to include a selected, escaping link.
        with tarfile.open(self.archive, "r:xz") as archive:
            members = [(member, archive.extractfile(member).read()) for member in archive]
        with tarfile.open(self.archive, "w:xz") as archive:
            for member, data in members:
                archive.addfile(member, io.BytesIO(data))
            link = tarfile.TarInfo(f"{self.source.name}/lld/escape")
            link.type = tarfile.SYMTYPE
            link.linkname = "../../../outside"
            archive.addfile(link)
        with self.assertRaises(tarfile.LinkOutsideDestinationError):
            _extract_source(self.archive, self.source, True, with_lld=True)

    @unittest.skipUnless(os.name == "nt", "Windows namespace paths")
    def test_drive_unc_and_extended_paths(self):
        for original, expected in (
                ("C:\\source\\tree", "\\\\?\\C:\\source\\tree"),
                ("\\\\server\\share\\tree", "\\\\?\\UNC\\server\\share\\tree"),
                ("\\\\?\\C:\\source\\tree", "\\\\?\\C:\\source\\tree"),
                ("\\\\?\\UNC\\server\\share\\tree", "\\\\?\\UNC\\server\\share\\tree")):
            with self.subTest(path=original):
                self.assertEqual(_filesystem_path(original), expected)


class WindowsReplaceRetryTests(unittest.TestCase):
    def test_retries_transient_windows_permission_and_sharing_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "new.bin"
            dst = root / "dst.bin"
            src.write_bytes(b"new-payload")
            dst.write_bytes(b"old-payload")

            sharing_err = OSError("sharing violation")
            sharing_err.winerror = 32
            access_err = PermissionError("access denied")
            access_err.winerror = 5
            failures = [access_err, sharing_err]
            delays = []
            real_replace = Path.replace

            def flaky_replace(self_path, target):
                if failures:
                    raise failures.pop(0)
                return real_replace(self_path, target)

            with mock.patch.object(Path, "replace", flaky_replace):
                replace_path(
                    src,
                    dst,
                    attempts=5,
                    initial_delay=0.05,
                    max_delay=0.2,
                    is_windows=True,
                    sleep=delays.append,
                )

            self.assertEqual(delays, [0.05, 0.1])
            self.assertFalse(src.exists())
            self.assertEqual(dst.read_bytes(), b"new-payload")

    def test_stops_after_bounded_attempts_and_does_not_retry_non_transient_or_posix(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "new.bin"
            dst = root / "dst.bin"
            src.write_bytes(b"payload")

            delays = []
            with mock.patch.object(Path, "replace", side_effect=PermissionError("locked")):
                with self.assertRaises(PermissionError):
                    replace_path(
                        src,
                        dst,
                        attempts=4,
                        initial_delay=0.05,
                        max_delay=0.12,
                        is_windows=True,
                        sleep=delays.append,
                    )
            self.assertEqual(delays, [0.05, 0.1, 0.12])

            posix_delays = []
            with mock.patch.object(Path, "replace", side_effect=PermissionError("eacces")):
                with self.assertRaises(PermissionError):
                    replace_path(
                        src,
                        dst,
                        attempts=4,
                        is_windows=False,
                        sleep=posix_delays.append,
                    )
            self.assertEqual(posix_delays, [])

            non_transient_delays = []
            with mock.patch.object(Path, "replace", side_effect=FileNotFoundError("missing")):
                with self.assertRaises(FileNotFoundError):
                    replace_path(
                        src,
                        dst,
                        attempts=4,
                        is_windows=True,
                        sleep=non_transient_delays.append,
                    )
            self.assertEqual(non_transient_delays, [])


if __name__ == "__main__":
    unittest.main()
