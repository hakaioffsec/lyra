#!/usr/bin/env python3
# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Real pinned-Clang launcher oracles; every command and intermediate is retained."""

import argparse
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import sys

import clang_toolchain
from pch_smoke import response_text

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/clang_project"
EXE = ".exe" if os.name == "nt" else ""
CANARY = "LYRA_PRIVATE_NATIVE_CANARY_9F27"
SELECTED = ["--string-enc", "--function-clone"]


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


class ClangSuite:
    def __init__(self, runner):
        self.runner = runner
        self.msvc = os.name == "nt" and runner.clang_toolchain is None
        self.driver = runner.llvm_bin / (("clang-cl" if self.msvc else "clang") + EXE)
        self.cxx = runner.llvm_bin / (("clang-cl" if self.msvc else "clang++") + EXE)
        self.reference = None
        self.sdk = None
        # An ARM64 SDK driver can still emit x86-64 Mach-O for Rosetta.
        self.compiler_target = ("x86_64-apple-darwin"
                                if sys.platform == "darwin" and platform.machine().lower() == "x86_64"
                                else None)

    def for_runner(self, runner):
        """Return a thread-isolated view sharing immutable preflight/plain state."""
        cloned = ClangSuite(runner)
        cloned.reference = self.reference
        cloned.sdk = self.sdk
        return cloned

    def run(self, directory, label, argv, **kwargs):
        toolchain = self.runner.clang_toolchain
        options = (toolchain.flags if toolchain is not None and "--version" not in argv else
                   ["--target=" + self.compiler_target] if self.compiler_target else [])
        if options:
            argv = list(argv)
            for index, argument in enumerate(argv):
                if str(argument) in (str(self.driver), str(self.cxx)):
                    argv[index + 1:index + 1] = options
                    break
        return self.runner.run(directory, label, argv, timeout=120, **kwargs)

    def preflight(self, directory):
        if self.runner.clang_toolchain is not None:
            self.runner.preflight(directory)
        machine = platform.machine().lower()
        supported = ((sys.platform == "darwin" and machine in ("arm64", "aarch64", "x86_64"))
                     or (sys.platform.startswith("linux") and machine in ("x86_64", "amd64", "aarch64", "arm64"))
                     or (os.name == "nt" and machine in ("amd64", "x86_64", "arm64", "aarch64")))
        require(supported, f"unsupported Clang qualification platform {sys.platform}/{machine}")
        require(self.runner.lyra.is_file(), f"missing Lyra executable: {self.runner.lyra}")
        receipt_path = self.runner.llvm_bin.parent / ".lyra-llvm-sdk.json"
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        require(receipt.get("complete") is True, f"SDK receipt is incomplete: {receipt_path}")
        shutil.copy2(receipt_path, directory / "sdk-receipt.json")
        versions = self.runner.report.setdefault("clang", {})
        translated = False
        if sys.platform == "darwin" and machine == "x86_64":
            import ctypes
            import errno
            value = ctypes.c_int()
            size = ctypes.c_size_t(ctypes.sizeof(value))
            libc = ctypes.CDLL(None, use_errno=True)
            result = libc.sysctlbyname(b"sysctl.proc_translated", ctypes.byref(value),
                                      ctypes.byref(size), None, 0)
            require(result == 0 or ctypes.get_errno() == errno.ENOENT,
                    "cannot determine whether the x86-64 process is translated")
            translated = result == 0 and value.value == 1
        versions.update(platform=sys.platform, machine=machine, native_only=not translated,
                        execution="rosetta2" if translated else "native")
        tools = {"cc": self.driver, "cxx": self.cxx,
                 "llc": self.runner.llvm_bin / ("llc" + EXE),
                 "opt": self.runner.llvm_bin / ("opt" + EXE),
                 "llvm-nm": self.runner.llvm_bin / ("llvm-nm" + EXE)}
        for name, tool in tools.items():
            require(tool.is_file(), f"missing prepared SDK tool: {tool}")
            stdout, stderr = self.run(directory, name + "-version", [tool, "--version"], capture=True)
            text = (stdout + stderr).decode("utf-8", errors="replace")
            require(re.search(r"(?:LLVM|clang) version 23\.1\.6(?:\s|$)", text, re.I),
                    f"{tool} is not pinned LLVM 23.1.6")
            versions[name] = text
        for tool in ("cmake", "ninja"):
            require(shutil.which(tool, path=self.runner.env.get("PATH")), f"missing {tool}")
            stdout, _ = self.run(directory, tool + "-version", [tool, "--version"], capture=True)
            versions[tool] = stdout.decode("utf-8", errors="replace")
        if sys.platform == "darwin":
            sdk, _ = self.run(directory, "macos-sdk", ["xcrun", "--show-sdk-path"], capture=True)
            self.sdk = sdk.decode().strip()
        else:
            self.sdk = None
        # The wrapper must be discoverable without invoking Cargo or a compiler.
        help_text, _ = self.run(directory, "lyra-help", [self.runner.lyra, "--help"], capture=True)
        require(b"cc" in help_text and b"ir" in help_text, "root help does not discover cc and ir")

    def cc(self, flags=(), seed=0):
        return [self.runner.lyra, "cc", *flags, "--seed", str(seed), "--keep-temps", "--"]

    def configure(self, directory, source, build, flags, seed, *, launcher=True, imports=False):
        # CMake writes these values into scripts; native backslashes can become escapes.
        command = ["cmake", "-G", "Ninja", "-S", source, "-B", build,
                   "-DCMAKE_BUILD_TYPE=Debug", "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
                   "-DCMAKE_C_COMPILER=" + self.driver.as_posix(),
                   "-DCMAKE_CXX_COMPILER=" + self.cxx.as_posix()]
        if self.msvc:
            # Debug symbols do not require the non-redistributable debug CRT.
            command += ["-DCMAKE_C_FLAGS_DEBUG=/O1 /Z7", "-DCMAKE_CXX_FLAGS_DEBUG=/O1 /Z7",
                        "-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreadedDLL"]
        elif self.runner.clang_toolchain is not None:
            native = subprocess.list2cmdline(self.runner.clang_toolchain.flags)
            command += ["-DCMAKE_C_FLAGS=" + native, "-DCMAKE_CXX_FLAGS=" + native,
                        "-DCMAKE_C_FLAGS_DEBUG=-O1 -g", "-DCMAKE_CXX_FLAGS_DEBUG=-O1 -g",
                        "-DCMAKE_AR=" + (self.runner.llvm_bin / "llvm-ar.exe").as_posix(),
                        "-DCMAKE_RANLIB=" + (self.runner.llvm_bin / "llvm-ranlib.exe").as_posix()]
        if self.sdk:
            command += ["-DCMAKE_OSX_SYSROOT=" + self.sdk]
        if self.compiler_target:
            command += ["-DCMAKE_OSX_ARCHITECTURES=x86_64",
                        "-DCMAKE_C_COMPILER_TARGET=" + self.compiler_target,
                        "-DCMAKE_CXX_COMPILER_TARGET=" + self.compiler_target,
                        "-DCMAKE_AR=" + (self.runner.llvm_bin / "llvm-ar").as_posix(),
                        "-DCMAKE_RANLIB=" + (self.runner.llvm_bin / "llvm-ranlib").as_posix()]
        if launcher:
            launcher_args = [arg.as_posix() if isinstance(arg, Path) else str(arg)
                             for arg in self.cc(flags, seed)]
            value = ";".join(launcher_args)
            command += ["-DCMAKE_C_COMPILER_LAUNCHER=" + value,
                        "-DCMAKE_CXX_COMPILER_LAUNCHER=" + value]
            if imports:
                link_value = (";".join([*launcher_args[:-1], "--linker", "--"])
                              if self.msvc else value)
                command += ["-DCMAKE_C_LINKER_LAUNCHER=" + link_value]
                if self.msvc:
                    command += ["-DCMAKE_NINJA_FORCE_RESPONSE_FILE=ON"]
        self.run(directory, "configure", command)

    def build(self, directory, build, label="build"):
        # Default to two jobs when running serially, or one job per case when
        # parallelized across runner workers to avoid CPU oversubscription.
        default_jobs = "1" if getattr(self.runner, "_is_child", False) else "2"
        jobs = self.runner.env.get("CMAKE_BUILD_PARALLEL_LEVEL") or default_jobs
        self.run(directory, label, ["cmake", "--build", build, "--parallel", jobs, "--verbose"])

    def execute(self, directory, build, *, label="runtime", expected=None):
        outputs = []
        for kind in ("direct", "static", "shared"):
            stdout, stderr = self.run(directory, label + "-" + kind,
                                      [build / "bin" / ("consumer_" + kind + EXE)], capture=True)
            stdout = stdout.replace(b"\r\n", b"\n")
            require(not stderr, f"{kind} consumer wrote stderr: {stderr!r}")
            require(re.fullmatch(rb"clang native: \d+ revision=\d+\n", stdout),
                    f"unexpected native oracle stdout: {stdout!r}")
            if expected is not None:
                require(stdout == expected, f"{kind} consumer disagrees with plain Clang: {stdout!r}")
            outputs.append(stdout)
        require(outputs[0] == outputs[1] == outputs[2], "executable/archive/shared ABI results differ")
        return outputs[0]

    def coverage(self, directory, label, expected):
        records = []
        for stream in ("stdout", "stderr"):
            for line in (directory / f"{label}.{stream}.log").read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("LYRA_COVERAGE "):
                    records.append(json.loads(line.removeprefix("LYRA_COVERAGE ")))
        (directory / (label + "-coverage.json")).write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
        for name in expected:
            rows = [row for row in records if row["pass"] == name]
            require(rows and sum(row["transformed"] for row in rows) > 0,
                    f"no positive {name} transformation coverage; see {label}-coverage.json")
        return records

    def ir_evidence(self, directory, *, virtualized=False, encrypted=True, gep=False,
                    indirect_global=False, array=False, superinstructions=False):
        originals = list(directory.rglob("original.ll"))
        transformed = list(directory.rglob("transformed.ll"))
        require(originals and transformed, "--keep-temps did not retain original/transformed textual IR")
        original_text = [path.read_text(encoding="utf-8") for path in originals]
        transformed_text = [path.read_text(encoding="utf-8") for path in transformed]
        require(any(CANARY in text and "lyra_c_algorithm" in text for text in original_text),
                "private C string/eligible C function witness was not compiled")
        if encrypted:
            require(all(CANARY not in text for text in transformed_text), "eligible private string remained plaintext")
        # C++ debug metadata must survive, not merely metadata from the tiny C TU.
        require(any("lyra_cpp_effects" in text and "!DICompileUnit(" in text
                    and "!DISubprogram(" in text for text in transformed_text),
                "debug-enabled transformed C++ lost debug metadata")
        require(any("LYRA_INLINE_IDENTITY_8B31" in text for text in transformed_text),
                "coalesced inline storage was not preserved")
        if virtualized:
            selected = False
            for text in transformed_text:
                attrs = dict(re.findall(r"^attributes #(\d+) = \{(.*?)\}$", text, re.MULTILINE))
                for match in re.finditer(r"^define[^\n]*@(?:lyra_c_algorithm|lyra_local_mix)\([^\n]*#(\d+)", text, re.MULTILINE):
                    selected |= '"lyra.vm"' in attrs.get(match.group(1), "")
            require(selected, "VM coverage came only from helpers, not the C algorithm witness")
        if superinstructions:
            for language in ("c", "cpp"):
                name = f"lyra_{language}_vm_probe"
                witnesses = [text for text in transformed_text
                             if re.search(r"^define[^\n]*@" + name + r"\(", text, re.MULTILINE)]
                require(witnesses and all('"lyra.vm"' in self.runner.native_attributes(text, name)
                                          and "vm.super.binary" in self.runner.gep_function(text, name)
                                          for text in witnesses),
                        f"{name}: compiler launcher did not fuse the executed integer chain")
        if gep:
            for name in ("lyra_c_field_address", "lyra_cpp_field_address"):
                bodies = [match.group(1) for text in transformed_text
                          if (match := re.search(r"^define[^\n]*@" + name
                                                + r"\([^\n]*\n(.*?)^}", text, re.MULTILINE | re.DOTALL))]
                require(bodies and all("!lyra.gep_offset" in body for body in bodies),
                        f"{name}: compiler launcher did not obfuscate the actual field address")
        if indirect_global:
            for language in ("c", "cpp"):
                for operation in ("store", "load", "address"):
                    name = f"lyra_{language}_global_{operation}"
                    bodies = [match.group(1) for text in transformed_text
                              if (match := re.search(r"^define[^\n]*@" + name
                                                    + r"\([^\n]*\n(.*?)^}", text, re.MULTILINE | re.DOTALL))]
                    require(bodies and all(re.search(r" = load ptr,[^\n]*!lyra\.indirect_global", body)
                                           for body in bodies),
                            f"{name}: compiler launcher did not indirect the executed global operand")
        if array:
            for language in ("c", "cpp"):
                name = f"lyra_{language}_array_lookup"
                bodies = [match.group(1) for text in transformed_text
                          if (match := re.search(r"^define[^\n]*@" + name
                                                + r"\([^\n]*\n(.*?)^}", text, re.MULTILINE | re.DOTALL))]
                require(bodies and all("!lyra.array_encode" in body and "asm" in body for body in bodies),
                        f"{name}: compiler launcher did not decode the executed array read")
                require(any(re.search(r"^@[^\n]*array_" + language
                                      + r"_values[^\n]*constant[^\n]*!lyra\.array_encode", text, re.MULTILINE)
                            for text in transformed_text),
                        f"{name}: encoded source storage is missing or no longer constant")
        for index, path in enumerate(transformed):
            self.run(directory, f"verify-{index}", [self.runner.llvm_bin / ("opt" + EXE),
                     "-passes=verify", "-disable-output", path])

    def project(self, directory, flags, seed, *, launcher=True, incremental=False):
        source = directory / "project with spaces"
        shutil.copytree(FIXTURE, source)
        build = directory / "build with spaces"
        self.configure(directory, source, build, flags, seed, launcher=launcher)
        self.build(directory, build)
        stdout = self.execute(directory, build, expected=self.reference)
        if not launcher:
            self.reference = stdout
        if flags:
            expected = tuple(flag[2:] for flag in
                             ("--array-encode", "--string-enc", "--virtualize", "--constant-blind", "--gep-offset", "--indirect-global")
                             if flag in flags)
            if "--function-clone" in flags and "--virtualize" not in flags:
                expected += ("function-clone",)
            records = self.coverage(directory, "build", expected)
            if "--vm-superinstructions" in flags:
                require(any(row["pass"] == "virtualize" and row["superinstructions"] > 0
                            and row["unfused_bytecode_records"] > row["bytecode_records"] for row in records),
                        "compiler launcher did not reduce VM bytecode dispatches")
            self.ir_evidence(directory, virtualized="--virtualize" in flags,
                             encrypted="--string-enc" in flags, gep="--gep-offset" in flags,
                             indirect_global="--indirect-global" in flags, array="--array-encode" in flags,
                             superinstructions="--vm-superinstructions" in flags)
        if incremental:
            objects = list(build.rglob("algorithm.c.o")) + list(build.rglob("algorithm.c.obj"))
            require(objects, "CMake did not produce the C object dependency witness")
            before = {path: path.stat().st_mtime_ns for path in objects}
            self.build(directory, build, "no-change-build")
            require(all(path.stat().st_mtime_ns == stamp for path, stamp in before.items()),
                    "no-change CMake build unexpectedly recompiled the C object")
            header = source / "include with spaces/revision.h"
            header.write_text(header.read_text(encoding="utf-8").replace("REVISION 7", "REVISION 19"), encoding="utf-8")
            self.build(directory, build, "header-rebuild")
            require(all(path.stat().st_mtime_ns != stamp for path, stamp in before.items()),
                    "included header edit did not rebuild the C object")
            self.execute(directory, build, label="rebuilt-runtime", expected=stdout.replace(b"revision=7", b"revision=19"))
            self.run(directory, "ninja-dependencies", ["ninja", "-C", build, "-t", "deps"])
            deps = (directory / "ninja-dependencies.stdout.log").read_text(encoding="utf-8", errors="replace")
            require("revision.h" in deps, "Ninja did not retain the header dependency")

    def source_options(self, source):
        if self.msvc:
            return ["/nologo", "/I" + str(source / "include with spaces"),
                    '/DLYRA_MESSAGE="definition with spaces"', "/O1", "/Z7"]
        return ["-I", source / "include with spaces", '-DLYRA_MESSAGE="definition with spaces"',
                "-O1", "-g", *(["-fPIC"] if os.name != "nt" else []),
                *(["-isysroot", self.sdk] if self.sdk else [])]

    def output_options(self, output):
        return ["/Fo" + str(output)] if self.msvc else ["-o", output]

    def constructor_modes(self, directory, *, toolchain=()):
        driver = self.runner.llvm_bin / ("clang++" + EXE)
        source = ROOT / "tests/clang_ctor_modes.cpp"
        common = [*toolchain, "-O2", *(["-isysroot", self.sdk] if self.sdk else [])]
        expected = b"constructors: 12\ndestructor: 122\ndestructor: 1221\n"
        for mode in ("-fuse-init-array", "-fno-use-init-array"):
            reference_sections = None
            for wrapped in (False, True):
                label = mode[1:] + ("-lyra" if wrapped else "-plain")
                obj = directory / (label + ".o")
                executable = directory / (label + EXE)
                prefix = self.cc() if wrapped else []
                self.run(directory, label + "-compile",
                         [*prefix, driver, *common, mode, "-c", source, "-o", obj])
                self.run(directory, label + "-link", [driver, *common, obj, "-o", executable])
                stdout, stderr = self.run(directory, label + "-runtime", [executable], capture=True)
                require(stdout.replace(b"\r\n", b"\n") == expected and not stderr,
                        label + " changed constructor/destructor order or state")
                section_output, _ = self.run(directory, label + "-sections",
                    [self.runner.llvm_bin / ("llvm-readobj" + EXE), "--sections", obj], capture=True)
                sections = {name for name in re.findall(rb"^\s+Name: (\S+)", section_output, re.M)
                            if name.startswith((b".ctors", b".init_array", b".CRT$XC", b"__mod_init_func"))}
                require(bool(sections), label + " lacks native constructor registration")
                if wrapped:
                    require(sections == reference_sections,
                            label + " changed the resolved constructor section format")
                else:
                    reference_sections = sections

    def manual(self, directory):
        source = directory / "source with spaces"
        shutil.copytree(FIXTURE, source)
        obj = directory / ("response object.obj" if os.name == "nt" else "response object.o")
        dep = directory / "dependencies with spaces.d"
        common = self.source_options(source)
        if self.msvc:
            compile_args = [*common, "/TC", "/c", source / "algorithm.c", *self.output_options(obj)]
        else:
            compile_args = [*common, "-x", "c", "-c", source / "algorithm.c", "-MMD", "-MF", dep,
                            "-MT", "original-object-target", *self.output_options(obj)]
        response = directory / "compiler arguments.rsp"
        words = [str(word) for word in compile_args]
        response.write_text(subprocess.list2cmdline(words) if self.msvc else
                            response_text(words) if os.name == "nt" else shlex.join(words),
                            encoding="utf-8")
        quoting = ["--rsp-quoting=posix"] if os.name == "nt" and not self.msvc else []
        self.run(directory, "response-compile",
                 [*self.cc(SELECTED, 42), self.driver, *quoting, "@" + str(response)])
        require(obj.is_file() and obj.stat().st_size > 0, "response-file compilation produced no object")
        self.coverage(directory, "response-compile", ("string-enc", "function-clone"))
        if not self.msvc:
            text = dep.read_text(encoding="utf-8")
            require(text.startswith("original-object-target:") and "revision.h" in text
                    and "original.ll" not in text and "transformed.ll" not in text,
                    "depfile lost its requested target/header or leaked staging IR")
        cpp = directory / ("explicit cpp.obj" if os.name == "nt" else "explicit cpp.o")
        language = ["/TP", "/c"] if self.msvc else ["-x", "c++", "-c"]
        self.run(directory, "explicit-cxx", [*self.cc(SELECTED), self.cxx, *common, *language,
                 source / "main.cpp", *self.output_options(cpp)])
        require(cpp.is_file(), "explicit C++ language compilation produced no object")
        probes = [("version", ["--version"]),
                  ("preprocess", [*common, "/E" if self.msvc else "-E", source / "algorithm.c"]),
                  ("syntax", [*common, "/Zs" if self.msvc else "-fsyntax-only", source / "algorithm.c"])]
        if not self.msvc:
            probes.append(("dependencies", [*common, "-M", source / "algorithm.c"]))
        for name, args in probes:
            plain = self.run(directory, "plain-" + name, [self.driver, *args], capture=True)
            wrapped = self.run(directory, "wrapped-" + name, [*self.cc(SELECTED), self.driver, *args], capture=True)
            require(plain == wrapped, f"{name} passthrough differs from real Clang")
        if self.msvc:
            unsupported = [("thinlto", ["/clang:-flto=thin"]),
                           ("pch", ["/Yc"]), ("emit-ir", ["/clang:-emit-llvm"])]
            compile_flag = "/c"
        else:
            unsupported = [("thinlto", ["-flto=thin"]),
                           ("bitcode", ["-fembed-bitcode"]), ("emit-ir", ["-emit-llvm"]),
                           ("assembly", ["-S"]), ("backend", ["-mllvm", "-unroll-count=3"]),
                           ("sanitizer", ["-fsanitize=address"])]
            compile_flag = "-c"
        sentinel = b"existing output must survive\x00\xff\n"
        for name, options in unsupported:
            obj.write_bytes(sentinel)
            self.run(directory, "reject-" + name, [*self.cc(SELECTED), self.driver, *common,
                     compile_flag, source / "algorithm.c", *options, *self.output_options(obj)], expected_codes=(1, 2))
            require(obj.read_bytes() == sentinel, f"{name} failure overwrote the existing object")
        obj.write_bytes(sentinel)
        self.run(directory, "reject-multiple-sources", [*self.cc(SELECTED), self.driver, *common,
                 compile_flag, source / "algorithm.c", source / "main.cpp", *self.output_options(obj)], expected_codes=(1, 2))
        require(obj.read_bytes() == sentinel, "multi-source failure changed existing output")
        link_output = ["/Fe" + str(obj)] if self.msvc else ["-o", obj]
        self.run(directory, "reject-compile-and-link", [*self.cc(SELECTED), self.driver, *common,
                 source / "algorithm.c", *link_output], expected_codes=(1, 2))
        require(obj.read_bytes() == sentinel, "compile-and-link failure changed existing output")
        broken = directory / "broken.c"
        broken.write_text("#error intentional real frontend failure\n", encoding="utf-8")
        self.run(directory, "frontend-failure", [*self.cc(SELECTED), self.driver, compile_flag,
                 broken, *self.output_options(obj)], expected_codes=(1, 2))
        require(obj.read_bytes() == sentinel, "frontend failure changed existing output")
        if not self.msvc:
            backend_source = directory / "backend-failure.c"
            backend_source.write_text('void invalid_assembly(void) { __asm__ volatile("lyra_invalid_opcode_9f27"); }\n',
                                      encoding="utf-8")
            self.run(directory, "backend-input-ir", [self.driver, "-S", "-emit-llvm", backend_source,
                     "-o", directory / "backend-input.ll"])
            self.run(directory, "backend-failure", [*self.cc(SELECTED), self.driver, "-c",
                     backend_source, *self.output_options(obj)], expected_codes=(1, 2))
            require(obj.read_bytes() == sentinel, "backend failure changed existing output")
        originals = list(directory.rglob("original.ll"))
        original_ir = next((path for path in originals
                            if CANARY in (text := path.read_text(encoding="utf-8"))
                            and re.search(r"^define[^\n]*@lyra_c_algorithm\(", text, re.MULTILINE)), None)
        require(original_ir is not None, "response compilation did not retain original C IR")
        public_output = directory / "public-output.ll"
        for label, options in (("public-ir", []), ("public-ir-stripped", ["--strip-debug"])):
            self.run(directory, label, [self.runner.lyra, "ir", "--input", original_ir,
                     "--output", public_output, *SELECTED, "--seed", "0", *options])
            text = public_output.read_text(encoding="utf-8")
            require(CANARY not in text, "public ir did not transform its private string")
            require(("!DICompileUnit(" in text) == (not options),
                    "public ir debug preservation/explicit stripping contract failed")
            self.run(directory, label + "-verify", [self.runner.llvm_bin / ("opt" + EXE),
                     "-passes=verify", "-disable-output", public_output])
        invalid_ir = directory / "invalid.ll"
        invalid_ir.write_text("this is not LLVM IR\n", encoding="utf-8")
        for label, input_ir, options in (
                ("invalid-ir", invalid_ir, []),
                ("invalid-mapping", original_ir, ["--import-obfuscate", "--import-map", "missing-equals"]),
                ("conflicting-mba", original_ir, ["--mba", "--mba-advanced"])):
            public_output.write_bytes(sentinel)
            self.run(directory, label, [self.runner.lyra, "ir", "--input", input_ir,
                     "--output", public_output, *options], expected_codes=(1, 2))
            require(public_output.read_bytes() == sentinel, f"{label} changed existing public IR output")
        original_bytes = original_ir.read_bytes()
        self.run(directory, "reject-ir-alias", [self.runner.lyra, "ir", "--input", original_ir,
                 "--output", original_ir, *SELECTED], expected_codes=(1, 2))
        require(original_ir.read_bytes() == original_bytes, "public IR alias rejection changed its input")
        original = (source / "algorithm.c").read_bytes()
        self.run(directory, "reject-source-alias", [*self.cc(SELECTED), self.driver, *common,
                 compile_flag, source / "algorithm.c", *self.output_options(source / "algorithm.c")], expected_codes=(1, 2))
        require((source / "algorithm.c").read_bytes() == original, "source/output alias damaged source")
        late_alias = source / "new-output-parent" / ".." / "algorithm.c"
        self.run(directory, "reject-source-alias-after-parent-creation",
                 [*self.cc(SELECTED), self.driver, *common, compile_flag,
                  source / "algorithm.c", *self.output_options(late_alias)], expected_codes=(1, 2))
        require((source / "algorithm.c").read_bytes() == original,
                "creating the output parent allowed a source alias overwrite")

    def imports(self, directory):
        source = directory / "import project with spaces"
        shutil.copytree(FIXTURE / "imports", source)
        build = directory / "import build with spaces"
        flags = ["--import-obfuscate", "--import-map", "lyra_native_secret_4E21=lyra_native_anchor"]
        self.configure(directory, source, build, flags, 42, imports=True)
        self.build(directory, build)
        stdout, stderr = self.run(directory, "runtime", [build / "bin" / ("import_consumer" + EXE)], capture=True)
        require(stdout.replace(b"\r\n", b"\n") == b"clang mapped import: 10\n" and not stderr,
                "mapped import did not bind its explicit resident provider")
        self.coverage(directory, "build", ("import-obfuscate",))
        objects = list(build.rglob("consumer.c.o")) + list(build.rglob("consumer.c.obj"))
        require(len(objects) == 1, "missing mapped import consumer object")
        self.run(directory, "undefined-imports", [self.runner.llvm_bin / ("llvm-nm" + EXE),
                 "--undefined-only", objects[0]])
        names = (directory / "undefined-imports.stdout.log").read_bytes()
        require(b"lyra_native_secret_4E21" not in names and b"lyra_native_anchor" in names,
                "mapped target stayed directly imported or provider anchor disappeared")
        runtime = b"GetProcAddress" if os.name == "nt" else b"dlsym"
        require(runtime in names, "mapped consumer does not use its target loader")
        if os.name != "nt":
            # No fixture target adds libdl/System: this link must be supplied by cc link-only mode.
            links = [entry for entry in json.loads((build / "compile_commands.json").read_text())
                     if entry["file"].endswith("consumer.c")]
            require(links, "CMake did not record its mapped consumer compile command")
        elif self.msvc:
            cache = (build / "CMakeCache.txt").read_text(encoding="utf-8")
            linker_entry = re.search(r"^CMAKE_LINKER:FILEPATH=(.+)$", cache, re.MULTILINE)
            require(linker_entry is not None, "CMake did not record its real Windows linker")
            linker = Path(linker_entry.group(1))
            require(linker.is_file() and linker.name.lower() in ("link", "link.exe", "lld-link", "lld-link.exe"),
                    f"CMake linker is not an existing supported MSVC-style tool: {linker}")
            diagnostic = b"--import-obfuscate does not support Windows delay-load configuration"
            obj = objects[0]
            output = directory / "preserved.exe"
            output.write_bytes(b"untouched delay-load output")
            _, stderr = self.run(directory, "reject-delay-load", [*self.cc(flags), self.driver, obj,
                     "/Fe" + str(output), "/link", "/DELAYLOAD:native_provider.dll"],
                     expected_codes=(1, 2), capture=True)
            require(diagnostic in stderr, f"compiler did not reject the delay-load policy: {stderr!r}")
            require(output.read_bytes() == b"untouched delay-load output", "delay-load rejection changed output")
            direct = [*self.cc(flags)[:-1], "--linker", "--", linker]
            _, stderr = self.run(directory, "reject-direct-delay-load", [*direct, obj,
                     "/OUT:" + str(output), "/DELAYLOAD:native_provider.dll"],
                     expected_codes=(1, 2), capture=True)
            require(diagnostic in stderr, f"direct linker did not reject the delay-load policy: {stderr!r}")
            require(output.read_bytes() == b"untouched delay-load output", "direct delay-load rejection changed output")
            inner = directory / "delayed link.rsp"
            inner.write_text(subprocess.list2cmdline([str(obj), "/OUT:" + str(output),
                             "/DELAYLOAD:native_provider.dll"]), encoding="utf-16")
            outer = directory / "nested link.rsp"
            outer.write_text(subprocess.list2cmdline(["@" + str(inner)]), encoding="utf-8")
            _, stderr = self.run(directory, "reject-response-delay-load", [*direct, "@" + str(outer)],
                                expected_codes=(1, 2), capture=True)
            require(diagnostic in stderr, f"response file did not expose the delay-load policy: {stderr!r}")
            require(output.read_bytes() == b"untouched delay-load output", "response delay-load rejection changed output")
        else:
            providers = list((build / "bin").glob("*native_provider*.dll"))
            require(len(providers) == 1, "mapped provider identity is ambiguous")
            output = directory / "preserved.exe"
            sentinel = b"untouched GNU delay-load output"
            for label, options in (
                    ("visible-wl-delay", ["-Wl,--delayload," + providers[0].name]),
                    ("visible-xlinker-delay", ["-Xlinker", "--delayload", "-Xlinker", providers[0].name])):
                output.write_bytes(sentinel)
                _, stderr = self.run(directory, label, [*self.cc(flags), self.driver, objects[0],
                                     "-o", output, *options], expected_codes=(1, 2), capture=True)
                require(b"--import-obfuscate does not support Windows delay-load configuration" in stderr,
                        "GNU delay-load rejection failed outside the import policy")
                require(output.read_bytes() == sentinel, "GNU delay-load rejection changed output")
            hidden = directory / "delayed-link.rsp"
            hidden.write_text("--delayload=" + providers[0].name, encoding="utf-8")
            output.write_bytes(sentinel)
            _, stderr = self.run(directory, "hidden-linker-response",
                [*self.cc(flags), self.driver, objects[0], "-o", output, "-Wl,@" + str(hidden)],
                expected_codes=(1, 2), capture=True)
            require(b"--import-obfuscate rejects hidden linker response indirection" in stderr,
                    "hidden response rejection failed outside the import policy")
            require(output.read_bytes() == sentinel, "hidden response rejection changed output")

    def compile_commands(self, directory):
        src_dir = directory / "src"
        plain_dir = directory / "plain_objs"
        obf_dir = directory / "obf_objs"
        src_dir.mkdir(parents=True)
        plain_dir.mkdir(parents=True)

        c_src = src_dir / "vault_c.c"
        cpp_src = src_dir / "driver_cpp.cpp"
        asm_src = src_dir / "ignored.S"
        canary = "LYRA_COMPDB_STACK_CANARY_8F3A1C9E"
        canary_lit = "LYRA_MSVC_BARE_LIT_CANARY_9A7C5E31"
        c_src.write_text(
            '#include <stdint.h>\n'
            '#include <string.h>\n'
            '#include "lyra.h"\n\n'
            'static const uint32_t kTable[4] = {0x13579bdfu, 0x2468ace0u, 0x55aa33ccu, 0xf0e1d2c3u};\n'
            f'static const char kCanary[] = "{canary}";\n\n'
            'LYRA_ARRAY_ENCODE LYRA_VM_STRICT\n'
            'uint32_t compdb_mix(uint32_t x, uint32_t idx) {\n'
            '    uint32_t v = kTable[idx & 3u];\n'
            '    return ((x ^ v) * 0x45d9f3bu) + (v >> 3);\n'
            '}\n\n'
            'LYRA_STRING_STACK_STRICT\n'
            'int compdb_canary_match(const char *probe) {\n'
            '    if (strcmp(probe, kCanary) == 0) return 1;\n'
            f'    if (strcmp(probe, "{canary_lit}") == 0) return 2;\n'
            '    return 0;\n'
            '}\n',
            encoding="utf-8",
        )
        cpp_src.write_text(
            '#include <cstdint>\n'
            '#include <cstdio>\n'
            '#include "lyra.h"\n\n'
            'extern "C" uint32_t compdb_mix(uint32_t x, uint32_t idx);\n'
            'extern "C" int compdb_canary_match(const char *probe);\n\n'
            'static int g_dtor_sum = 0;\n'
            'struct Guard {\n'
            '    int tag;\n'
            '    explicit Guard(int t) : tag(t) {}\n'
            '    ~Guard() { g_dtor_sum += tag; }\n'
            '};\n\n'
            '__attribute__((noinline))\n'
            'static uint32_t maybe_throw(uint32_t x) {\n'
            '    if (x == 99u) throw 77;\n'
            '    return compdb_mix(x, x & 3u);\n'
            '}\n\n'
            'LYRA_VM\n'
            'static uint32_t raii_wrapper(uint32_t x) {\n'
            '    Guard g1(13);\n'
            '    Guard g2(5);\n'
            '    return maybe_throw(x) ^ 0x5a5au;\n'
            '}\n\n'
            'LYRA_VM\n'
            '__attribute__((noinline))\n'
            'static uint32_t try_catch_wrapper(uint32_t x) {\n'
            '    uint32_t out = 0u;\n'
            '    try {\n'
            '        Guard outer(7);\n'
            '        out = raii_wrapper(x) ^ 0x1357u;\n'
            '    } catch (int code) {\n'
            '        if ((code & 1) != 0) {\n'
            '            out = static_cast<uint32_t>(code + 1000);\n'
            '        } else {\n'
            '            out = static_cast<uint32_t>(code + 2000);\n'
            '        }\n'
            '    }\n'
            '    return out + 1u;\n'
            '}\n\n'
            'int main(int argc, char **argv) {\n'
            '    (void)argv;\n'
            '    uint32_t a = try_catch_wrapper(7u);\n'
            '    uint32_t caught = try_catch_wrapper(99u);\n'
            '    char buf[40] = "LYRA_COMPDB_STACK_CANARY_8F3A1C9E";\n'
            '    buf[0] = static_cast<char>(buf[0] + (argc - 1));\n'
            '    int m1 = compdb_canary_match(buf);\n'
            f'    char buf2[40] = "{canary_lit}";\n'
            '    buf2[0] = static_cast<char>(buf2[0] + (argc - 1));\n'
            '    int m2 = compdb_canary_match(buf2);\n'
            '    buf[0] = \'X\';\n'
            '    int m0 = compdb_canary_match(buf);\n'
            '    std::printf("%u:%u:%d:%d:%d:%d\\n", a, caught, m1, m2, m0, g_dtor_sum);\n'
            '    return 0;\n'
            '}\n',
            encoding="utf-8",
        )
        asm_src.write_text(".text\n", encoding="utf-8")

        inc_dir = ROOT / "include"
        obj_ext = ".obj" if self.msvc else ".o"
        plain_c_obj = plain_dir / ("vault_c" + obj_ext)
        plain_cpp_obj = plain_dir / ("driver_cpp" + obj_ext)
        if self.msvc:
            c_cmd = [str(self.driver), "/O2", "/MD", "/c", f"/I{inc_dir}", str(c_src), f"/Fo{plain_c_obj}"]
            cpp_cmd = [str(self.cxx), "/O2", "/MD", "/EHsc", "/c", f"/I{inc_dir}", str(cpp_src), f"/Fo{plain_cpp_obj}"]
            link_base = [self.cxx, "/MD"]
        else:
            extra = (list(self.runner.clang_toolchain.flags)
                     if self.runner.clang_toolchain is not None
                     else (["--target=" + self.compiler_target] if self.compiler_target else []))
            if self.sdk:
                extra = [*extra, "-isysroot", self.sdk]
            c_cmd = [str(self.driver), *extra, "-O2", "-c", f"-I{inc_dir}", str(c_src), "-o", str(plain_c_obj)]
            cpp_cmd = [str(self.cxx), *extra, "-O2", "-std=c++17", "-c", f"-I{inc_dir}", str(cpp_src), "-o", str(plain_cpp_obj)]
            link_base = [self.cxx, *extra]

        db_path = directory / "compile_commands.json"
        db_entries = [
            {"directory": str(directory), "file": str(c_src), "arguments": c_cmd},
            {"directory": str(directory), "file": str(cpp_src), "arguments": cpp_cmd},
            {"directory": str(directory), "file": str(asm_src), "arguments": [str(self.driver), "-c", str(asm_src), "-o", str(plain_dir / ("ignored" + obj_ext))]},
        ]
        db_path.write_text(json.dumps(db_entries, indent=2) + "\n", encoding="utf-8")

        # 1. Build plain baseline directly.
        self.run(directory, "plain-c", c_cmd)
        self.run(directory, "plain-cpp", cpp_cmd)
        plain_c_bytes = plain_c_obj.read_bytes()
        require(canary.encode("ascii") in plain_c_bytes,
                "plain C object control missing expected stack-string canary")
        require(canary_lit.encode("ascii") in plain_c_bytes,
                "plain C object control missing expected bare-literal stack-string canary")
        plain_exe = directory / ("plain" + EXE)
        if self.msvc:
            self.run(directory, "plain-link", [*link_base, str(plain_c_obj), str(plain_cpp_obj), f"/Fe:{plain_exe}"])
        else:
            self.run(directory, "plain-link", [*link_base, str(plain_c_obj), str(plain_cpp_obj), "-o", str(plain_exe)])
        plain_out, _ = self.run(directory, "plain-run", [plain_exe], capture=True)

        # 2. Replay through `lyra compile-commands` into a separate --output-dir with --jobs 2.
        stdout, _ = self.run(
            directory,
            "lyra-compile-commands",
            [
                self.runner.lyra,
                "compile-commands",
                "--database",
                str(db_path),
                "--output-dir",
                str(obf_dir),
                "--preset",
                "balanced-vm",
                "--seed",
                "46",
                "--jobs",
                "2",
                "--strict-annotations",
                "--json",
            ],
            capture=True,
        )
        report = json.loads(stdout.decode("utf-8"))
        require(report["planned_units"] == 2 and report["succeeded_units"] == 2 and report["failed_units"] == 0,
                f"unexpected compile-commands report: {report}")
        require(any(s["reason"] == "non_c_cxx_source" for s in report["skipped_units"]),
                f"expected non_c_cxx_source skip for .S entry: {report}")
        require(plain_c_obj.read_bytes() == plain_c_bytes,
                "lyra compile-commands --output-dir mutated original build objects")

        obf_c_obj = obf_dir / ("vault_c" + obj_ext)
        obf_cpp_obj = obf_dir / ("driver_cpp" + obj_ext)
        require(obf_c_obj.is_file() and obf_cpp_obj.is_file(),
                f"missing obfuscated objects in {obf_dir}")
        obf_c_bytes = obf_c_obj.read_bytes()
        require(b"lyra:" not in obf_c_bytes and b"lyra.attr:" not in obf_c_bytes,
                "annotation marker leaked into obfuscated object")
        require(canary.encode("ascii") not in obf_c_bytes,
                "stack-encrypted string canary leaked in obfuscated object")
        require(canary_lit.encode("ascii") not in obf_c_bytes,
                "bare-literal stack-encrypted string canary leaked in obfuscated object")

        obf_exe = directory / ("obf" + EXE)
        if self.msvc:
            self.run(directory, "obf-link", [*link_base, str(obf_c_obj), str(obf_cpp_obj), f"/Fe:{obf_exe}"])
        else:
            self.run(directory, "obf-link", [*link_base, str(obf_c_obj), str(obf_cpp_obj), "-o", str(obf_exe)])
        obf_out, _ = self.run(directory, "obf-run", [obf_exe], capture=True)
        require(obf_out == plain_out,
                f"compile-commands oracle mismatch: expected {plain_out!r}, got {obf_out!r}")

    def shim_and_compile_link(self, directory):
        shim_dir = directory / "shim dir"
        src_dir = directory / "src"
        src_dir.mkdir(parents=True)
        canary = "LYRA_SHIM_SECRET_CANARY_7E3D9A1B"
        helper_c = src_dir / "helper.c"
        main_c = src_dir / "main.c"
        broken_c = src_dir / "no_main.c"
        helper_c.write_text(
            '#include <stdint.h>\n'
            '#include <string.h>\n'
            f'static const char kShimCanary[] = "{canary}";\n'
            '__attribute__((noinline))\n'
            'uint32_t shim_mix(uint32_t x) {\n'
            '    uint32_t h = x ^ 0x51a7c3d9u;\n'
            '    for (int i = 0; i < 6; ++i) {\n'
            '        h = ((h << 5) | (h >> 27)) ^ (0x9e3779b9u + (uint32_t)i);\n'
            '    }\n'
            '    return h;\n'
            '}\n'
            '__attribute__((noinline))\n'
            'int shim_check(const char *p) {\n'
            '    return strcmp(p, kShimCanary) == 0 ? 1 : 0;\n'
            '}\n',
            encoding="utf-8",
        )
        main_c.write_text(
            '#include <stdint.h>\n'
            '#include <stdio.h>\n'
            'uint32_t shim_mix(uint32_t x);\n'
            'int shim_check(const char *p);\n'
            'int main(int argc, char **argv) {\n'
            '    (void)argv;\n'
            '    static const uint8_t enc[] = {'
            + ', '.join(str(b ^ 0x55) for b in canary.encode('ascii'))
            + '};\n'
            '    volatile uint8_t mask = (uint8_t)(0x55 + (argc - 1));\n'
            '    char buf[40];\n'
            '    for (size_t i = 0; i < sizeof(enc); ++i) buf[i] = (char)(enc[i] ^ mask);\n'
            '    buf[sizeof(enc)] = \'\\0\';\n'
            '    int ok = shim_check(buf);\n'
            '    buf[0] = \'Z\';\n'
            '    int bad = shim_check(buf);\n'
            '    printf("%u:%d:%d\\n", shim_mix(42u), ok, bad);\n'
            '    return 0;\n'
            '}\n',
            encoding="utf-8",
        )
        broken_c.write_text("int missing_entry_symbol(int x) { return x + 1; }\n", encoding="utf-8")

        stdout, _ = self.run(
            directory,
            "generate-shims",
            [
                self.runner.lyra,
                "shim",
                "--output-dir",
                shim_dir,
                "--preset",
                "balanced-vm",
                "--seed",
                "42",
                "--compile-and-link",
                "--json",
            ],
            capture=True,
        )
        report = json.loads(stdout.decode("utf-8"))
        require(report["compile_and_link"] is True and report["seed"] == 42,
                f"unexpected shim report: {report}")
        cc_shim = Path(report["shims"]["cl" if self.msvc else "cc"])
        require(cc_shim.is_file() and Path(report["profile"]).is_file(),
                f"missing generated shim or profile: {report}")

        # 1. Plain reference binary.
        plain_exe = directory / ("plain" + EXE)
        if self.msvc:
            common = ["/O2", "/MD"]
            self.run(directory, "plain-build", [self.driver, *common, helper_c, main_c, f"/Fe:{plain_exe}"])
        else:
            common = (list(self.runner.clang_toolchain.flags)
                      if self.runner.clang_toolchain is not None
                      else (["--target=" + self.compiler_target] if self.compiler_target else []))
            if self.sdk:
                common = [*common, "-isysroot", self.sdk]
            common = [*common, "-O2"]
            self.run(directory, "plain-build", [self.driver, *common, helper_c, main_c, "-o", plain_exe])
        plain_out, _ = self.run(directory, "plain-run", [plain_exe], capture=True)
        require(canary.encode("ascii") in plain_exe.read_bytes(),
                "plain shim reference must embed raw canary string")

        # 2. Separate compile (-c) + link-only workflow via generated shim (Make/Ninja style).
        obj_ext = ".obj" if self.msvc else ".o"
        h_obj = directory / ("helper" + obj_ext)
        m_obj = directory / ("main" + obj_ext)
        sep_exe = directory / ("separate" + EXE)
        if self.msvc:
            self.run(directory, "shim-c-helper", [cc_shim, *common, "/c", helper_c, f"/Fo:{h_obj}"])
            self.run(directory, "shim-c-main", [cc_shim, *common, "/c", main_c, f"/Fo:{m_obj}"])
            self.run(directory, "shim-link", [cc_shim, *common, h_obj, m_obj, f"/Fe:{sep_exe}"])
        else:
            self.run(directory, "shim-c-helper", [cc_shim, *common, "-c", helper_c, "-o", h_obj])
            self.run(directory, "shim-c-main", [cc_shim, *common, "-c", main_c, "-o", m_obj])
            self.run(directory, "shim-link", [cc_shim, *common, h_obj, m_obj, "-o", sep_exe])
        sep_out, _ = self.run(directory, "shim-sep-run", [sep_exe], capture=True)
        require(sep_out == plain_out, f"shim separate compile/link mismatch: {sep_out!r} != {plain_out!r}")
        require(canary.encode("ascii") not in h_obj.read_bytes(),
                "shim separate compile leaked plaintext canary in helper object")
        require(canary.encode("ascii") not in sep_exe.read_bytes(),
                "shim separate compile+link leaked plaintext canary in final binary")

        # 3. Single-command 2-TU compile+link workflow via generated shim (./configure / CLI style).
        cl_exe = directory / ("compile_and_link" + EXE)
        if self.msvc:
            self.run(directory, "shim-cl-build", [cc_shim, *common, helper_c, main_c, f"/Fe:{cl_exe}"])
        else:
            self.run(directory, "shim-cl-build", [cc_shim, *common, helper_c, main_c, "-o", cl_exe])
        cl_out, _ = self.run(directory, "shim-cl-run", [cl_exe], capture=True)
        require(cl_out == plain_out, f"shim compile+link mismatch: {cl_out!r} != {plain_out!r}")
        require(canary.encode("ascii") not in cl_exe.read_bytes(),
                "shim compile+link leaked plaintext canary in helper binary")

        # 4. Link failure must preserve existing output file untouched.
        sentinel = b"existing binary must survive compile+link failure\x00\xff\n"
        fail_exe = directory / ("fail_preserve" + EXE)
        fail_exe.write_bytes(sentinel)
        fail_out_flag = [f"/Fe:{fail_exe}"] if self.msvc else ["-o", fail_exe]
        self.run(
            directory,
            "shim-cl-link-fail",
            [cc_shim, *common, broken_c, *fail_out_flag],
            expected_codes=(1, 2),
        )
        require(fail_exe.read_bytes() == sentinel,
                "compile+link failure overwrote existing output file")


def run_suite(runner, *, full=True):
    # Import here so ci_smoke can call this module without a circular module import.
    from ci_smoke import NATIVE_FLAGS, NATIVE_ADVANCED_FLAGS, FLAGS, ADVANCED_FLAGS
    suite = ClangSuite(runner)
    old_coverage = runner.env.get("LYRA_COVERAGE")
    runner.env["LYRA_COVERAGE"] = "1"
    old_error_mode = None
    if os.name == "nt":
        import ctypes
        set_error_mode = ctypes.WinDLL("kernel32", use_last_error=True).SetErrorMode
        set_error_mode.argtypes = [ctypes.c_uint]
        set_error_mode.restype = ctypes.c_uint
        # Fail with the real exit status instead of waiting on invisible loader/WER dialogs.
        old_error_mode = set_error_mode(0x0001 | 0x0002 | 0x8000)
    try:
        if not runner.case("clang/preflight", suite.preflight):
            return
        if not runner.case("clang/plain", lambda directory: suite.project(directory, [], 0, launcher=False)):
            return
        tasks = []
        weights = []

        def add_case(name, fn, weight=10):
            tasks.append(lambda r, n=name, f=fn: r.case(n, lambda directory, s=suite.for_runner(r): f(s, directory)))
            weights.append(weight)

        add_case("clang/no-pass", lambda s, d: s.project(d, [], 0), weight=15)
        add_case("clang/selected/seed-42", lambda s, d: s.project(d, SELECTED, 42, incremental=True), weight=30)
        for profile, flags in (("native-composed", NATIVE_FLAGS),
                               ("native-advanced", NATIVE_ADVANCED_FLAGS),
                               ("all-eleven", FLAGS), ("all-eleven-advanced", ADVANCED_FLAGS),
                               ("gep-offset", ["--gep-offset"]),
                               ("all-twelve-gep", [*FLAGS, "--gep-offset"]),
                               ("all-twelve-gep-advanced", [*ADVANCED_FLAGS, "--gep-offset"]),
                               ("indirect-global", ["--indirect-global"]),
                               ("global-gep", ["--indirect-global", "--gep-offset"]),
                               ("all-thirteen-global", [*FLAGS, "--indirect-global", "--gep-offset"]),
                               ("all-thirteen-global-advanced", [*ADVANCED_FLAGS, "--indirect-global", "--gep-offset"]),
                               ("array-encode", ["--array-encode"]),
                               ("all-fourteen-array", [*FLAGS, "--indirect-global", "--gep-offset", "--array-encode"]),
                               ("all-fourteen-array-advanced", [*ADVANCED_FLAGS, "--indirect-global", "--gep-offset", "--array-encode"]),
                               ("vm-super", ["--virtualize", "--vm-superinstructions"]),
                               ("all-fourteen-array-super", [*FLAGS, "--indirect-global", "--gep-offset", "--array-encode", "--vm-superinstructions"]),
                               ("all-fourteen-array-advanced-super", [*ADVANCED_FLAGS, "--indirect-global", "--gep-offset", "--array-encode", "--vm-superinstructions"])):
            weight = 25 if "all-fourteen" in profile or "all-thirteen" in profile else 18
            for seed in ((0, 1, 42) if full else (0,)):
                add_case(f"clang/{profile}/seed-{seed}",
                         lambda s, d, flags=flags, seed=seed: s.project(d, flags, seed),
                         weight=weight)
        add_case("clang/driver-contract", lambda s, d: s.manual(d), weight=30)
        add_case("clang/constructor-modes", lambda s, d: s.constructor_modes(d), weight=15)
        add_case("clang/mapped-import", lambda s, d: s.imports(d), weight=25)
        add_case("clang/compile-commands", lambda s, d: s.compile_commands(d), weight=20)
        add_case("clang/shim-and-compile-link", lambda s, d: s.shim_and_compile_link(d), weight=20)
        runner.run_tasks(tasks, priority=lambda idx: weights[idx])
    finally:
        if old_error_mode is not None:
            set_error_mode(old_error_mode)
        if old_coverage is None:
            runner.env.pop("LYRA_COVERAGE", None)
        else:
            runner.env["LYRA_COVERAGE"] = old_coverage


def main():
    from ci_smoke import Runner
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--llvm-bin", type=Path)
    parser.add_argument("--lyra", type=Path, default=ROOT / "target/debug" / ("lyra" + EXE))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--smoke", action="store_true", help="use only seed 0 for the composed profile")
    parser.add_argument("--jobs", type=int, default=1, help="maximum concurrent Clang smoke cases")
    clang_toolchain.add_arguments(parser)
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    toolchain = clang_toolchain.configuration(parser, args, "clang")
    output = args.output.resolve()
    if not args.output.is_absolute() or output.exists() or output.is_relative_to(FIXTURE):
        parser.error("--output must be a new absolute directory outside the fixture")
    configured = args.llvm_bin or os.environ.get("LYRA_LLVM_BIN")
    if not configured and os.environ.get("LLVM_SYS_231_PREFIX"):
        configured = Path(os.environ["LLVM_SYS_231_PREFIX"]) / "bin"
    if not configured:
        parser.error("set LYRA_LLVM_BIN or pass --llvm-bin for the prepared LLVM 23.1.6 SDK")
    output.mkdir(parents=True)
    runner = Runner(output, Path(configured).resolve(), args.lyra.resolve(),
                    clang_toolchain=toolchain, jobs=args.jobs)
    try:
        run_suite(runner, full=not args.smoke)
    finally:
        runner.save_report()
    return int(any(result["status"] == "failed" for result in runner.report["results"]))


if __name__ == "__main__":
    sys.exit(main())
