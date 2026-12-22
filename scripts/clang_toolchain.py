# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Explicit native LLVM-MinGW configuration for C/C++ qualification only."""

import hashlib
import os
from pathlib import Path
import platform
import re

ROOT = Path(__file__).resolve().parents[1]
TARGETS = (
    "x86_64-pc-windows-gnu",
    "x86_64-pc-windows-gnullvm",
    "aarch64-pc-windows-gnullvm",
)


def add_arguments(parser):
    parser.add_argument("--clang-target", choices=TARGETS,
                        help="native Windows GNU C/C++ qualification target; not a Rust target override")
    parser.add_argument("--mingw-prefix", type=Path,
                        help="absolute matching LLVM-MinGW 23.1.6 MSVCRT or UCRT SDK prefix")


def configuration(parser, args, suite):
    if args.clang_target is None and args.mingw_prefix is None:
        return None
    if args.clang_target is None or args.mingw_prefix is None:
        parser.error("--clang-target and --mingw-prefix must be supplied together")
    if suite not in ("clang", "pch", "wide-strings", "string-lazy", "flatten-keyed", "indirect-global-extended", "shuffle-layout", "vm-bit-intrinsics", "vm-scalar-intrinsics", "vm-handler-diversify", "nonlinear-mba", "function-merge", "outline-regions", "block-duplicate", "gep-dynamic"):
        parser.error("--clang-target supports only --suite clang, pch, wide-strings, string-lazy, flatten-keyed, indirect-global-extended, shuffle-layout, vm-bit-intrinsics, vm-scalar-intrinsics, vm-handler-diversify, nonlinear-mba, function-merge, outline-regions, block-duplicate, or gep-dynamic")
    if not args.mingw_prefix.is_absolute():
        parser.error("--mingw-prefix must be absolute")
    if not args.mingw_prefix.is_dir():
        parser.error("--mingw-prefix must be an existing directory")
    machine = platform.machine().lower()
    if args.clang_target.startswith("aarch64-"):
        if os.name != "nt" or machine not in ("arm64", "aarch64"):
            parser.error("--clang-target aarch64-pc-windows-gnullvm requires native ARM64 Windows execution")
    else:
        if os.name != "nt" or machine not in ("amd64", "x86_64"):
            parser.error("--clang-target requires native x86-64 Windows execution")
    toolchain = MinGW(args.clang_target, args.mingw_prefix.resolve())
    for path in toolchain.inputs:
        if not path.is_file():
            parser.error(f"missing LLVM-MinGW input: {path}")
    return toolchain


def crt_imports(imports, target):
    selected = [name for name in imports if name.lower() in ("msvcrt.dll", "ucrtbase.dll")
                or name.lower().startswith("api-ms-win-crt-")]
    if not selected or any((name.lower() == "msvcrt.dll") != (target == TARGETS[0])
                           for name in selected):
        raise RuntimeError(f"wrong or missing CRT imports for {target}: {selected}")
    return selected


class MinGW:
    def __init__(self, target, prefix):
        self.target, self.prefix = target, prefix
        self.is_arm64 = target.startswith("aarch64-")
        self.llvm_target = "aarch64-pc-windows-gnu" if self.is_arm64 else "x86_64-pc-windows-gnu"
        self.expected_machine = (
            "IMAGE_FILE_MACHINE_ARM64" if self.is_arm64 else "IMAGE_FILE_MACHINE_AMD64"
        )
        triplet_dir = "aarch64-w64-mingw32" if self.is_arm64 else "x86_64-w64-mingw32"
        self.inputs = [prefix / name for name in (
            "bin/clang.exe", "bin/ld.lld.exe", "bin/mingw32-common.cfg",
            "include/windows.h", "include/c++/v1/__config",
            "lib/clang/23/include/stddef.h", f"{triplet_dir}/lib/libc++.a")]
        self.flags = ["--target=" + self.llvm_target,
                      "--config=" + (prefix / "bin/mingw32-common.cfg").as_posix(),
                      "--sysroot=" + prefix.as_posix(),
                      "-cxx-isystem", (prefix / "include/c++/v1").as_posix(),
                      "-idirafter", (prefix / "include").as_posix(),
                      "-resource-dir=" + (prefix / "lib/clang/23").as_posix(),
                      "-B" + (prefix / f"{triplet_dir}/lib").as_posix(),
                      "-L" + (prefix / f"{triplet_dir}/lib").as_posix(),
                      "-fuse-ld=" + (prefix / "bin/ld.lld.exe").as_posix()]

    def preflight(self, runner, directory):
        # Keep target label and actual LLVM spelling separate; this runs no Rust workload.
        runner.report["versions"]["target"] = self.llvm_target
        runner.target = self.llvm_target
        evidence = runner.report["clang_toolchain"] = {
            "requested_target": self.target, "llvm_target": self.llvm_target,
            "scope": "native C/C++ only; no Rust target qualification",
            "prefix": str(self.prefix), "flags": self.flags, "versions": {}, "sha256": {}}
        binaries = [runner.lyra, runner.lyra.with_name("lyra_wrapper.exe"),
                    runner.lyra.with_name("lyra_linker.exe")]
        for binary in binaries:
            if not binary.is_file():
                raise RuntimeError(f"missing native Lyra binary: {binary}")
        compiler = runner.llvm_bin / "clang.exe"
        reader = runner.llvm_bin / "llvm-readobj.exe"
        for name, tool in (("prepared-clang", compiler),
                           ("mingw-clang", self.prefix / "bin/clang.exe"),
                           ("mingw-lld", self.prefix / "bin/ld.lld.exe")):
            out, err = runner.run(directory, name + "-version", [tool, "--version"],
                                  timeout=30, capture=True)
            text = (out + err).decode("utf-8", errors="replace")
            if not re.search(r"(?:clang version|LLD) 23\.1\.6(?:\s|$)", text):
                raise RuntimeError(f"{tool} is not LLVM 23.1.6")
            evidence["versions"][name] = text
        for path in (*self.inputs, compiler, reader, *binaries):
            with path.open("rb") as stream:
                evidence["sha256"][str(path)] = hashlib.file_digest(stream, "sha256").hexdigest()
        executable = directory / "crt-oracle.exe"
        runner.run(directory, "crt-compile", [compiler, *self.flags, "-O2", "-Werror",
                   ROOT / "tests/clang_toolchain.c", "-o", executable], timeout=120)
        out, err = runner.run(directory, "crt-runtime", [executable, "9", "-2", "17"],
                              timeout=30, capture=True)
        if out.replace(b"\r\n", b"\n") != b"-2,9,17\n" or err:
            raise RuntimeError("LLVM-MinGW CRT parsing/sorting/formatting oracle failed")
        out, err = runner.run(directory, "crt-invalid-input", [executable, "9x", "-2", "17"],
                              expected_codes=(2,), timeout=30, capture=True)
        if out or err:
            raise RuntimeError("invalid CRT input produced unexpected output")
        out, _ = runner.run(directory, "crt-imports", [reader, "--file-headers", "--coff-imports", executable],
                             timeout=30, capture=True)
        text = out.decode("utf-8")
        if f"Machine: {self.expected_machine}" not in text:
            raise RuntimeError(
                f"CRT oracle is not a {self.expected_machine} PE executable"
            )
        evidence["crt_imports"] = crt_imports(re.findall(r"^\s+Name: (.+)$", text, re.M), self.target)
