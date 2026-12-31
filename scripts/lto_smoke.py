#!/usr/bin/env python3
# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Full-LTO native archives and shared-library oracles; no ThinLTO claims."""

import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys

from build_llvm import arguments as split_arguments, planned_linker_path, validate_lto_plan
from function_policy_smoke import functions, require
from pch_smoke import coverage, response_text, semantic_bodies, snapshot, unchanged

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/lto_native"
EXE = ".exe" if os.name == "nt" else ""
EXPECTED = b"full LTO: values, identity, ABI, unwind, startup, TLS and reached effects passed\n"
SENTINEL = b"existing full-LTO output must survive\x00\xff\n"


def bitcode(path):
    with path.open("rb") as stream:
        return stream.read(4) in (b"BC\xc0\xde", b"\xde\xc0\x17\x0b")


class LtoSuite:
    def __init__(self, runner, *, export_dynamic=False):
        self.runner = runner
        self.export_dynamic = export_dynamic

    def run(self, directory, label, argv, timeout=120, **kwargs):
        return self.runner.run(directory, label, argv, cwd=directory, timeout=timeout, **kwargs)

    def preflight(self, directory):
        if not hasattr(self.runner, "target"):
            self.runner.preflight(directory)
        receipt_path = self.runner.llvm_bin.parent / ".lyra-llvm-sdk.json"
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        require(receipt.get("complete") is True and receipt.get("lto", {}).get("schema") == 1,
                "full-LTO qualification requires a prepared --with-lld SDK")
        require(receipt["lto"].get("llvm_linkage") == "static" and
                "full_lto_native" in receipt["lto"].get("regressions", []),
                "SDK lacks its static-backend native LTO prerequisite")
        shutil.copy2(receipt_path, directory / "sdk-receipt.json")
        target = self.runner.target
        require(not self.export_dynamic or "apple" in target,
                "--lto-export-dynamic is a Mach-O executable-link qualification option")
        self.msvc = target.endswith("windows-msvc")
        self.flavor = "coff" if self.msvc else "macho" if "apple" in target else "elf"
        self.linker = self.runner.llvm_bin.parent / receipt["lto"]["flavors"][self.flavor]
        require(self.linker.is_file(), "prepared LLD flavor is missing")
        self.driver = self.runner.llvm_bin / ("clang++" + EXE)
        self.c_driver = self.runner.llvm_bin / ("clang" + EXE)
        self.toolchain = self.runner.import_toolchain(directory)
        self.common = [*self.toolchain, "-O2", "-g",
                       *([] if os.name == "nt" else ["-fPIC", "-pthread"])]
        self.link_flags = [*self.toolchain, "-O2", "-flto=full", "-fuse-ld=lld",
                           *([] if self.msvc else ["--ld-path=" + str(self.linker)]),
                           *([] if os.name == "nt" else ["-pthread"])]
        self.runner.report["full_lto"] = {
            "target": target, "linker": str(self.linker), "flavor": self.flavor,
            "explicit_export_dynamic": self.export_dynamic,
            "coverage": "pre-link source changes; native disassembly is retained separately",
            "cases": [],
        }

    def prefix(self, flags, seed, *, link=False):
        if flags is None:
            return []
        return [self.runner.lyra, "cc", *flags, "--seed", str(seed), "--keep-temps",
                *(["--full-lto-link"] if link else []), "--"]

    def decode(self, directory, label, path):
        output = directory / (label + ".ll")
        self.run(directory, label, [self.runner.llvm_bin / ("opt" + EXE),
                 "--non-global-value-max-name-size=-1", "-passes=verify", "-S", path, "-o", output])
        return output.read_text(encoding="utf-8")

    def compile(self, directory, source, flags, seed, *, definitions=(), pch=None):
        directory.mkdir()
        output = directory / "unit.o"
        depfile = directory / "unit dependencies.d"
        target = "requested full LTO object.o"
        c_source = source.suffix == ".c"
        command = [self.c_driver if c_source else self.driver, *self.common,
                   "-std=c11" if c_source else "-std=c++17", "-flto=full", *definitions,
                   *(["-include-pch", pch] if pch else []), "-c", source, "-o", output,
                   "-MMD", "-MF", depfile, "-MQ", target]
        self.run(directory, "compile", [*self.prefix(flags, seed), *command])
        require(bitcode(output), "full-LTO compilation emitted an eager native object")
        deps = depfile.read_text(encoding="utf-8")
        require(deps.startswith(target.replace(" ", "\\ ") + ":") and
                source.name.replace(" ", "\\ ") in deps and ".lyra-" not in deps,
                "full-LTO compilation changed the requested dependency target/source")
        text = self.decode(directory, "serialized-module", output)
        require("!DICompileUnit(" in text and "!llvm.dbg.cu" in text,
                "full-LTO bitcode lost requested debug metadata")
        rows = coverage(directory, "compile") if flags is not None else []
        if flags and "--include-function" in flags and source.name == "library.cpp":
            originals = list(directory.rglob("original.ll"))
            require(len(originals) == 1, "missing original selected-library IR")
            before = semantic_bodies(originals[0].read_text(encoding="utf-8"))
            after = semantic_bodies(text)
            require(before["lto_selected"] != after["lto_selected"],
                    "executed selected library function did not transform")
            require(before["lto_control"] == after["lto_control"],
                    "excluded library function was changed")
            require(any(row["pass"] == "constant-blind" and row["transformed"] > 0 for row in rows),
                    "selected library lacked positive constant-blinding coverage")
        return output, rows

    def link(self, directory, label, inputs, output, flags, seed, *, shared=False, provider=None):
        options = list(self.link_flags)
        if self.export_dynamic and not shared:
            options.append("-Wl,-export_dynamic")
        if shared:
            options.append("-dynamiclib" if sys.platform == "darwin" else "-shared")
            if sys.platform == "darwin":
                options.append("-Wl,-install_name,@rpath/" + output.name)
            elif os.name == "nt":
                options.append(("-Wl,/IMPLIB:" if self.msvc else "-Wl,--out-implib,") +
                               str(output.with_suffix(".lib")))
            else:
                options.append("-Wl,-soname," + output.name)
        if os.name != "nt":
            options.append("-Wl,-rpath," + ("@loader_path" if sys.platform == "darwin" else "$ORIGIN"))
        libraries = [provider.with_suffix(".lib") if os.name == "nt" else provider] if provider else []
        command = [self.driver, *options, *inputs, *libraries, "-o", output]
        self.run(directory, label + "-plan", [*command, "-###"])
        plan = (directory / (label + "-plan.stderr.log")).read_text(encoding="utf-8")
        validate_lto_plan(plan, self.linker)
        self.run(directory, label, [*self.prefix(flags, seed, link=True), *command])
        self.run(directory, label + "-native", [self.runner.llvm_bin / ("llvm-objdump" + EXE),
                 "--disassemble", output])
        if os.name == "nt":
            self.run(directory, label + "-imports", [self.runner.llvm_bin / ("llvm-readobj" + EXE),
                     "--coff-imports", output])
        else:
            self.run(directory, label + "-symbols", [self.runner.llvm_bin / ("llvm-nm" + EXE), output])

    def positive(self, directory, kind, name, flags, seed, *, pch=False,
                 consumer_name="consumer.cpp", import_excluded=False, case_bucket=None):
        source = directory / "source with spaces 'and quote"
        shutil.copytree(FIXTURE, source)
        protected = snapshot(source.iterdir())
        header = None
        if pch:
            header = directory / "ordinary compiler header.pch"
            self.run(directory, "pch", [self.driver, *self.common, "-std=c++17", "-flto=full", "-x", "c++-header",
                     "-c", source / "fixture.hpp", "-o", header])
            protected |= snapshot([header])
        library, library_rows = self.compile(directory / "library", source / "library.cpp", flags, seed,
                                             definitions=["-DLTO_SHARED_BUILD"] if kind == "shared" else [])
        consumer, consumer_rows = self.compile(directory / "consumer", source / consumer_name, flags, seed,
                                               definitions=["-DLTO_SHARED_USE"] if kind == "shared" else [],
                                               pch=header)
        artifact = directory / ("full LTO oracle" + EXE)
        if kind == "archive":
            ordinary = directory / "ordinary native.o"
            self.run(directory, "ordinary", [self.c_driver, *self.toolchain, "-O2", "-fno-lto",
                     "-c", source / "ordinary.c", "-o", ordinary])
            require(not bitcode(ordinary), "the unselected ordinary object unexpectedly became bitcode")
            archive = directory / "selected library.a"
            self.run(directory, "archive", [self.runner.llvm_bin / ("llvm-ar" + EXE), "rcs", archive, library])
            self.link(directory, "link", [consumer, ordinary, archive], artifact, flags, seed)
        else:
            provider = directory / self.runner.import_shared_name("lto_provider")
            self.link(directory, "provider", [library], provider, flags, seed, shared=True)
            self.link(directory, "link", [consumer], artifact, flags, seed, provider=provider)
        out, err = self.run(directory, "runtime", [artifact], capture=True)
        expected = (b"full LTO imports: ordinary C calls passed\n"
                    if consumer_name == "import_consumer.c" else EXPECTED)
        require(out.replace(b"\r\n", b"\n") == expected and err == b"",
                f"full-LTO {kind}/{name} changed the independent runtime oracle: {out!r} {err!r}")
        rows = library_rows + consumer_rows
        if flags:
            require(any(row["transformed"] > 0 for row in rows), "requested full-LTO profile transformed no sites")
            if "--preset" in flags:
                preset_name = flags[flags.index("--preset") + 1]
                by_pass = {}
                for row in rows:
                    by_pass[row["pass"]] = by_pass.get(row["pass"], 0) + int(row.get("transformed", 0))
                require(by_pass.get("constant-blind", 0) > 0,
                        f"full-LTO {kind}/{name}: missing positive constant-blind coverage: {by_pass}")
                if preset_name in ("balanced-vm", "vm-hardened"):
                    require(by_pass.get("virtualize", 0) > 0,
                            f"full-LTO {kind}/{name}: missing positive virtualize coverage: {by_pass}")
        else:
            require(all(row["transformed"] == 0 for row in rows), "plain/no-pass full LTO claimed transformations")
        exclusion_reason = None
        if flags and "--import-obfuscate" in flags:
            imports = [row for row in consumer_rows if row["pass"] == "import-obfuscate"]
            require(len(imports) == 1, "missing whole-import coverage record")
            record = imports[0]
            if import_excluded:
                originals = list((directory / "consumer").rglob("original.ll"))
                require(len(originals) == 1, "missing original C++ exclusion evidence")
                before = functions(originals[0].read_text(encoding="utf-8"))
                after = functions((directory / "consumer/serialized-module.ll").read_text(encoding="utf-8"))
                require("main" in before and re.search(
                    r"^\s*(?:%[^=\n]+\s*=\s*)?(?:landingpad|catchpad|cleanuppad)\b",
                    before["main"][1], re.M), "C++ exclusion fixture lost its EH ancestor")
                typed_before = {name for name, (header, _) in before.items() if "!type " in header}
                typed_after = {name for name, (header, _) in after.items() if "!type " in header}
                require(typed_before == typed_after, "function type metadata was stripped to gain eligibility")
                # Module-level type metadata is rejected before caller-effect analysis.
                exclusion_reason = "unsupported_target" if typed_before else "effect_contract"
                require(record["considered"] == record["skipped"] == 1 and
                        record["eligible"] == record["transformed"] == record["calls_rewritten"] == 0 and
                        record["skip_reasons"] == {exclusion_reason: 1},
                        "the evidenced C++ contract must keep the whole import unchanged")
            else:
                require(record["transformed"] == 1 and record["calls_rewritten"] == 1,
                        "mapped ordinary C full LTO did not rewrite the executed import")
        unchanged(protected, "full-LTO native fixture")
        entry = {
            "kind": kind, "profile": name, "seed": seed, "pch": pch, "coverage": rows,
            "consumer": consumer_name, "import_exclusion_reason": exclusion_reason,
            "artifact": str(artifact.relative_to(self.runner.output)),
        }
        if case_bucket is not None:
            case_bucket.append(entry)
        else:
            self.runner.report["full_lto"]["cases"].append(entry)

    def planning_and_failures(self, directory):
        source = directory / "source with spaces.c"
        source.write_text("int main(void) { volatile int x = 3; return x + 7 == 10 ? 0 : 1; }\n",
                          encoding="utf-8")
        original = snapshot([source])
        for name, options, expect_bitcode, response in (
                ("last-full", ["-flto=thin", "-flto=full"], True, False),
                ("last-disabled", ["-flto=full", "-fno-lto"], False, False),
                ("response-full", ["-flto=full"], True, True)):
            case = directory / name
            case.mkdir()
            output = case / "output with spaces.o"
            args = [*self.toolchain, "-O2", *options, "-c", source, "-o", output]
            if response:
                rsp = case / "compiler flags.rsp"
                rsp.write_text(response_text(args), encoding="utf-8")
                args = ["@" + str(rsp)]
            self.run(case, "compile", [*self.prefix([], 0), self.c_driver, *args])
            require(bitcode(output) == expect_bitcode, "effective LTO option precedence changed output kind")
            artifact = case / ("oracle" + EXE)
            self.link(case, "link", [output], artifact, [], 0)
            out, err = self.run(case, "runtime", [artifact], capture=True)
            require(out == err == b"", "LTO option-precedence oracle emitted unexpected output")
        for name, options in (("thin", ["-flto=full", "-flto=thin"]),
                              ("compile-link-guard", ["-flto=full"])):
            case = directory / name
            case.mkdir()
            output = case / "protected.o"
            output.write_bytes(SENTINEL)
            protected = snapshot([output])
            prefix = [self.runner.lyra, "cc", *( ["--full-lto-link"] if name == "compile-link-guard" else []), "--"]
            self.run(case, "reject", [*prefix, self.c_driver, *self.toolchain, *options,
                     "-c", source, "-o", output], expected_codes=(1,))
            unchanged(original | protected, name)
        for name in ("same-path", "hardlink"):
            output = source if name == "same-path" else directory / "source alias.o"
            if name == "hardlink":
                os.link(source, output)
            self.run(directory, "reject-" + name, [*self.prefix([], 0), self.c_driver,
                     *self.toolchain, "-flto=full", "-c", source, "-o", output], expected_codes=(1,))
            unchanged(original, "full-LTO source alias")
        case = directory / "unqualified-linker"
        case.mkdir()
        system_linker = shutil.which("link.exe") if os.name == "nt" else "/usr/bin/ld"
        require(system_linker and Path(system_linker).is_file(), "missing real unqualified linker for rejection oracle")
        output = case / ("preserved" + EXE)
        output.write_bytes(SENTINEL)
        # MSVC Clang ignores --ld-path, and some SDKs default to LLD.
        # Override even an explicit LLD choice and prove the real planned linker.
        selection = (["-fuse-ld=lld", "-fuse-ld=link"] if self.msvc
                     else ["--ld-path=" + str(system_linker)])
        command = [self.c_driver, *self.toolchain, *selection,
                   directory / "last-full/output with spaces.o", "-o", output]
        _, plan = self.run(case, "unqualified-link-plan", [*command, "-###"], capture=True)
        plan_text = plan.decode("utf-8")
        expected_unqualified = Path(system_linker)
        if self.msvc:
            # On Windows ARM64, vcvarsall puts Hostarm64\arm64\link.exe on PATH
            # while Clang's VS detector can pick Hostx86\arm64\link.exe; accept
            # any real installed MSVC link.exe distinct from the qualified LLD.
            planned_jobs = [split_arguments(line.strip()) for line in plan_text.splitlines()
                            if line.lstrip().startswith('"')]
            if len(planned_jobs) == 1 and planned_jobs[0]:
                candidate = planned_linker_path(planned_jobs[0][0])
                if candidate.is_file() and candidate.name.lower() == "link.exe":
                    expected_unqualified = candidate
        validate_lto_plan(plan_text, expected_unqualified)
        require(expected_unqualified.resolve() != self.linker.resolve(),
                "rejection oracle selected the qualified linker")
        self.run(case, "reject", [*self.prefix([], 0, link=True), *command], expected_codes=(1,))
        require(output.read_bytes() == SENTINEL, "unqualified LTO linker rejection changed existing output")
        unchanged(original, "full-LTO planning and rejection cases")
        if self.msvc:
            case = directory / "last-full"
            plan = (case / "link-plan.stderr.log").read_text(encoding="utf-8")
            jobs = [shlex.split(line.strip()) for line in plan.splitlines()
                    if line.lstrip().startswith('"')]
            require(len(jobs) == 1, "missing authoritative MSVC LTO link job")
            program, *arguments = jobs[0]
            artifact = case / ("direct response oracle" + EXE)
            arguments = [arg for arg in arguments
                         if not arg.lower().startswith(("/out:", "-out:"))]
            arguments.append("/OUT:" + str(artifact))
            inner = case / "inner linker options.rsp"
            outer = case / "outer linker options.rsp"
            inner.write_text(subprocess.list2cmdline(arguments), encoding="utf-16")
            outer.write_text(subprocess.list2cmdline(["@" + str(inner)]), encoding="utf-8")
            self.run(case, "direct-link", [self.runner.lyra, "cc", "--linker", "--full-lto-link",
                     "--", program, "@" + str(outer)])
            out, err = self.run(case, "direct-runtime", [artifact], capture=True)
            require(out == err == b"", "direct MSVC full-LTO response oracle changed output")
            clang_cl = self.runner.llvm_bin / "clang-cl.exe"
            cl_object = case / "clang-cl full LTO.obj"
            self.run(case, "clang-cl-compile", [*self.prefix([], 0), clang_cl, "/nologo", "/O2",
                     "/clang:-flto=full", "/c", source, "/Fo" + str(cl_object)])
            require(bitcode(cl_object), "clang-cl full LTO did not emit bitcode")
            cl_artifact = case / "clang-cl full LTO.exe"
            self.link(case, "clang-cl-link", [cl_object], cl_artifact, [], 0)
            out, err = self.run(case, "clang-cl-runtime", [cl_artifact], capture=True)
            require(out == err == b"", "clang-cl full-LTO oracle changed output")

    def cmake_and_shim_frontends(self, directory):
        # 1. First-class `lyra cmake --full-lto`
        cmake_build = directory / "cmake-build"
        cmake_cmd = [
            self.runner.lyra, "cmake",
            "-S", ROOT / "tests/clang_project",
            "-B", cmake_build,
            "--preset", "balanced-vm",
            "--seed", "42",
            "--full-lto",
        ]
        if self.msvc:
            # tests/clang_project sets WINDOWS_EXPORT_ALL_SYMBOLS on native_shared,
            # whose CMake bindexplib scanner requires native COFF objects rather than bitcode.
            cmake_cmd += ["--target", "consumer_direct", "--target", "consumer_static"]
        extra_cmake = []
        sdkroot = self.runner.env.get("SDKROOT") or os.environ.get("SDKROOT")
        if sys.platform == "darwin" and sdkroot:
            extra_cmake.append("-DCMAKE_OSX_SYSROOT=" + sdkroot)
        if self.msvc:
            extra_cmake.append("-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreadedDLL")
        if extra_cmake:
            cmake_cmd += ["--", *extra_cmake]
        self.run(directory, "cmake-full-lto", cmake_cmd, timeout=240)
        obj_suffix = ".obj" if self.msvc else ".o"
        objs = [p for p in cmake_build.rglob("*" + obj_suffix) if p.is_file()]
        bc_objs = [p for p in objs if bitcode(p)]
        require(len(bc_objs) >= 3,
                f"lyra cmake --full-lto expected >=3 bitcode objects, found {len(bc_objs)}/{len(objs)}")
        kinds = ("direct", "static") if self.msvc else ("direct", "static", "shared")
        outputs = []
        for kind in kinds:
            out, err = self.run(directory, "cmake-runtime-" + kind,
                                [cmake_build / "bin" / ("consumer_" + kind + EXE)], capture=True)
            out = out.replace(b"\r\n", b"\n")
            require(not err and re.fullmatch(rb"clang native: \d+ revision=\d+\n", out),
                    f"lyra cmake --full-lto {kind} oracle failed: out={out!r} err={err!r}")
            outputs.append(out)
        require(len(set(outputs)) == 1, f"lyra cmake --full-lto targets disagreed: {outputs!r}")

        # 2. First-class `lyra shim --full-lto`
        shim_dir = directory / "shim-out"
        env_file = shim_dir / ("env.cmd" if os.name == "nt" else "env.sh")
        meson_file = shim_dir / "meson.ini"
        stdout, _ = self.run(directory, "shim-full-lto", [
            self.runner.lyra, "shim",
            "--output-dir", shim_dir,
            "--preset", "balanced-vm",
            "--seed", "42",
            "--full-lto",
            "--env-file", env_file,
            "--meson-native-file", meson_file,
            "--json",
        ], capture=True)
        meta = json.loads(stdout.decode("utf-8"))
        require(meta.get("full_lto") is True and meta.get("full_lto_link") is False,
                f"unexpected lyra shim --full-lto JSON metadata: {meta}")
        env_text = env_file.read_text(encoding="utf-8")
        meson_text = meson_file.read_text(encoding="utf-8")
        require("[built-in options]" in meson_text and "-flto=full" in meson_text,
                f"lyra shim --full-lto Meson native file missing full-LTO options:\n{meson_text}")
        if self.msvc:
            require("/clang:-flto=full" in env_text and meta["shims"].get("lld_link"),
                    f"Windows lyra shim --full-lto missing MSVC full-LTO env/lld-link: {meta}")
            cl_obj = directory / "shim_ordinary.obj"
            self.run(directory, "shim-cl-compile", [
                Path(meta["shims"]["cl"]), "/nologo", "/O2",
                "/clang:-flto=full", "/c", FIXTURE / "ordinary.c", f"/Fo:{cl_obj}",
            ])
            require(bitcode(cl_obj), "Windows lyra shim --full-lto cl shim did not emit bitcode")
        else:
            require("export CC_LD=" in env_text and "export CXX_LD=" in env_text
                    and meta["shims"].get("cc_ld") and meta["shims"].get("cxx_ld"),
                    f"Unix lyra shim --full-lto missing CC_LD/CXX_LD: {meta}")
            ord_o = directory / "shim_ordinary.o"
            lib_o = directory / "shim_library.o"
            con_o = directory / "shim_consumer.o"
            arc = directory / "libshim_lto.a"
            exe = directory / ("shim_oracle" + EXE)
            self.run(directory, "shim-c", [meta["shims"]["cc"], *self.common, "-std=c11", "-flto=full",
                     "-c", FIXTURE / "ordinary.c", "-o", ord_o])
            self.run(directory, "shim-lib", [meta["shims"]["cxx"], *self.common, "-std=c++17", "-flto=full",
                     "-c", FIXTURE / "library.cpp", "-o", lib_o])
            self.run(directory, "shim-con", [meta["shims"]["cxx"], *self.common, "-std=c++17", "-flto=full",
                     "-c", FIXTURE / "consumer.cpp", "-o", con_o])
            require(bitcode(ord_o) and bitcode(lib_o) and bitcode(con_o),
                    "Unix lyra shim --full-lto compiler shims did not emit bitcode")
            self.run(directory, "shim-ar", [self.runner.llvm_bin / ("llvm-ar" + EXE), "rcs", arc, lib_o])
            self.run(directory, "shim-link", [meta["shims"]["cxx_ld"], *self.link_flags,
                     con_o, ord_o, arc, "-o", exe])
            out, err = self.run(directory, "shim-runtime", [exe], capture=True)
            require(out.replace(b"\r\n", b"\n") == EXPECTED and err == b"",
                    f"Unix lyra shim --full-lto oracle failed: out={out!r} err={err!r}")


def run_suite(runner, *, full=False, export_dynamic=False):
    from ci_smoke import ARRAY_FLAGS, ARRAY_ADVANCED_FLAGS
    suite = LtoSuite(runner, export_dynamic=export_dynamic)
    previous = runner.env.get("LYRA_COVERAGE")
    runner.env["LYRA_COVERAGE"] = "1"
    try:
        if not runner.case("lto/native/preflight", suite.preflight):
            return
        selected = ["--constant-blind", "--include-function", "lto_selected"]
        profiles = {"plain": None, "no-passes": [], "selected-constant": selected,
                    "all-fourteen": ARRAY_FLAGS,
                    "all-fourteen-advanced-super": [*ARRAY_ADVANCED_FLAGS, "--vm-superinstructions"],
                    "preset-balanced": ["--preset", "balanced"],
                    "preset-balanced-vm": ["--preset", "balanced-vm"],
                    "preset-vm-hardened": ["--preset", "vm-hardened"]}
        case_specs = []
        for kind in ("archive", "shared"):
            cases = dict(profiles)
            if kind == "shared":
                cases["c-import-reference"] = None
                cases["c-import-no-passes"] = []
                mappings = ["--import-obfuscate", "--import-map", "lto_selected=lto_anchor"]
                cases["mapped-constant"] = [*mappings, "--constant-blind"]
                cases["mapped-all-fifteen-advanced-super"] = [*mappings, *ARRAY_ADVANCED_FLAGS,
                                                             "--vm-superinstructions"]
            for name, flags in cases.items():
                consumer_name = ("import_consumer.c" if name.startswith(("mapped-", "c-import-"))
                                 else "consumer.cpp")
                if flags is None or not full:
                    case_seeds = (0,)
                elif name.startswith("preset-"):
                    case_seeds = (0, 42)
                else:
                    case_seeds = (0, 1, 42)
                for seed in case_seeds:
                    case_name = f"lto/native/{kind}/{name}/seed-{seed}"
                    bucket = []
                    case_specs.append((
                        20 if kind == "shared" else 15,
                        bucket,
                        lambda r, case_name=case_name, kind=kind, name=name, flags=flags,
                        seed=seed, consumer_name=consumer_name, bucket=bucket:
                        r.case(case_name, lambda directory:
                               suite.positive(directory, kind, name, flags, seed,
                                              consumer_name=consumer_name, case_bucket=bucket)),
                    ))
        # Keep both EH ancestry and any stronger module-level type contract intact.
        # Neither exclusion may be stripped to force positive import coverage.
        excl_bucket = []
        pch_bucket = []
        case_specs.extend([
            (25, excl_bucket, lambda r: r.case("lto/native/mapped-cxx-contract-exclusion", lambda directory:
                suite.positive(directory, "shared", "mapped-cxx-contract-exclusion",
                               [*mappings, "--constant-blind"], 42, import_excluded=True,
                               case_bucket=excl_bucket))),
            (25, pch_bucket, lambda r: r.case("lto/native/pch", lambda directory:
                suite.positive(directory, "archive", "selected-constant", selected, 42, pch=True,
                               case_bucket=pch_bucket))),
            (40, None, lambda r: r.case("lto/native/cmake-and-shim-frontends", suite.cmake_and_shim_frontends)),
            (35, None, lambda r: r.case("lto/native/planning-and-preservation", suite.planning_and_failures)),
        ])
        runner.run_tasks(
            [fn for _, _, fn in case_specs],
            priority=lambda idx: case_specs[idx][0],
        )
        for _, bucket, _ in case_specs:
            if bucket:
                runner.report["full_lto"]["cases"].extend(bucket)
    finally:
        if previous is None:
            runner.env.pop("LYRA_COVERAGE", None)
        else:
            runner.env["LYRA_COVERAGE"] = previous
