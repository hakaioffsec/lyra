#!/usr/bin/env python3
# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Explicit two-phase CMake/Ninja named modules, not automatic module scanning."""

import json
import os
from pathlib import Path
import re
import shutil
import sys
import time

from pch_cmake_smoke import function_body, require, snapshot

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/modules_cmake_project"
EXE = ".exe" if os.name == "nt" else ""
PROFILES = {"plain": None, "no-passes": [],
            "constant-advanced": ["--mba-advanced", "--constant-blind"]}
MODULES = (("base", "base", "base.cppm"),
           ("sample:part", "sample-part", "part.cppm"),
           ("sample", "sample", "sample.cppm"))
WITNESSES = ("module_base_witness", "module_part_witness", "module_sample_witness",
             "module_main_witness", "module_peer_witness")
EXPECTED = {
    7: (b"Modules cmake: revision=7 identity=ok caught=12 cleanup=2 ctor=107/1,108/1 "
        b"tls=10,15,12/2/1 witness=350 template=15 partition=16 abi=11,2.5,4294967305 rtti=ok\n"),
    19: (b"Modules cmake: revision=19 identity=ok caught=24 cleanup=2 ctor=119/1,120/1 "
         b"tls=22,27,24/2/1 witness=410 template=27 partition=28 abi=23,2.5,4294967305 rtti=ok\n"),
}


class ModuleCMakeSuite:
    def __init__(self, runner):
        self.runner = runner
        self.cxx = runner.llvm_bin / ("clang++" + EXE)
        self.no_pass_code = {}

    def run(self, directory, label, argv, **kwargs):
        return self.runner.run(directory, label, argv, timeout=120, **kwargs)

    def preflight(self, directory):
        require(hasattr(self.runner, "target"), "run Runner.preflight before the CMake module suite")
        for tool in (self.cxx, self.runner.lyra,
                     self.runner.llvm_bin / ("llvm-objdump" + EXE)):
            require(tool.is_file(), f"missing prepared native tool: {tool}")
        for tool in ("cmake", "ninja"):
            require(shutil.which(tool, path=self.runner.env.get("PATH")), f"missing {tool}")
            self.run(directory, tool + "-version", [tool, "--version"])
        version, _ = self.run(directory, "clang-version", [self.cxx, "--version"], capture=True)
        require(re.search(rb"clang version 23\.1\.6(?:\s|$)", version), "use prepared Clang 23.1.6")
        self.toolchain = self.runner.import_toolchain(directory)
        self.runner.report["modules_cmake"].update(native_target=self.runner.target,
                                                   compiler=str(self.cxx), toolchain=self.toolchain)

    def configure(self, directory, source, build, flags):
        # Both the ordinary CMake consumer rules and the explicit PCM rules use
        # these exact target, SDK, exception and thread flags.
        common = [*self.toolchain, "-fexceptions", "-fcxx-exceptions"]
        if os.name != "nt":
            common += ["-pthread"]
        native_flags = " ".join('"' + str(arg).replace("\\", "/").replace('"', '\\"') + '"'
                                for arg in common)
        command = ["cmake", "-G", "Ninja", "-S", source, "-B", build,
                   "-DCMAKE_BUILD_TYPE=Debug", "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
                   "-DCMAKE_CXX_COMPILER=" + self.cxx.as_posix(),
                   "-DCMAKE_CXX_COMPILER_TARGET=" + self.runner.target,
                   "-DCMAKE_CXX_FLAGS=" + native_flags,
                   "-DCMAKE_CXX_FLAGS_DEBUG=-O1 -g",
                   "-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreadedDLL"]
        if os.name == "nt" and self.runner.target.endswith("-msvc"):
            # Match the PCH suite: GNU-style Clang must use the real MSVC linker.
            command += ["-DCMAKE_EXE_LINKER_FLAGS=-fuse-ld=link"]
        if sys.platform == "darwin":
            sdk_index = self.toolchain.index("-isysroot")
            command += ["-DCMAKE_OSX_SYSROOT=" + self.toolchain[sdk_index + 1],
                        "-DCMAKE_OSX_ARCHITECTURES=" +
                        ("arm64" if self.runner.target.startswith("aarch64-") else "x86_64")]
        if flags is not None:
            launcher = [self.runner.lyra.as_posix(), "cc", *flags,
                        "--seed", "0", "--keep-temps", "--"]
            command += ["-DCMAKE_CXX_COMPILER_LAUNCHER=" + ";".join(launcher)]
        self.run(directory, "configure", command)

    def build(self, directory, build, label):
        jobs = self.runner.env.get("CMAKE_BUILD_PARALLEL_LEVEL") or "2"
        self.run(directory, label, ["cmake", "--build", build, "--parallel", jobs, "--verbose"])

    def artifacts(self, build):
        cache = build / "module cache"
        pcms = [cache / (stem + ".pcm") for _, stem, _ in MODULES]
        require(set(build.rglob("*.pcm")) == set(pcms), "expected exactly three named interface PCMs")
        objects = []
        for stem in ("base", "sample-part", "sample"):
            matches = [path for path in (cache / (stem + ".o"), cache / (stem + ".obj"))
                       if path.is_file()]
            require(len(matches) == 1, f"missing unique explicit PCM object for {stem}")
            objects.extend(matches)
        for source in ("main.cpp", "peer.cpp"):
            matches = list(build.rglob(source + ".o")) + list(build.rglob(source + ".obj"))
            require(len(matches) == 1, f"missing unique consumer object for {source}")
            objects.extend(matches)
        executable = build / "bin" / ("modules_oracle" + EXE)
        require(all(path.is_file() and path.stat().st_size for path in [*pcms, *objects, executable]),
                "missing native module artifacts")
        return pcms, objects, executable

    def plans(self, directory, build, pcms, objects):
        commands = json.loads((build / "compile_commands.json").read_text(encoding="utf-8"))
        require(len(commands) == 2 and {Path(row["file"]).name for row in commands} ==
                {"main.cpp", "peer.cpp"}, "expected two ordinary CMake consumer compile rules")
        require(all(all("-fmodule-file=" + name + "=" in row["command"] and pcm.name in row["command"]
                        for (name, _, _), pcm in zip(MODULES, pcms)) for row in commands),
                "both consumers must have all three explicit named PCM bindings")
        output, _ = self.run(directory, "ninja-commands", ["ninja", "-C", build, "-t", "commands"],
                             capture=True)
        lines = output.decode("utf-8").splitlines()
        producers = [line for line in lines if "--precompile" in line]
        pcm_objects = [line for line in lines if "-x pcm" in line]
        require(len(producers) == 3 and len(pcm_objects) == 3,
                "Ninja must run three separate PCM producers and three PCM object compiles")
        require(all("--target=" + self.runner.target in line and "-std=c++20" in line and
                    "-O1" in line and "-g" in line for line in [*producers, *pcm_objects]),
                "custom commands lost target, C++20, optimization or debug settings")
        if sys.platform == "darwin":
            sdk = self.toolchain[self.toolchain.index("-isysroot") + 1]
            require(all("-isysroot" in line and sdk in line for line in [*producers, *pcm_objects]),
                    "custom module commands lost the selected SDK")
        if self.runner.target.endswith("-msvc"):
            require(all("-D_DLL" in line and "-D_MT" in line and "--dependent-lib=msvcrt" in line
                        for line in [*producers, *pcm_objects]), "custom commands lost the DLL CRT")
            require(any("-fuse-ld=link" in line for line in lines), "missing real MSVC linker selection")
        dependencies = [(pcms[1], [pcms[0]]), (pcms[2], pcms[:2])]
        dependencies += [(obj, pcms[:index + 1]) for index, obj in enumerate(objects[:3])]
        dependencies += [(obj, pcms) for obj in objects[3:]]
        for index, (artifact, inputs) in enumerate(dependencies):
            output, _ = self.run(directory, f"ninja-query-{index}",
                                 ["ninja", "-C", build, "-t", "query", artifact.relative_to(build)],
                                 capture=True)
            text = output.decode("utf-8").replace("\\", "/")
            require(all(str(path.relative_to(build)).replace("\\", "/") in text for path in inputs),
                    f"Ninja lost a direct named-module dependency for {artifact.name}")
        return {"consumers": commands, "pcm_producers": producers, "pcm_objects": pcm_objects}

    def cache_identity(self, directory, pcms, label):
        records = []
        bindings = []
        for (name, _, _), pcm in zip(MODULES, pcms):
            output, _ = self.run(directory, f"{label}-cache-{len(records)}",
                                 [self.cxx, "-cc1", "-x", "pcm", "-module-file-info", pcm, *bindings], capture=True)
            text = output.decode("utf-8")
            kind = "Partition Interface" if ":" in name else "Interface Unit"
            require("Module format: raw" in text and
                    f"{kind} '{name}' is the Primary Module at index #" in text,
                    f"wrong serialized cache kind/name for {name}")
            records.append({"name": name, "kind": kind, "path": str(pcm)})
            bindings.append(f"-fmodule-file={name}={pcm}")
        return records

    def execute(self, directory, executable, revision, label):
        stdout, stderr = self.run(directory, label, [executable], capture=True)
        require(stdout.replace(b"\r\n", b"\n") == EXPECTED[revision] and not stderr,
                f"module native semantics mismatch: {stdout!r} / {stderr!r}")
        return stdout.decode().replace("\r\n", "\n")

    def native_code(self, directory, objects, label):
        code = {}
        for index, (obj, name) in enumerate(zip(objects, WITNESSES)):
            symbol = ("_" if sys.platform == "darwin" else "") + name
            output, _ = self.run(directory, f"{label}-disassembly-{index}",
                                 [self.runner.llvm_bin / ("llvm-objdump" + EXE),
                                  "--disassemble-symbols=" + symbol, "--no-show-raw-insn", obj],
                                 capture=True)
            text = output.decode("utf-8", errors="replace")
            instructions = re.findall(r"^\s*[0-9a-fA-F]+:\s+(.+)$", text, re.MULTILINE)
            require(symbol in text and instructions, f"missing executed object witness {name}")
            code[name] = instructions
        return code

    def evidence(self, directory, label, paths, flags):
        records = []
        for stream in ("stdout", "stderr"):
            for line in (directory / f"{label}.{stream}.log").read_text(encoding="utf-8").splitlines():
                if line.startswith("LYRA_COVERAGE "):
                    records.append(json.loads(line.removeprefix("LYRA_COVERAGE ")))
        if flags is None:
            require(not paths and not records, "plain compiler control unexpectedly ran Lyra passes")
            return {"coverage": [], "object_witnesses": []}
        require(len(paths) == 5, "only five object jobs may retain IR; PCM producers must not run passes")
        expected_passes = {flag.removeprefix("--") for flag in flags}
        require({row["pass"] for row in records} == expected_passes,
                "module object coverage differs from the selected composition")
        for name in expected_passes:
            rows = [row for row in records if row["pass"] == name]
            require(len(rows) == 5 and all(row["transformed"] > 0 and
                    row["considered"] == row["transformed"] + row["skipped"] for row in rows),
                    f"each object must report positive, consistent {name} coverage")
        found = []
        for path in sorted(paths):
            original = path.with_name("original.ll").read_text(encoding="utf-8")
            transformed = path.read_text(encoding="utf-8")
            require("!DICompileUnit" in original and "!DICompileUnit" in transformed,
                    "object IR lost requested debug information")
            for name in WITNESSES:
                before = function_body(original, name)
                if before is None:
                    continue
                after = function_body(transformed, name)
                require(after is not None and "!dbg" in after, f"object lost executed debug witness {name}")
                normalize = lambda body: re.sub(r"!\d+", "!N", body).strip()
                if flags:
                    require(normalize(before) != normalize(after) and "!lyra.constant_blind" in after,
                            f"executed module object witness {name} did not transform")
                else:
                    require(normalize(before) == normalize(after), f"no-pass control changed {name}")
                found.append(name)
        require(sorted(found) == sorted(WITNESSES), "inspect every module and consumer object witness once")
        return {"coverage": records, "object_witnesses": found,
                "retained_object_ir": [str(path) for path in sorted(paths)]}

    def inspect(self, directory, build, pcms, objects, executable, revision, label, ir, profile, flags):
        evidence = self.evidence(directory, label + "-build", ir, flags)
        evidence["caches"] = self.cache_identity(directory, pcms, label)
        evidence["stdout"] = self.execute(directory, executable, revision, label + "-runtime")
        code = self.native_code(directory, objects, label)
        if profile == "no-passes":
            self.no_pass_code[revision] = code
        elif flags:
            require(all(code[name] != self.no_pass_code[revision][name] for name in WITNESSES),
                    "executed object witnesses have unchanged delivered machine code")
        evidence["machine_code"] = code
        return evidence

    def clean_build(self, directory, build, paths, expected, label):
        log = (build / ".ninja_log").read_bytes()
        ir = set(build.rglob("transformed.ll"))
        self.build(directory, build, label)
        text = (directory / (label + ".stdout.log")).read_text(encoding="utf-8")
        require("no work to do" in text and snapshot(paths) == expected and
                (build / ".ninja_log").read_bytes() == log and set(build.rglob("transformed.ll")) == ir,
                "unchanged inputs rebuilt named caches, objects or executable")

    def project(self, directory, profile, flags):
        source = directory / "project with spaces"
        build = directory / "build with spaces"
        shutil.copytree(FIXTURE, source)
        self.configure(directory, source, build, flags)
        self.build(directory, build, "initial-build")
        pcms, objects, executable = self.artifacts(build)
        commands = self.plans(directory, build, pcms, objects)
        paths = [*pcms, *objects, executable]
        before = snapshot(paths)
        initial_ir = set(build.rglob("transformed.ll"))
        initial = self.inspect(directory, build, pcms, objects, executable, 7, "initial",
                               initial_ir, profile, flags)
        self.clean_build(directory, build, paths, before, "no-change-build")
        self.execute(directory, executable, 7, "no-change-runtime")

        # Cross a coarse filesystem timestamp tick without future-dating inputs.
        time.sleep(1.1)
        interface = source / "base.cppm"
        text = interface.read_text(encoding="utf-8")
        require(text.count("module_revision = 7;") == 1, "missing exported revision input")
        interface.write_text(text.replace("module_revision = 7;", "module_revision = 19;"), encoding="utf-8")
        self.build(directory, build, "rebuilt-build")
        after = snapshot(paths)
        require(all(after[path]["mtime_ns"] > row["mtime_ns"] and
                    after[path]["sha256"] != row["sha256"] for path, row in before.items()),
                "export edit must rebuild and change all dependent PCMs, objects and the executable")
        rebuilt_ir = set(build.rglob("transformed.ll")) - initial_ir
        rebuilt = self.inspect(directory, build, pcms, objects, executable, 19, "rebuilt",
                               rebuilt_ir, profile, flags)
        self.clean_build(directory, build, paths, after, "rebuilt-no-change-build")
        self.execute(directory, executable, 19, "rebuilt-no-change-runtime")
        evidence = {"profile": profile, "flags": flags, "seed": 0, "compiler_commands": commands,
                    "initial": initial, "rebuilt": rebuilt, "before": before, "after": after,
                    "unchanged_inputs_rebuilt": False, "rebuilt_graph_clean": True,
                    "object_machine_code_changed": bool(flags)}
        (directory / "evidence.json").write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
        self.runner.report["modules_cmake"]["cases"].append(evidence)


def run_suite(runner):
    suite = ModuleCMakeSuite(runner)
    previous = runner.env.copy()
    runner.env["LYRA_COVERAGE"] = "1"
    runner.report["modules_cmake"] = {"profiles": PROFILES, "cases": [],
                                      "graph": "explicit two-phase named modules"}
    try:
        if not runner.case("modules-cmake/preflight", suite.preflight):
            return
        for profile, flags in PROFILES.items():
            if not runner.case("modules-cmake/" + profile,
                               lambda directory, profile=profile, flags=flags:
                               suite.project(directory, profile, flags)):
                return
    finally:
        runner.env = previous
        runner.save_report()
