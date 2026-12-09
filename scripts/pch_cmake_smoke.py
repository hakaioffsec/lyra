#!/usr/bin/env python3
# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Real CMake/Ninja PCH consumption, native semantics and incremental oracles."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/pch_cmake_project"
EXE = ".exe" if os.name == "nt" else ""
PROFILES = {"plain": None, "no-passes": [],
            "constant-advanced": ["--mba-advanced", "--constant-blind"]}
WITNESSES = ("pch_main_witness", "pch_peer_witness")
EXPECTED = {
    7: (b"PCH cmake: revision=7 identity=ok caught=12 cleanup=2 ctor=107/1 "
        b"tls=10,15,12/2/1 witness=182 template=15\n"),
    19: (b"PCH cmake: revision=19 identity=ok caught=24 cleanup=2 ctor=119/1 "
         b"tls=22,27,24/2/1 witness=206 template=27\n"),
}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def function_body(text, name):
    match = re.search(r"^define\b[^\n]*@" + re.escape(name) +
                      r"\([^\n]*\n(.*?)^}", text, re.MULTILINE | re.DOTALL)
    return match.group(1) if match else None


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def snapshot(paths):
    return {str(path): {"mtime_ns": path.stat().st_mtime_ns,
                        "sha256": digest(path)}
            for path in paths}


class PchCMakeSuite:
    def __init__(self, runner):
        self.runner = runner
        self.cxx = runner.llvm_bin / ("clang++" + EXE)
        self.no_pass_code = {}

    def run(self, directory, label, argv, **kwargs):
        return self.runner.run(directory, label, argv, timeout=120, **kwargs)

    def preflight(self, directory):
        require(hasattr(self.runner, "target"), "run Runner.preflight before the CMake PCH suite")
        for tool in (self.cxx, self.runner.lyra,
                     self.runner.llvm_bin / ("llvm-objdump" + EXE)):
            require(tool.is_file(), f"missing prepared native tool: {tool}")
        for tool in ("cmake", "ninja"):
            require(shutil.which(tool, path=self.runner.env.get("PATH")), f"missing {tool}")
            self.run(directory, tool + "-version", [tool, "--version"])
        version, _ = self.run(directory, "clang-version", [self.cxx, "--version"], capture=True)
        require(re.search(rb"clang version 23\.1\.6(?:\s|$)", version), "use prepared Clang 23.1.6")
        self.toolchain = self.runner.import_toolchain(directory)
        self.runner.report["pch_cmake"].update(native_target=self.runner.target,
                                               compiler=str(self.cxx), toolchain=self.toolchain)

    def configure(self, directory, source, build, flags):
        # Double quoting is accepted by both CMake's Unix and Windows flag parsers.
        # Keep target/SDK flags on every compile and link, not only the PCH job.
        native_flags = " ".join('"' + str(arg).replace("\\", "/").replace('"', '\\"') + '"'
                                for arg in self.toolchain)
        command = ["cmake", "-G", "Ninja", "-S", source, "-B", build,
                   "-DCMAKE_BUILD_TYPE=Debug", "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
                   "-DCMAKE_CXX_COMPILER=" + self.cxx.as_posix(),
                   "-DCMAKE_CXX_COMPILER_TARGET=" + self.runner.target,
                   "-DCMAKE_CXX_FLAGS=" + native_flags,
                   "-DCMAKE_CXX_FLAGS_DEBUG=-O1 -g",
                   "-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreadedDLL"]
        if os.name == "nt" and self.runner.target.endswith("-msvc"):
            # GNU-style Clang makes older CMake select lld-link by default.
            # The supported MSVC environment supplies the real Microsoft linker.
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
        pchs = list(build.rglob("*.pch")) + list(build.rglob("*.gch"))
        require(len(pchs) == 1, "CMake must produce one real shared PCH")
        objects = []
        for source in ("main.cpp", "effects.cpp"):
            matches = list(build.rglob(source + ".o")) + list(build.rglob(source + ".obj"))
            require(len(matches) == 1, f"missing unique consumer object for {source}")
            objects.extend(matches)
        executable = build / "bin" / ("pch_oracle" + EXE)
        require(executable.is_file() and pchs[0].stat().st_size > 0, "missing native PCH artifacts")
        return pchs[0], objects, executable

    def plans(self, directory, build, pch, objects):
        commands = json.loads((build / "compile_commands.json").read_text(encoding="utf-8"))
        producers = [row for row in commands if "c++-header" in row["command"]]
        consumers = [row for row in commands if Path(row["file"]).name in ("main.cpp", "effects.cpp")]
        require(len(commands) == 3 and len(producers) == 1 and len(consumers) == 2,
                "compile database must contain one PCH creation and two ordinary object jobs")
        require(all("-include-pch" in row["command"] and pch.name in row["command"]
                    for row in consumers), "both sources must explicitly consume the real CMake PCH")
        self.run(directory, "ninja-dependencies", ["ninja", "-C", build, "-t", "deps"])
        deps = (directory / "ninja-dependencies.stdout.log").read_text(encoding="utf-8")
        require("include with spaces/pch.hpp" in deps.replace("\\", "/"),
                "Ninja's dependency database lost the user PCH header")
        for index, obj in enumerate(objects):
            label = f"consumer-dependencies-{index}"
            self.run(directory, label, ["ninja", "-C", build, "-t", "query", obj.relative_to(build)])
            query = (directory / (label + ".stdout.log")).read_text(encoding="utf-8")
            require(pch.name in query, f"consumer {obj.name} lost its PCH build dependency")
        return commands

    def execute(self, directory, executable, revision, label):
        stdout, stderr = self.run(directory, label, [executable], capture=True)
        require(stdout.replace(b"\r\n", b"\n") == EXPECTED[revision] and not stderr,
                f"PCH native semantics mismatch: {stdout!r} / {stderr!r}")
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
            require(symbol in text and instructions, f"missing executed source witness {name}")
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
            return {"coverage": [], "source_witnesses": []}
        require(len(paths) == 2, "only two PCH consumer jobs may retain transformed IR, never the PCH producer")
        expected_passes = {flag.removeprefix("--") for flag in flags}
        require({row["pass"] for row in records} == expected_passes,
                "PCH consumer coverage differs from the selected bounded composition")
        for name in expected_passes:
            rows = [row for row in records if row["pass"] == name]
            require(len(rows) == 2 and all(row["transformed"] > 0 and
                    row["considered"] == row["transformed"] + row["skipped"] for row in rows),
                    f"each consumer must report positive, consistent {name} coverage")
        found = []
        for path in sorted(paths):
            original = path.with_name("original.ll").read_text(encoding="utf-8")
            transformed = path.read_text(encoding="utf-8")
            for name in WITNESSES:
                before = function_body(original, name)
                if before is None:
                    continue
                after = function_body(transformed, name)
                require(after is not None, f"PCH consumer lost executed witness {name}")
                normalize = lambda body: re.sub(r"!\d+", "!N", body).strip()
                if flags:
                    require(normalize(before) != normalize(after) and "!lyra.constant_blind" in after,
                            f"eligible PCH consumer source witness {name} did not transform")
                else:
                    require(normalize(before) == normalize(after), f"no-pass control changed {name}")
                found.append(name)
        require(sorted(found) == sorted(WITNESSES), "both source-defined witnesses must be inspected")
        return {"coverage": records, "source_witnesses": found,
                "retained_consumer_ir": [str(path) for path in sorted(paths)]}

    def project(self, directory, profile, flags):
        source = directory / "project with spaces"
        build = directory / "build with spaces"
        shutil.copytree(FIXTURE, source)
        self.configure(directory, source, build, flags)
        self.build(directory, build, "initial-build")
        pch, objects, executable = self.artifacts(build)
        commands = self.plans(directory, build, pch, objects)
        paths = [pch, *objects, executable]
        before = snapshot(paths)
        initial_ir = set(build.rglob("transformed.ll"))
        initial = self.evidence(directory, "initial-build", initial_ir, flags)
        initial["stdout"] = self.execute(directory, executable, 7, "initial-runtime")
        code = self.native_code(directory, objects, "initial")
        if profile == "no-passes":
            self.no_pass_code[7] = code
        elif flags:
            require(all(code[name] != self.no_pass_code[7][name] for name in WITNESSES),
                    "selected source witnesses have unchanged delivered machine code")

        ninja_log = (build / ".ninja_log").read_bytes()
        self.build(directory, build, "no-change-build")
        require(snapshot(paths) == before and (build / ".ninja_log").read_bytes() == ninja_log and
                set(build.rglob("transformed.ll")) == initial_ir,
                "unchanged inputs rebuilt the PCH, consumers or executable")
        self.execute(directory, executable, 7, "no-change-runtime")

        # Cross a coarse filesystem timestamp tick without future-dating an input.
        time.sleep(1.1)
        header = source / "include with spaces/pch.hpp"
        text = header.read_text(encoding="utf-8")
        require(text.count("pch_revision = 7;") == 1, "missing substantive revision input")
        header.write_text(text.replace("pch_revision = 7;", "pch_revision = 19;"), encoding="utf-8")
        self.build(directory, build, "header-rebuild")
        after = snapshot(paths)
        require(all(after[path]["mtime_ns"] > row["mtime_ns"] and
                    after[path]["sha256"] != row["sha256"] for path, row in before.items()),
                "header edit must rebuild and change the PCH, both consumers and executable")
        require((build / ".ninja_log").read_bytes() != ninja_log, "header rebuild executed no Ninja jobs")
        rebuilt_ir = set(build.rglob("transformed.ll")) - initial_ir
        rebuilt = self.evidence(directory, "header-rebuild", rebuilt_ir, flags)
        rebuilt["stdout"] = self.execute(directory, executable, 19, "rebuilt-runtime")
        code = self.native_code(directory, objects, "rebuilt")
        if profile == "no-passes":
            self.no_pass_code[19] = code
        elif flags:
            require(all(code[name] != self.no_pass_code[19][name] for name in WITNESSES),
                    "rebuilt selected witnesses have unchanged delivered machine code")
        # A rebuild must publish usable dependencies, not only consume the old ones.
        rebuilt_log = (build / ".ninja_log").read_bytes()
        self.build(directory, build, "rebuilt-no-change-build")
        require(snapshot(paths) == after and (build / ".ninja_log").read_bytes() == rebuilt_log,
                "header rebuild left the dependency graph dirty")
        evidence = {"profile": profile, "flags": flags, "seed": 0, "compiler_commands": commands,
                    "initial": initial, "rebuilt": rebuilt, "before": before, "after": after,
                    "unchanged_inputs_rebuilt": False, "rebuilt_graph_clean": True,
                    "source_machine_code_changed": bool(flags)}
        (directory / "evidence.json").write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
        self.runner.report["pch_cmake"]["cases"].append(evidence)


def run_suite(runner):
    suite = PchCMakeSuite(runner)
    previous = runner.env.copy()
    runner.env["LYRA_COVERAGE"] = "1"
    runner.report["pch_cmake"] = {"profiles": PROFILES, "cases": []}
    try:
        if not runner.case("pch-cmake/preflight", suite.preflight):
            return
        for profile, flags in PROFILES.items():
            if not runner.case("pch-cmake/" + profile,
                               lambda directory, profile=profile, flags=flags:
                               suite.project(directory, profile, flags)):
                return
    finally:
        runner.env = previous
        runner.save_report()
