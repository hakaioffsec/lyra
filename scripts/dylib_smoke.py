#!/usr/bin/env python3
# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Pinned native Rust-dylib ABI/lifetime oracle, distinct from C-ABI cdylib checks."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/rust_dylib_project"
TOOLCHAIN = tomllib.loads((ROOT / "rust-toolchain.toml").read_text(encoding="utf-8"))["toolchain"]["channel"]
EXE = ".exe" if os.name == "nt" else ""
CRATE = "lyra_rust_dylib"
PROFILES = {
    "no-passes": [],
    "constant-blind": ["--constant-blind"],
    "mba-advanced": ["--mba-advanced"],
    "constant-advanced": ["--mba-advanced", "--constant-blind"],
    "preset-balanced": ["--preset", "balanced"],
    "preset-balanced-vm": ["--preset", "balanced-vm"],
    "preset-vm-hardened": ["--preset", "vm-hardened"],
}
EXPECTED = (b"Rust dylib: loaded=delivered metadata=ok identity=ok ownership-drops=3 "
            b"unwind-drops=2/2 tls=4/3 callbacks=2 witness=66\n")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def function_body(text, name):
    match = re.search(r"^define\b[^\n]*@" + re.escape(name)
                      + r"\([^\n]*\n(.*?)^}", text, re.MULTILINE | re.DOTALL)
    require(match is not None, f"missing exported Rust witness {name}")
    return match[1]


def constant_sites(text):
    return len(re.findall(r"^\s*%[^\n=]+ = xor\b[^\n]*!lyra\.constant_blind !\d+",
                          text, re.MULTILINE))


class DylibSuite:
    def __init__(self, runner):
        self.runner = runner
        self.no_pass_code = {}
        self.host_code = None
        self.reference = None

    def run(self, directory, label, argv, **kwargs):
        return self.runner.run(directory, label, argv, timeout=120, **kwargs)

    def preflight(self, directory):
        env = self.runner.env
        env["RUSTUP_TOOLCHAIN"] = TOOLCHAIN
        # Cargo, both rustc invocations and dynamic std must come from this exact
        # installation, even when the caller has another toolchain on PATH.
        for tool in ("rustc", "cargo"):
            output, _ = self.run(directory, f"resolve-{tool}",
                                 ["rustup", "which", "--toolchain", TOOLCHAIN, tool], capture=True)
            path = Path(output.decode().strip()).resolve()
            require(path.is_file(), f"missing pinned {tool}")
            setattr(self, tool, path)
        env["PATH"] = str(self.rustc.parent) + os.pathsep + env.get("PATH", "")
        env["RUSTC"] = str(self.rustc)
        self.runner.preflight(directory)
        require(re.search(rf"^release: {re.escape(TOOLCHAIN)}$", self.runner.report["versions"]["rustc"], re.MULTILINE),
                f"Rust dylib producer and consumer require exactly Rust {TOOLCHAIN}")
        for version in self.runner.report["versions"]["llvm"].values():
            require(re.search(r"version 23\.1\.6\b", version), "use the prepared LLVM 23.1.6 SDK")
        output, _ = self.run(directory, "target-libdir", [self.rustc, "--print", "target-libdir",
                             "--target", self.runner.target], capture=True)
        self.runtime_lib = Path(output.decode().strip()).resolve()
        suffix = ".dll" if os.name == "nt" else ".dylib" if sys.platform == "darwin" else ".so"
        require(any(self.runtime_lib.glob("*std-*" + suffix)), "pinned dynamic Rust std is missing")
        self.artifact_name = (CRATE + ".dll" if os.name == "nt" else
                              "lib" + CRATE + (".dylib" if sys.platform == "darwin" else ".so"))
        self.flags = ["-Cprefer-dynamic", "-Cpanic=unwind", "-Clto=off", "-Ccodegen-units=1"]
        if os.name == "nt":
            self.flags += ["-Ctarget-feature=-crt-static"]
        env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(self.flags)
        env["CARGO_PROFILE_RELEASE_OPT_LEVEL"] = "2"
        env["CARGO_PROFILE_RELEASE_PANIC"] = "unwind"
        env["CARGO_BUILD_JOBS"] = "1"
        env["LYRA_COVERAGE"] = "1"
        require((self.runner.llvm_bin / ("llvm-objdump" + EXE)).is_file(), "missing LLVM tool llvm-objdump")
        tools = {}
        for binary in (self.runner.lyra, self.runner.lyra.with_name("lyra_wrapper" + EXE),
                       self.runner.lyra.with_name("lyra_linker" + EXE)):
            with binary.open("rb") as stream:
                tools[binary.name] = {"path": str(binary),
                                      "sha256": hashlib.file_digest(stream, "sha256").hexdigest()}
        self.runner.report["rust_dylib"].update(
            native_target=self.runner.target, rustc=str(self.rustc), cargo=str(self.cargo),
            runtime_lib=str(self.runtime_lib), binaries=tools)

    def native_code(self, directory, artifact, *, label="witness-disassembly", name="lyra_dylib_witness"):
        symbol = ("_" if sys.platform == "darwin" else "") + name
        self.run(directory, label, [self.runner.llvm_bin / ("llvm-objdump" + EXE),
                 "--disassemble-symbols=" + symbol, "--no-show-raw-insn", artifact])
        text = (directory / f"{label}.stdout.log").read_text(encoding="utf-8")
        require(symbol in text, f"native artifact lost the executed witness {name}")
        instructions = re.findall(r"^\s*[0-9a-fA-F]+:\s+(.+)$", text, re.MULTILINE)
        require(bool(instructions), "no delivered witness machine instructions were inspected")
        return instructions

    def evidence(self, directory, project, flags):
        paths = list((directory / "tmp").rglob("*.obf.ll"))
        require(len(paths) == 1 and paths[0].name == CRATE + ".obf.ll",
                "exactly the selected target dylib must be transformed, never its host build dependency")
        originals = list((project / "target" / self.runner.target / "release").rglob(CRATE + "*.ll"))
        require(len(originals) == 1, "missing unique original target IR")
        original = originals[0].read_text(encoding="utf-8")
        transformed = paths[0].read_text(encoding="utf-8")
        before = function_body(original, "lyra_dylib_witness")
        after = function_body(transformed, "lyra_dylib_witness")
        normalize = lambda body: re.sub(r"!\d+", "!N", body).strip()
        is_preset = "--preset" in flags
        preset_name = flags[flags.index("--preset") + 1] if is_preset else None
        if not is_preset:
            # Integer-only profiles must leave this unsupported floating body intact;
            # ignore only LLVM's textual metadata numbering, not instructions/flags.
            require(normalize(function_body(original, "lyra_dylib_float")) ==
                    normalize(function_body(transformed, "lyra_dylib_float")),
                    "integer profiles mutated the unsupported floating-point witness")
        records = [json.loads(line.removeprefix("LYRA_COVERAGE ")) for line in
                   (directory / "producer.stdout.log").read_text(encoding="utf-8").splitlines()
                   if line.startswith("LYRA_COVERAGE ")]
        if is_preset:
            seen = {row["pass"]: row for row in records}
            for row in records:
                require(row["considered"] == row["transformed"] + row["skipped"],
                        f"preset pass reported inconsistent coverage: {row}")
            require("constant-blind" in seen and seen["constant-blind"]["transformed"] > 0,
                    f"{preset_name}: missing positive constant-blind coverage: {records}")
            require("opaque-symbols" in seen and seen["opaque-symbols"]["transformed"] > 0,
                    f"{preset_name}: missing positive opaque-symbols coverage: {records}")
            if preset_name in ("balanced-vm", "vm-hardened"):
                require("virtualize" in seen and seen["virtualize"]["transformed"] > 0,
                        f"{preset_name}: missing positive virtualize coverage: {records}")
                require("lyra.vm.opaque_dispatch" in transformed,
                        f"{preset_name}: missing opaque-dispatch VM markers in dylib IR")
            if preset_name in ("balanced", "balanced-vm"):
                require("mba-advanced" in seen and seen["mba-advanced"]["transformed"] > 0,
                        f"{preset_name}: missing positive mba-advanced coverage: {records}")
                require("control-flow-flatten" not in seen,
                        f"{preset_name}: unexpectedly enabled control-flow-flatten: {seen.keys()}")
            sites = constant_sites(transformed)
            witness_sites = constant_sites(after)
            require(normalize(before) != normalize(after),
                    f"{preset_name}: selected executed witness stayed untransformed")
            return {"records": records, "constant_sites": sites, "witness_constant_sites": witness_sites,
                    "transformed_target_modules": len(paths), "transformed_host_modules": 0,
                    "unsupported_float_body_unchanged": None}
        require(len(records) == len(flags) and {row["pass"] for row in records} ==
                {flag[2:] for flag in flags}, "coverage must contain exactly the selected target passes")
        for row in records:
            require(row["transformed"] > 0 and row["considered"] == row["transformed"] + row["skipped"],
                    f"selected pass did not transform code or reported inconsistent coverage: {row}")
        sites = constant_sites(transformed)
        witness_sites = constant_sites(after)
        if "--constant-blind" in flags:
            row = next(row for row in records if row["pass"] == "constant-blind")
            require(row["unit"] == "constant_operands" and row["transformed"] == sites and witness_sites > 0,
                    "constant coverage must equal retained decoder sites and include the executed witness")
        else:
            require(sites == 0, "unselected constant blinding changed the producer")
        if flags:
            require(normalize(before) != normalize(after), "selected executed witness stayed untransformed")
        else:
            require(normalize(before) == normalize(after), "no-pass profile changed witness instructions")
        return {"records": records, "constant_sites": sites, "witness_constant_sites": witness_sites,
                "transformed_target_modules": len(paths), "transformed_host_modules": 0,
                "unsupported_float_body_unchanged": True}

    def project(self, directory, profile, flags, seed):
        project = directory / "project with spaces"
        shutil.copytree(FIXTURE, project, ignore=shutil.ignore_patterns("target", ".git"))
        delivered = directory / "delivered"
        delivered.mkdir()
        artifact = delivered / self.artifact_name
        if flags is None:
            self.run(directory, "producer", [self.cargo, "build", "--locked", "--release", "--lib",
                     "--target", self.runner.target], cwd=project)
            source = project / "target" / self.runner.target / "release" / self.artifact_name
            shutil.copy2(source, artifact)
            if os.name == "nt":
                shutil.copy2(source.with_suffix(".dll.lib"), artifact.with_suffix(".dll.lib"))
            evidence = {"records": [], "transformed_target_modules": 0, "transformed_host_modules": 0}
        else:
            self.run(directory, "producer", [self.runner.lyra, "--project", project, "--output", artifact,
                     "--crate-type", "dylib", "--target", self.runner.target, "--seed", str(seed),
                     "--obfuscate-crate", CRATE, "--obfuscate-crate", "dylib_host_probe",
                     "--keep-temps", *flags], cwd=project)
            evidence = self.evidence(directory, project, flags)
        host_archives = list((project / "target" / "release").rglob("libdylib_host_probe-*.rlib"))
        require(len(host_archives) == 1, "host build dependency must have one independent archive")
        host_code = self.native_code(directory, host_archives[0], label="host-disassembly",
                                     name="lyra_dylib_host_probe")
        if flags is None:
            self.host_code = host_code
        else:
            require(host_code == self.host_code, "selected host build dependency's machine code changed")
        evidence["host_witness_unchanged"] = True
        require(artifact.is_file(), "missing delivered Rust dylib")
        if os.name == "nt":
            require(artifact.with_suffix(".dll.lib").is_file(), "missing delivered MSVC import library")
        require(not list(delivered.glob("*.rlib")), "consumer must not use an rlib substitute")
        code = self.native_code(directory, artifact)
        if profile == "no-passes":
            self.no_pass_code[seed] = code
        elif flags:
            require(seed in self.no_pass_code, "matched no-pass machine-code reference failed")
            require(code != self.no_pass_code[seed], "delivered selected witness machine code is unchanged")
        executable = delivered / ("rust-consumer" + EXE)
        link_flags = []
        if os.name != "nt":
            for path in (delivered, self.runtime_lib):
                link_flags += ["-Clink-arg=-Wl,-rpath," + str(path)]
        self.run(directory, "consumer", [self.rustc, "--edition=2021", "--crate-name", "rust_consumer",
                 project / "consumer.rs", "--target", self.runner.target, "--extern", f"{CRATE}={artifact}",
                 "-Lnative=" + str(delivered), "-Copt-level=2", *self.flags, *link_flags, "-o", executable])
        # Isolate only the consumer's loader environment. Compiler tools may need
        # the caller's authenticated SDK dependency directories.
        key = "PATH" if os.name == "nt" else "DYLD_LIBRARY_PATH" if sys.platform == "darwin" else "LD_LIBRARY_PATH"
        previous = self.runner.env.copy()
        for variable in ("LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH",
                         "DYLD_FALLBACK_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH", "DYLD_FALLBACK_FRAMEWORK_PATH"):
            self.runner.env.pop(variable, None)
        paths = [str(delivered), str(self.runtime_lib)]
        self.runner.env[key] = os.pathsep.join(paths + ([previous.get("PATH", "")] if os.name == "nt" else []))
        (directory / "runtime-search.json").write_text(json.dumps(
            {"variable": key, "explicit_directories": paths, "inherited_path_suffix": os.name == "nt",
             "rpath_directories": paths if os.name != "nt" else []}, indent=2) + "\n", encoding="utf-8")
        try:
            stdout, stderr = self.run(directory, "runtime", [executable, artifact], cwd=delivered, capture=True)
        finally:
            self.runner.env = previous
        if os.name == "nt":
            stdout = stdout.replace(b"\r\n", b"\n")
        require(stdout == EXPECTED and stderr == b"", f"Rust dylib native oracle mismatch: {stdout!r} / {stderr!r}")
        if flags is None:
            self.reference = stdout
        else:
            require(self.reference == stdout, "dylib result differs from the matched plain Rust build")
        evidence.update(profile=profile, seed=seed, flags=flags, native_target=self.runner.target,
                        artifact=str(artifact), loaded_image_verified=True, oracle_stdout=stdout.decode(),
                        witness_machine_code_changed=bool(flags))
        (directory / "coverage.json").write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
        self.runner.report["rust_dylib"]["coverage"].append(evidence)


def run_suite(runner, *, full=True):
    suite = DylibSuite(runner)
    previous = runner.env.copy()
    # Preserve toolchain dependency search paths; never inherit loader injection.
    for key in ("LD_PRELOAD", "DYLD_INSERT_LIBRARIES"):
        runner.env.pop(key, None)
    smoke_names = ("no-passes", "constant-advanced",
                   "preset-balanced", "preset-balanced-vm", "preset-vm-hardened")
    profiles = PROFILES if full else {name: PROFILES[name] for name in smoke_names}
    seeds = (0, 1, 42) if full else (0,)
    runner.report["rust_dylib"] = {"suite": "full" if full else "smoke", "compiler": TOOLCHAIN,
                                  "profiles": {"plain": None, **profiles}, "seeds": list(seeds),
                                  "plain_builds": 1, "coverage": []}
    old_error_mode = None
    if os.name == "nt":
        import ctypes
        set_error_mode = ctypes.WinDLL("kernel32", use_last_error=True).SetErrorMode
        set_error_mode.argtypes = [ctypes.c_uint]
        set_error_mode.restype = ctypes.c_uint
        old_error_mode = set_error_mode(0x0001 | 0x0002 | 0x8000)
    try:
        if not runner.case("rust-dylib/preflight", suite.preflight):
            return
        if not runner.case("rust-dylib/plain", lambda directory: suite.project(directory, "plain", None, 0)):
            return
        for profile, flags in profiles.items():
            for seed in seeds:
                runner.case(f"rust-dylib/{profile}/seed-{seed}",
                            lambda directory, profile=profile, flags=flags, seed=seed:
                            suite.project(directory, profile, flags, seed))
    finally:
        runner.env = previous
        if old_error_mode is not None:
            set_error_mode(old_error_mode)
        runner.save_report()


def main():
    from ci_smoke import Runner
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=("smoke", "full"), default="smoke")
    parser.add_argument("--llvm-bin", type=Path)
    parser.add_argument("--lyra", type=Path, default=ROOT / "target/debug" / ("lyra" + EXE))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    if not args.output.is_absolute() or output.exists() or output.is_relative_to(FIXTURE):
        parser.error("--output must be a new absolute directory outside the fixture")
    configured = args.llvm_bin or os.environ.get("LYRA_LLVM_BIN")
    if not configured and os.environ.get("LLVM_SYS_231_PREFIX"):
        configured = Path(os.environ["LLVM_SYS_231_PREFIX"]) / "bin"
    if not configured:
        parser.error("set LYRA_LLVM_BIN or pass --llvm-bin for the prepared LLVM 23.1.6 SDK")
    output.mkdir(parents=True)
    runner = Runner(output, Path(configured).resolve(), args.lyra.resolve())
    try:
        run_suite(runner, full=args.suite == "full")
    finally:
        runner.save_report()
    return int(any(result["status"] == "failed" for result in runner.report["results"]))


if __name__ == "__main__":
    sys.exit(main())
