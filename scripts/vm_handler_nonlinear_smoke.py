# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Native qualification for nonlinear polynomial MBA VM handlers (--vm-handler-nonlinear)."""

import hashlib
import json
import os
import subprocess

from ci_smoke import EXE, ROOT, coverage_passes, require


def _disasm_body(runner, directory, label, obj):
    stdout, _ = runner.run(
        directory, label + "-disasm",
        [runner.llvm_bin / ("llvm-objdump" + EXE), "--disassemble", obj],
        cwd=directory, timeout=30, capture=True,
    )
    text = stdout.decode("utf-8", errors="replace")
    return "\n".join(line for line in text.splitlines() if "file format" not in line).strip()


def _clang_flags(runner):
    if os.name == "nt":
        return (runner.llvm_bin / "clang-cl.exe", ["/nologo", "/O2", "/c"])
    return (runner.llvm_bin / "clang", ["-O2", "-std=c11", "-c"])


def _compile_unit(runner, directory, label, lyra_flags, src, obj, *, use_lyra=True, coverage=False):
    compiler, base_flags = _clang_flags(runner)
    out_flag = [f"/Fo{obj}"] if os.name == "nt" else ["-o", obj]
    cmd = [compiler, *base_flags, src, *out_flag]
    if use_lyra:
        cmd = [runner.lyra, "cc", *lyra_flags, "--", *cmd]
    prev = runner.env.get("LYRA_COVERAGE")
    if coverage:
        runner.env["LYRA_COVERAGE"] = "1"
    try:
        stdout, stderr = runner.run(directory, label, cmd, cwd=directory, timeout=120, capture=True)
    finally:
        if coverage:
            if prev is None:
                runner.env.pop("LYRA_COVERAGE", None)
            else:
                runner.env["LYRA_COVERAGE"] = prev
    if not coverage:
        return []
    text = (stdout + b"\n" + stderr).decode("utf-8", errors="replace")
    return [json.loads(line.removeprefix("LYRA_COVERAGE "))
            for line in text.splitlines() if line.startswith("LYRA_COVERAGE ")]


def _link_and_run(runner, directory, label, unit_obj, driver_obj):
    exe = directory / ("vm_handler_nonlinear" + EXE)
    if os.name == "nt":
        compiler = runner.llvm_bin / "clang-cl.exe"
        runner.run(directory, label + "-link",
                   [compiler, "/nologo", unit_obj, driver_obj, f"/Fe{exe}"],
                   cwd=directory, timeout=120)
    else:
        compiler = runner.llvm_bin / "clang"
        runner.run(directory, label + "-link",
                   [compiler, unit_obj, driver_obj, "-o", exe],
                   cwd=directory, timeout=120)
    stdout, stderr = runner.run(directory, label + "-run", [exe], cwd=directory,
                                timeout=30, capture=True)
    require(stderr == b"", f"{label}: unexpected stderr: {stderr!r}")
    return stdout.replace(b"\r\n", b"\n")


def run_suite(runner):
    src = ROOT / "tests/vm_keyed_bytecode.c"
    driver_src = ROOT / "tests/vm_keyed_bytecode_driver.c"
    driver_obj_holder = {}
    baseline_stdout = None
    linear_disasm = None
    cli_seed42_body = None
    seed_hashes = {}

    def prepare_driver(directory):
        driver_obj = directory / "driver.o"
        _compile_unit(runner, directory, "driver", [], driver_src, driver_obj, use_lyra=False)
        driver_obj_holder["path"] = driver_obj

    if not runner.case("vm-handler-nonlinear/prepare-driver", prepare_driver):
        return

    def run_plain(directory):
        nonlocal baseline_stdout
        obj = directory / "plain.o"
        _compile_unit(runner, directory, "plain", [], src, obj, use_lyra=False)
        baseline_stdout = _link_and_run(runner, directory, "plain", obj, driver_obj_holder["path"])
        require(baseline_stdout.startswith(b"vm_keyed_ok "),
                f"unexpected baseline: {baseline_stdout!r}")

    if not runner.case("vm-handler-nonlinear/plain", run_plain):
        return

    def run_reject_without_diversify(directory):
        ir_in = directory / "in.ll"
        ir_out = directory / "out.ll"
        ir_in.write_text("define i32 @f(i32 noundef %x) { ret i32 %x }\n", encoding="utf-8")
        proc = subprocess.run(
            [str(runner.lyra), "ir", "--input", str(ir_in), "--output", str(ir_out),
             "--virtualize", "--vm-handler-nonlinear"],
            cwd=directory, env=runner.env, capture_output=True, text=True, timeout=30,
        )
        require(proc.returncode != 0, "expected --vm-handler-nonlinear without --vm-handler-diversify to fail")
        require("--vm-handler-nonlinear requires --vm-handler-diversify" in proc.stderr,
                f"unexpected error message: {proc.stderr!r}")
        require(not ir_out.exists(), "failed CLI validation must not create output file")

    runner.case("vm-handler-nonlinear/reject-without-diversify", run_reject_without_diversify)

    def run_linear_control(directory):
        nonlocal linear_disasm
        obj = directory / "linear.o"
        flags = ["--virtualize", "--vm-handler-diversify", "--seed", "42"]
        records = _compile_unit(runner, directory, "linear", flags, src, obj, coverage=True)
        row = [r for r in records if r["pass"] == "virtualize"][0]
        require(row["transformed"] == 2 and row["diversified_handlers"] > 0
                and row["nonlinear_diversified_handlers"] == 0,
                f"unexpected linear control coverage: {row}")
        linear_disasm = _disasm_body(runner, directory, "linear", obj)
        actual = _link_and_run(runner, directory, "linear", obj, driver_obj_holder["path"])
        require(actual == baseline_stdout, f"linear control mismatch: {actual!r} != {baseline_stdout!r}")

    runner.case("vm-handler-nonlinear/linear-control", run_linear_control)

    for seed in (0, 1, 42):
        def run_seed(directory, seed=seed):
            nonlocal cli_seed42_body
            obj = directory / f"nl_seed_{seed}.o"
            flags = ["--virtualize", "--vm-handler-diversify", "--vm-handler-nonlinear",
                     "--seed", str(seed)]
            records = _compile_unit(runner, directory, f"nl-seed-{seed}", flags, src, obj, coverage=True)
            seen = {row["pass"] for row in records}
            require(seen == coverage_passes(["--virtualize", "--vm-handler-diversify", "--vm-handler-nonlinear"]),
                    f"unexpected coverage passes: {seen}")
            row = [r for r in records if r["pass"] == "virtualize"][0]
            require(row["transformed"] == 2
                    and row["diversified_handlers"] > 0
                    and row["nonlinear_diversified_handlers"] >= row["diversified_handlers"],
                    f"unexpected vm-handler-nonlinear coverage: {row}")
            body = _disasm_body(runner, directory, f"nl-seed-{seed}", obj)
            require(body != linear_disasm, f"seed {seed} nonlinear disassembly matched linear control")
            seed_hashes[seed] = hashlib.sha256(body.encode("utf-8")).hexdigest()
            if seed == 42:
                cli_seed42_body = body
            actual = _link_and_run(runner, directory, f"nl-seed-{seed}", obj, driver_obj_holder["path"])
            require(actual == baseline_stdout, f"seed {seed} mismatch: {actual!r} != {baseline_stdout!r}")

        runner.case(f"vm-handler-nonlinear/seed-{seed}", run_seed)

    def check_diversity(directory):
        require(len(set(seed_hashes.values())) == 3,
                f"expected distinct disassembly hashes across seeds 0/1/42, got {seed_hashes}")

    runner.case("vm-handler-nonlinear/seed-diversity", check_diversity)

    def run_profile_equivalence(directory):
        profile = directory / "profile.json"
        profile.write_text(json.dumps({
            "version": 1,
            "seed": 42,
            "passes": ["virtualize", "vm-handler-diversify", "vm-handler-nonlinear"],
        }, indent=2) + "\n", encoding="utf-8")
        obj = directory / "profile.o"
        _compile_unit(runner, directory, "profile", ["--profile", str(profile)], src, obj)
        profile_body = _disasm_body(runner, directory, "profile", obj)
        require(cli_seed42_body is not None and profile_body == cli_seed42_body,
                "profile and CLI --vm-handler-nonlinear outputs differed for seed 42")

    runner.case("vm-handler-nonlinear/profile-equivalence", run_profile_equivalence)

    def run_composed(directory):
        obj = directory / "composed.o"
        flags = [
            "--virtualize", "--vm-superinstructions", "--vm-handler-diversify",
            "--vm-handler-nonlinear", "--vm-keyed-bytecode", "--seed", "42",
        ]
        records = _compile_unit(runner, directory, "composed", flags, src, obj, coverage=True)
        row = [r for r in records if r["pass"] == "virtualize"][0]
        require(row["transformed"] == 2
                and row["nonlinear_diversified_handlers"] > 0
                and row["keyed_bytecode_words"] == row["bytecode_records"] * 16,
                f"composed vm-handler-nonlinear coverage failed: {row}")
        actual = _link_and_run(runner, directory, "composed", obj, driver_obj_holder["path"])
        require(actual == baseline_stdout, f"composed mismatch: {actual!r} != {baseline_stdout!r}")

    runner.case("vm-handler-nonlinear/composed-super-keyed", run_composed)
