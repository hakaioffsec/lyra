# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Native qualification for per-PC keyed VM bytecode and blinded VM constants (--vm-keyed-bytecode)."""

import hashlib
import json
import os
import struct

from ci_smoke import EXE, ROOT, coverage_passes, require

CONST64_CANARIES = (
    struct.pack("<Q", 0x9E3779B97F4A7C15),
    struct.pack("<Q", 0xBF58476D1CE4E5B9),
    struct.pack("<Q", 0x94D049BB133111EB),
    struct.pack("<Q", 0xFEEDFACECAFEBABE),
)
CONST32_CANARIES = (
    struct.pack("<I", 0x85EBCA6B),
    struct.pack("<I", 0xC2B2AE35),
    struct.pack("<I", 0x27D4EB2D),
)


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
    exe = directory / ("vm_keyed" + EXE)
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
    cli_seed42_bytes = None
    seed_hashes = {}

    def prepare_driver(directory):
        driver_obj = directory / "driver.o"
        _compile_unit(runner, directory, "driver", [], driver_src, driver_obj, use_lyra=False)
        driver_obj_holder["path"] = driver_obj

    if not runner.case("vm-keyed-bytecode/prepare-driver", prepare_driver):
        return

    def reject_without_base(directory):
        out = directory / "out.o"
        sentinel = b"untouched-vm-keyed-reject"
        out.write_bytes(sentinel)
        compiler, base_flags = _clang_flags(runner)
        out_flag = [f"/Fo{out}"] if os.name == "nt" else ["-o", out]
        stdout, stderr = runner.run(
            directory, "reject",
            [runner.lyra, "cc", "--vm-keyed-bytecode", "--", compiler, *base_flags, src, *out_flag],
            cwd=directory, timeout=30, capture=True, expected_codes=(1, 2),
        )
        diag = (stdout + stderr).decode("utf-8", errors="replace")
        require("--vm-keyed-bytecode requires --virtualize" in diag,
                f"unexpected diagnostic: {diag!r}")
        require(out.read_bytes() == sentinel, "rejected --vm-keyed-bytecode mutated output")

    runner.case("vm-keyed-bytecode/reject-without-base", reject_without_base)

    def run_plain(directory):
        nonlocal baseline_stdout
        obj = directory / "plain.o"
        _compile_unit(runner, directory, "plain", [], src, obj, use_lyra=False)
        baseline_stdout = _link_and_run(runner, directory, "plain", obj, driver_obj_holder["path"])
        require(baseline_stdout.startswith(b"vm_keyed_ok "), f"unexpected baseline: {baseline_stdout!r}")

    if not runner.case("vm-keyed-bytecode/plain", run_plain):
        return

    def run_legacy_vm(directory):
        obj = directory / "legacy_vm.o"
        flags = ["--virtualize", "--seed", "42"]
        records = _compile_unit(runner, directory, "legacy-vm", flags, src, obj, coverage=True)
        seen = {row["pass"] for row in records}
        require(seen == coverage_passes(["--virtualize"]), f"unexpected coverage passes: {seen}")
        row = [r for r in records if r["pass"] == "virtualize"][0]
        require(row["transformed"] == 2 and row["keyed_bytecode_words"] == 0
                and row["blinded_vm_constants"] == 0,
                f"legacy VM unexpectedly reported keyed bytecode metrics: {row}")
        actual = _link_and_run(runner, directory, "legacy-vm", obj, driver_obj_holder["path"])
        require(actual == baseline_stdout, f"legacy-vm mismatch: {actual!r} != {baseline_stdout!r}")

    runner.case("vm-keyed-bytecode/legacy-vm-control", run_legacy_vm)

    for seed in (0, 1, 42):
        def run_keyed_seed(directory, seed=seed):
            nonlocal cli_seed42_bytes
            obj = directory / f"keyed_seed_{seed}.o"
            flags = ["--virtualize", "--vm-keyed-bytecode", "--seed", str(seed)]
            records = _compile_unit(runner, directory, f"keyed-seed-{seed}", flags, src, obj, coverage=True)
            seen = {row["pass"] for row in records}
            require(seen == coverage_passes(["--virtualize", "--vm-keyed-bytecode"]),
                    f"unexpected coverage passes: {seen}")
            row = [r for r in records if r["pass"] == "virtualize"][0]
            require(row["transformed"] == 2
                    and row["keyed_bytecode_words"] == row["bytecode_records"] * 16
                    and row["blinded_vm_constants"] >= 6,
                    f"unexpected keyed VM coverage: {row}")
            raw = obj.read_bytes()
            for canary in (*CONST64_CANARIES, *CONST32_CANARIES):
                require(canary not in raw,
                        f"seed {seed}: raw constant canary {canary.hex()} survived --vm-keyed-bytecode")
            body = _disasm_body(runner, directory, f"keyed-seed-{seed}", obj)
            seed_hashes[seed] = hashlib.sha256(body.encode("utf-8")).hexdigest()
            if seed == 42:
                cli_seed42_bytes = body
            actual = _link_and_run(runner, directory, f"keyed-seed-{seed}", obj, driver_obj_holder["path"])
            require(actual == baseline_stdout, f"seed {seed} mismatch: {actual!r} != {baseline_stdout!r}")

        runner.case(f"vm-keyed-bytecode/seed-{seed}", run_keyed_seed)

    def check_diversity(directory):
        require(len(set(seed_hashes.values())) == 3,
                f"expected distinct keyed VM object hashes across seeds 0/1/42, got {seed_hashes}")

    runner.case("vm-keyed-bytecode/seed-diversity", check_diversity)

    def run_profile_equivalence(directory):
        profile = directory / "profile.json"
        profile.write_text(json.dumps({
            "version": 1,
            "seed": 42,
            "passes": ["virtualize", "vm-keyed-bytecode"],
        }, indent=2) + "\n", encoding="utf-8")
        obj = directory / "profile.o"
        _compile_unit(runner, directory, "profile", ["--profile", str(profile)], src, obj)
        profile_body = _disasm_body(runner, directory, "profile", obj)
        require(cli_seed42_bytes is not None and profile_body == cli_seed42_bytes,
                "profile and CLI --vm-keyed-bytecode outputs differed for seed 42")

    runner.case("vm-keyed-bytecode/profile-equivalence", run_profile_equivalence)

    def run_composed(directory):
        obj = directory / "composed.o"
        flags = [
            "--virtualize", "--vm-superinstructions", "--vm-handler-diversify",
            "--vm-handler-nonlinear", "--vm-keyed-bytecode", "--vm-opaque-dispatch",
            "--mba-nonlinear", "--constant-blind", "--seed", "42",
        ]
        records = _compile_unit(runner, directory, "composed", flags, src, obj, coverage=True)
        row = [r for r in records if r["pass"] == "virtualize"][0]
        require(row["transformed"] == 2 and row["keyed_bytecode_words"] > 0
                and row["blinded_vm_constants"] >= 6
                and row["opaque_dispatch_functions"] == 2,
                f"composed keyed VM coverage failed: {row}")
        raw = obj.read_bytes()
        for canary in (*CONST64_CANARIES, *CONST32_CANARIES):
            require(canary not in raw, f"composed: raw constant canary {canary.hex()} survived")
        actual = _link_and_run(runner, directory, "composed", obj, driver_obj_holder["path"])
        require(actual == baseline_stdout, f"composed mismatch: {actual!r} != {baseline_stdout!r}")

    runner.case("vm-keyed-bytecode/composed-all-vm-modifiers", run_composed)

    def reject_opaque_without_keyed(directory):
        out = directory / "out.o"
        sentinel = b"untouched-vm-opaque-reject"
        out.write_bytes(sentinel)
        compiler, base_flags = _clang_flags(runner)
        out_flag = [f"/Fo{out}"] if os.name == "nt" else ["-o", out]
        stdout, stderr = runner.run(
            directory, "reject-opaque",
            [runner.lyra, "cc", "--virtualize", "--vm-opaque-dispatch", "--", compiler, *base_flags, src, *out_flag],
            cwd=directory, timeout=30, capture=True, expected_codes=(1, 2),
        )
        diag = (stdout + stderr).decode("utf-8", errors="replace")
        require("--vm-opaque-dispatch requires --vm-keyed-bytecode" in diag,
                f"unexpected diagnostic: {diag!r}")
        require(out.read_bytes() == sentinel, "rejected --vm-opaque-dispatch mutated output")

    runner.case("vm-keyed-bytecode/reject-opaque-without-keyed", reject_opaque_without_keyed)
