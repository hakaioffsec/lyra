# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Native qualification for bit-exact floating-point constant blinding (--constant-blind-fp)."""

import hashlib
import json
import os
import struct

from ci_smoke import EXE, ROOT, coverage_passes, require

F64_CANARIES = (
    struct.pack("<d", 3.14159265358979323846),
    struct.pack("<d", -2.71828182845904523536),
    struct.pack("<d", 1.61803398874989484820),
)
F32_CANARIES = (
    struct.pack("<f", 6.2831854820251465),
    struct.pack("<f", -0.6931471824645996),
)


F64_PI_CHUNKS = ("#0x2d18", "#0x5444", "#0x21fb", "#0x4009")
F64_E_CHUNKS = ("#0x5769", "#0x8b14", "#0xbf0a", "#0xc005")


def _disassemble(runner, directory, label, obj):
    stdout, _ = runner.run(
        directory, label + "-disasm",
        [runner.llvm_bin / ("llvm-objdump" + EXE), "--disassemble", obj],
        cwd=directory, timeout=30, capture=True,
    )
    return stdout.decode("utf-8", errors="replace")


def _disasm_body(disasm):
    return "\n".join(line for line in disasm.splitlines() if "file format" not in line).strip()


def _has_exposed_fp_literals(raw, disasm):
    if all(canary in raw for canary in (*F64_CANARIES, *F32_CANARIES)):
        return True
    if all(chunk in disasm for chunk in (*F64_PI_CHUNKS, *F64_E_CHUNKS)):
        return True
    return False


def _has_any_exposed_fp_literal(raw, disasm):
    if any(canary in raw for canary in (*F64_CANARIES, *F32_CANARIES)):
        return True
    if all(chunk in disasm for chunk in F64_PI_CHUNKS):
        return True
    if all(chunk in disasm for chunk in F64_E_CHUNKS):
        return True
    return False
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
    exe = directory / ("fp_blind" + EXE)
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
    src = ROOT / "tests/constant_blind_fp.c"
    driver_src = ROOT / "tests/constant_blind_fp_driver.c"
    driver_obj_holder = {}
    baseline_stdout = None
    cli_seed42_obj_bytes = None
    fp_hashes = {}

    def prepare_driver(directory):
        driver_obj = directory / "driver.o"
        _compile_unit(runner, directory, "driver", [], driver_src, driver_obj, use_lyra=False)
        driver_obj_holder["path"] = driver_obj

    if not runner.case("constant-blind-fp/prepare-driver", prepare_driver):
        return

    def reject_without_base(directory):
        out = directory / "out.o"
        sentinel = b"untouched-fp-reject"
        out.write_bytes(sentinel)
        compiler, base_flags = _clang_flags(runner)
        out_flag = [f"/Fo{out}"] if os.name == "nt" else ["-o", out]
        stdout, stderr = runner.run(
            directory, "reject",
            [runner.lyra, "cc", "--constant-blind-fp", "--", compiler, *base_flags, src, *out_flag],
            cwd=directory, timeout=30, capture=True, expected_codes=(1, 2),
        )
        diag = (stdout + stderr).decode("utf-8", errors="replace")
        require("--constant-blind-fp requires --constant-blind" in diag,
                f"unexpected diagnostic: {diag!r}")
        require(out.read_bytes() == sentinel, "rejected --constant-blind-fp mutated output")

    runner.case("constant-blind-fp/reject-without-base", reject_without_base)

    def run_plain(directory):
        nonlocal baseline_stdout
        obj = directory / "plain.o"
        _compile_unit(runner, directory, "plain", [], src, obj, use_lyra=False)
        raw = obj.read_bytes()
        disasm = _disassemble(runner, directory, "plain", obj)
        require(_has_exposed_fp_literals(raw, disasm),
                "plain object did not expose expected IEEE-754 canary literals in bytes or disassembly")
        baseline_stdout = _link_and_run(runner, directory, "plain", obj, driver_obj_holder["path"])
        require(baseline_stdout.startswith(b"fp_blind_ok "), f"unexpected baseline: {baseline_stdout!r}")

    if not runner.case("constant-blind-fp/plain", run_plain):
        return

    def run_int_only(directory):
        obj = directory / "int_only.o"
        flags = ["--constant-blind", "--seed", "42"]
        records = _compile_unit(runner, directory, "int-only", flags, src, obj, coverage=True)
        seen = {row["pass"] for row in records}
        require(seen == coverage_passes(["--constant-blind"]), f"unexpected coverage passes: {seen}")
        row = [r for r in records if r["pass"] == "constant-blind"][0]
        require(row["transformed"] >= 1 and row["fp_transformed"] == 0,
                f"integer-only constant-blind unexpectedly transformed FP constants: {row}")
        raw = obj.read_bytes()
        disasm = _disassemble(runner, directory, "int-only", obj)
        require(_has_exposed_fp_literals(raw, disasm),
                "integer-only constant-blind unexpectedly removed IEEE-754 canary literals")
        actual = _link_and_run(runner, directory, "int-only", obj, driver_obj_holder["path"])
        require(actual == baseline_stdout, f"int-only mismatch: {actual!r} != {baseline_stdout!r}")

    runner.case("constant-blind-fp/int-only-control", run_int_only)

    for seed in (0, 1, 42):
        def run_fp_seed(directory, seed=seed):
            nonlocal cli_seed42_obj_bytes
            obj = directory / f"fp_seed_{seed}.o"
            flags = ["--constant-blind", "--constant-blind-fp", "--seed", str(seed)]
            records = _compile_unit(runner, directory, f"fp-seed-{seed}", flags, src, obj, coverage=True)
            seen = {row["pass"] for row in records}
            require(seen == coverage_passes(["--constant-blind", "--constant-blind-fp"]),
                    f"unexpected coverage passes: {seen}")
            row = [r for r in records if r["pass"] == "constant-blind"][0]
            require(row["transformed"] >= 1 and row["fp_transformed"] >= 6,
                    f"expected >=1 int and >=6 fp blinded sites, got {row}")
            raw = obj.read_bytes()
            disasm = _disassemble(runner, directory, f"fp-seed-{seed}", obj)
            require(not _has_any_exposed_fp_literal(raw, disasm),
                    f"seed {seed}: raw IEEE-754 canary survived --constant-blind-fp")
            body = _disasm_body(disasm)
            fp_hashes[seed] = hashlib.sha256(body.encode("utf-8")).hexdigest()
            if seed == 42:
                cli_seed42_obj_bytes = body
            actual = _link_and_run(runner, directory, f"fp-seed-{seed}", obj, driver_obj_holder["path"])
            require(actual == baseline_stdout, f"seed {seed} mismatch: {actual!r} != {baseline_stdout!r}")

        runner.case(f"constant-blind-fp/seed-{seed}", run_fp_seed)

    def check_seed_diversity(directory):
        require(len(set(fp_hashes.values())) == 3,
                f"expected distinct object hashes across seeds 0/1/42, got {fp_hashes}")

    runner.case("constant-blind-fp/seed-diversity", check_seed_diversity)

    def run_profile_equivalence(directory):
        profile = directory / "profile.json"
        profile.write_text(json.dumps({
            "version": 1,
            "seed": 42,
            "passes": ["constant-blind", "constant-blind-fp"],
        }, indent=2) + "\n", encoding="utf-8")
        obj = directory / "profile.o"
        _compile_unit(runner, directory, "profile", ["--profile", str(profile)], src, obj)
        profile_body = _disasm_body(_disassemble(runner, directory, "profile", obj))
        require(cli_seed42_obj_bytes is not None and profile_body == cli_seed42_obj_bytes,
                "profile and CLI --constant-blind-fp outputs differed for seed 42")

    runner.case("constant-blind-fp/profile-equivalence", run_profile_equivalence)

    def run_composed(directory):
        obj = directory / "composed.o"
        flags = ["--mba-nonlinear", "--constant-blind", "--constant-blind-fp", "--seed", "42"]
        _compile_unit(runner, directory, "composed", flags, src, obj)
        raw = obj.read_bytes()
        disasm = _disassemble(runner, directory, "composed", obj)
        require(not _has_any_exposed_fp_literal(raw, disasm),
                "composed: raw IEEE-754 canary survived")
        actual = _link_and_run(runner, directory, "composed", obj, driver_obj_holder["path"])
        require(actual == baseline_stdout, f"composed mismatch: {actual!r} != {baseline_stdout!r}")

    runner.case("constant-blind-fp/composed-nonlinear", run_composed)
