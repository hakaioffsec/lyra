# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Native qualification for inter-procedural argument/return encoding (--arg-encode)."""

import hashlib
import json
import os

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
    exe = directory / ("arg_encode" + EXE)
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
    src = ROOT / "tests/arg_encode.c"
    driver_src = ROOT / "tests/arg_encode_driver.c"
    driver_obj_holder = {}
    baseline_stdout = None
    cli_seed42_bytes = None
    seed_hashes = {}

    def prepare_driver(directory):
        driver_obj = directory / "driver.o"
        _compile_unit(runner, directory, "driver", [], driver_src, driver_obj, use_lyra=False)
        driver_obj_holder["path"] = driver_obj

    if not runner.case("arg-encode/prepare-driver", prepare_driver):
        return

    def run_plain(directory):
        nonlocal baseline_stdout
        obj = directory / "plain.o"
        _compile_unit(runner, directory, "plain", [], src, obj, use_lyra=False)
        baseline_stdout = _link_and_run(runner, directory, "plain", obj, driver_obj_holder["path"])
        require(baseline_stdout.startswith(b"arg_encode_ok "), f"unexpected baseline: {baseline_stdout!r}")

    if not runner.case("arg-encode/plain", run_plain):
        return

    for seed in (0, 1, 42):
        def run_seed(directory, seed=seed):
            nonlocal cli_seed42_bytes
            obj = directory / f"ae_seed_{seed}.o"
            flags = ["--arg-encode", "--seed", str(seed)]
            records = _compile_unit(runner, directory, f"ae-seed-{seed}", flags, src, obj, coverage=True)
            seen = {row["pass"] for row in records}
            require(seen == coverage_passes(["--arg-encode"]), f"unexpected coverage passes: {seen}")
            row = [r for r in records if r["pass"] == "arg-encode"][0]
            # ae_step and ae_rec are eligible; ae_indirect_target is address-taken and skipped.
            # Clang -O2 may attach range(...) to ae_rec's masked parameter, which is skipped safely.
            require(row["transformed"] == 2 and row["params_encoded"] >= 3
                    and row["returns_encoded"] == 2 and row["calls_rewritten"] >= 3,
                    f"unexpected arg-encode coverage: {row}")
            body = _disasm_body(runner, directory, f"ae-seed-{seed}", obj)
            seed_hashes[seed] = hashlib.sha256(body.encode("utf-8")).hexdigest()
            if seed == 42:
                cli_seed42_bytes = body
            actual = _link_and_run(runner, directory, f"ae-seed-{seed}", obj, driver_obj_holder["path"])
            require(actual == baseline_stdout, f"seed {seed} mismatch: {actual!r} != {baseline_stdout!r}")

        runner.case(f"arg-encode/seed-{seed}", run_seed)

    def check_diversity(directory):
        require(len(set(seed_hashes.values())) == 3,
                f"expected distinct object hashes across seeds 0/1/42, got {seed_hashes}")

    runner.case("arg-encode/seed-diversity", check_diversity)

    def run_profile_equivalence(directory):
        profile = directory / "profile.json"
        profile.write_text(json.dumps({
            "version": 1,
            "seed": 42,
            "passes": ["arg-encode"],
        }, indent=2) + "\n", encoding="utf-8")
        obj = directory / "profile.o"
        _compile_unit(runner, directory, "profile", ["--profile", str(profile)], src, obj)
        profile_body = _disasm_body(runner, directory, "profile", obj)
        require(cli_seed42_bytes is not None and profile_body == cli_seed42_bytes,
                "profile and CLI --arg-encode outputs differed for seed 42")

    runner.case("arg-encode/profile-equivalence", run_profile_equivalence)

    def run_composed(directory):
        obj = directory / "composed.o"
        flags = [
            "--function-merge", "--arg-encode", "--indirect-call",
            "--mba-nonlinear", "--constant-blind", "--seed", "42",
        ]
        records = _compile_unit(runner, directory, "composed", flags, src, obj, coverage=True)
        row = [r for r in records if r["pass"] == "arg-encode"][0]
        require(row["transformed"] >= 2 and row["calls_rewritten"] >= 3,
                f"composed arg-encode coverage failed: {row}")
        actual = _link_and_run(runner, directory, "composed", obj, driver_obj_holder["path"])
        require(actual == baseline_stdout, f"composed mismatch: {actual!r} != {baseline_stdout!r}")

    runner.case("arg-encode/composed-merge-indirect-call", run_composed)

    def run_packed(directory):
        # Reject --arg-pack without --arg-encode before touching output.
        out_bad = directory / "bad.o"
        import subprocess
        proc = subprocess.run(
            [str(runner.lyra), "ir", "--input", str(src), "--output", str(out_bad), "--arg-pack"],
            cwd=directory, env=runner.env, capture_output=True, text=True, timeout=30,
        )
        require(proc.returncode != 0 and "--arg-pack requires --arg-encode" in proc.stderr,
                f"unexpected --arg-pack rejection: {proc.stderr!r}")
        require(not out_bad.exists(), "rejected --arg-pack created output")

        for seed in (0, 1, 42):
            obj = directory / f"packed_seed_{seed}.o"
            flags = ["--arg-encode", "--arg-pack", "--seed", str(seed)]
            records = _compile_unit(runner, directory, f"packed-seed-{seed}", flags, src, obj, coverage=True)
            row = [r for r in records if r["pass"] == "arg-encode"][0]
            # ae_rec(uint32_t, uint32_t) packs into a single encoded i64 parameter.
            require(row["pack"] is True and row["param_pairs_packed"] >= 1
                    and row["transformed"] == 2 and row["calls_rewritten"] >= 3,
                    f"unexpected --arg-pack coverage for seed {seed}: {row}")
            actual = _link_and_run(runner, directory, f"packed-seed-{seed}", obj, driver_obj_holder["path"])
            require(actual == baseline_stdout, f"packed seed {seed} mismatch: {actual!r} != {baseline_stdout!r}")

    runner.case("arg-encode/packed", run_packed)
