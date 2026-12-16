# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Native qualification for non-VM RSA-512 point-function equality (--constant-blind-icmp)."""

import hashlib
import json
import os
import struct

from ci_smoke import EXE, ROOT, coverage_passes, require

U64_CANARIES = (
    struct.pack("<Q", 0x9b4e21c75a83d60f),
    struct.pack("<Q", 0xdeadbeefcafebabe),
    struct.pack("<Q", 0x9e3779b97f4a7c15),
)
U32_CANARIES = (
    struct.pack("<I", 0x7c31a9e5),
    struct.pack("<I", 0x4b82d10f),
    struct.pack("<I", 0x517cc1b7),
    struct.pack("<I", 0x85ebca6b),
    struct.pack("<I", 0xc2b2ae35),
)
MEMEQ_CANARIES = (
    b"LYRA_MEMEQ_TOKEN_9f3a7c11",
    b"LYRA_ALT_TOKEN_56B_0123456789abcdef_0123456789abcdef____",
    b"LYRA_MEM",
    b"EQ_TOKEN",
    b"LYRA_ALT",
)

U64_A_CHUNKS = ("#0xd60f", "#0x5a83", "#0x21c7", "#0x9b4e")
U64_B_CHUNKS = ("#0xbabe", "#0xcafe", "#0xbeef", "#0xdead")
U64_SW_CHUNKS = ("#0x7c15", "#0x7f4a", "#0x79b9", "#0x9e37")
U32_A_CHUNKS = ("#0xa9e5", "#0x7c31")
U32_SW_CHUNKS = ("#0xc1b7", "#0x517c")


def _disassemble(runner, directory, label, obj):
    runner.run(
        directory, label + "-disasm",
        [runner.llvm_bin / ("llvm-objdump" + EXE), "--disassemble", obj],
        cwd=directory, timeout=30,
    )
    return (directory / f"{label}-disasm.stdout.log").read_text(
        encoding="utf-8", errors="replace"
    )


def _disasm_body(disasm):
    return "\n".join(line for line in disasm.splitlines() if "file format" not in line).strip()


def _has_any_exposed_target(raw, disasm):
    if any(c in raw for c in (*U64_CANARIES, *U32_CANARIES, *MEMEQ_CANARIES)):
        return True
    if all(chunk in disasm for chunk in U64_A_CHUNKS):
        return True
    if all(chunk in disasm for chunk in U64_B_CHUNKS):
        return True
    if all(chunk in disasm for chunk in U64_SW_CHUNKS):
        return True
    if all(chunk in disasm for chunk in U32_A_CHUNKS):
        return True
    if all(chunk in disasm for chunk in U32_SW_CHUNKS):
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
    exe = directory / ("icmp_pf" + EXE)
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
    src = ROOT / "tests/constant_blind_icmp.c"
    driver_src = ROOT / "tests/constant_blind_icmp_driver.c"
    driver_obj_holder = {}
    baseline_stdout = None
    cli_seed42_body = None
    seed_hashes = {}

    def prepare_driver(directory):
        driver_obj = directory / "driver.o"
        _compile_unit(runner, directory, "driver", [], driver_src, driver_obj, use_lyra=False)
        driver_obj_holder["path"] = driver_obj

    if not runner.case("constant-blind-icmp/prepare-driver", prepare_driver):
        return

    def reject_without_base(directory):
        out = directory / "out.o"
        sentinel = b"untouched-icmp-reject"
        out.write_bytes(sentinel)
        compiler, base_flags = _clang_flags(runner)
        out_flag = [f"/Fo{out}"] if os.name == "nt" else ["-o", out]
        stdout, stderr = runner.run(
            directory, "reject",
            [runner.lyra, "cc", "--constant-blind-icmp", "--", compiler, *base_flags, src, *out_flag],
            cwd=directory, timeout=30, capture=True, expected_codes=(1, 2),
        )
        diag = (stdout + stderr).decode("utf-8", errors="replace")
        require("--constant-blind-icmp requires --constant-blind" in diag,
                f"unexpected diagnostic: {diag!r}")
        require(out.read_bytes() == sentinel, "rejected --constant-blind-icmp mutated output")

    runner.case("constant-blind-icmp/reject-without-base", reject_without_base)

    def run_plain(directory):
        nonlocal baseline_stdout
        obj = directory / "plain.o"
        _compile_unit(runner, directory, "plain", [], src, obj, use_lyra=False)
        raw = obj.read_bytes()
        disasm = _disassemble(runner, directory, "plain", obj)
        require(_has_any_exposed_target(raw, disasm),
                "plain object did not expose expected target constants")
        baseline_stdout = _link_and_run(runner, directory, "plain", obj, driver_obj_holder["path"])
        require(baseline_stdout.startswith(b"icmp_pf_ok 101 202 303 404 1 1205 506 606 1 2 2 "),
                f"unexpected baseline: {baseline_stdout!r}")

    if not runner.case("constant-blind-icmp/plain", run_plain):
        return

    def run_int_only(directory):
        obj = directory / "int_only.o"
        flags = ["--constant-blind", "--seed", "42"]
        records = _compile_unit(runner, directory, "int-only", flags, src, obj, coverage=True)
        seen = {row["pass"] for row in records}
        require(seen == coverage_passes(["--constant-blind"]), f"unexpected coverage passes: {seen}")
        row = [r for r in records if r["pass"] == "constant-blind"][0]
        require(row["transformed"] >= 1 and row["icmp_transformed"] == 0,
                f"plain constant-blind unexpectedly transformed point-function ICmps: {row}")
        actual = _link_and_run(runner, directory, "int-only", obj, driver_obj_holder["path"])
        require(actual == baseline_stdout, f"int-only mismatch: {actual!r} != {baseline_stdout!r}")

    runner.case("constant-blind-icmp/int-only-control", run_int_only)

    for seed in (0, 1, 42):
        def run_icmp_seed(directory, seed=seed):
            nonlocal cli_seed42_body
            obj = directory / f"icmp_seed_{seed}.o"
            flags = ["--constant-blind", "--constant-blind-icmp", "--seed", str(seed)]
            records = _compile_unit(runner, directory, f"icmp-seed-{seed}", flags, src, obj, coverage=True)
            seen = {row["pass"] for row in records}
            require(seen == coverage_passes(["--constant-blind", "--constant-blind-icmp"]),
                    f"unexpected coverage passes: {seen}")
            row = [r for r in records if r["pass"] == "constant-blind"][0]
            total_pf = row["icmp_transformed"] + row.get("memeq_transformed", 0)
            require(total_pf == 10,
                    f"expected 10 loop-free point-function ICmp/memeq/switch sites (skipping loop body), got {row}")
            raw = obj.read_bytes()
            disasm = _disassemble(runner, directory, f"icmp-seed-{seed}", obj)
            require(not _has_any_exposed_target(raw, disasm),
                    f"seed {seed}: plaintext comparison target survived --constant-blind-icmp")
            body = _disasm_body(disasm)
            seed_hashes[seed] = hashlib.sha256(body.encode("utf-8")).hexdigest()
            if seed == 42:
                cli_seed42_body = body
            actual = _link_and_run(runner, directory, f"icmp-seed-{seed}", obj, driver_obj_holder["path"])
            require(actual == baseline_stdout, f"seed {seed} mismatch: {actual!r} != {baseline_stdout!r}")

        runner.case(f"constant-blind-icmp/seed-{seed}", run_icmp_seed)

    def check_seed_diversity(directory):
        require(len(set(seed_hashes.values())) == 3,
                f"expected distinct object hashes across seeds 0/1/42, got {seed_hashes}")

    runner.case("constant-blind-icmp/seed-diversity", check_seed_diversity)

    def run_profile_equivalence(directory):
        profile = directory / "profile.json"
        profile.write_text(json.dumps({
            "version": 1,
            "seed": 42,
            "passes": ["constant-blind", "constant-blind-icmp"],
        }, indent=2) + "\n", encoding="utf-8")
        obj = directory / "profile.o"
        _compile_unit(runner, directory, "profile", ["--profile", str(profile)], src, obj)
        profile_body = _disasm_body(_disassemble(runner, directory, "profile", obj))
        require(cli_seed42_body is not None and profile_body == cli_seed42_body,
                "profile and CLI --constant-blind-icmp outputs differed for seed 42")

    runner.case("constant-blind-icmp/profile-equivalence", run_profile_equivalence)

    def run_composed(directory):
        for name, flags in (
            ("balanced", ["--preset", "balanced", "--seed", "42"]),
            ("nonlinear", ["--mba-nonlinear", "--constant-blind", "--constant-blind-icmp", "--opaque-symbols", "--seed", "42"]),
        ):
            obj = directory / f"composed_{name}.o"
            _compile_unit(runner, directory, f"composed-{name}", flags, src, obj)
            raw = obj.read_bytes()
            disasm = _disassemble(runner, directory, f"composed-{name}", obj)
            require(not _has_any_exposed_target(raw, disasm),
                    f"composed {name}: plaintext comparison target survived")
            actual = _link_and_run(runner, directory, f"composed-{name}", obj, driver_obj_holder["path"])
            require(actual == baseline_stdout,
                    f"composed {name} mismatch: {actual!r} != {baseline_stdout!r}")

    runner.case("constant-blind-icmp/composed", run_composed)
