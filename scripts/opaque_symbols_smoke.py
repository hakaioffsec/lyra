# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Native qualification for --opaque-symbols neutral internal symbol renaming."""

import hashlib
import json
import os
import re

from ci_smoke import EXE, ROOT, require


FORBIDDEN_TOKENS = (
    "__lyra_dec_strings",
    "__lyra_lazy_dec",
    "lyra_decrypt_strings_stub",
    "lyra_ib_tbl",
    "lyra_ic_table",
    "lyra_ic_keys",
    "lyra_str_state",
    "lyra.merged",
    "helper_mix_a",
    "helper_mix_b",
    "TOKEN_BANNER",
    "TOKEN_ERR",
    "SBOX",
)


def _compile_unit(runner, directory, label, lyra_flags, src, out_obj, *, use_lyra=True, coverage=False):
    if os.name == "nt":
        cc = runner.llvm_bin / "clang-cl.exe"
        cmd = [cc, "/nologo", "/O2", "/c", src, f"/Fo{out_obj}"]
    else:
        cc = runner.llvm_bin / "clang"
        cmd = [cc, "-O2", "-std=c11", "-D_POSIX_C_SOURCE=200809L", "-fPIC", "-c", src, "-o", out_obj]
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


def _disasm_body(runner, directory, label, obj):
    out, _ = runner.run(
        directory, label + "-objdump",
        [runner.llvm_bin / ("llvm-objdump" + EXE), "--disassemble", "--show-all-symbols", obj],
        cwd=directory, timeout=60, capture=True,
    )
    text = out.decode("utf-8", errors="replace")
    return "\n".join(line for line in text.splitlines() if "file format" not in line)


def _symbol_table(runner, directory, label, obj):
    out, _ = runner.run(
        directory, label + "-syms",
        [runner.llvm_bin / ("llvm-objdump" + EXE), "--syms", obj],
        cwd=directory, timeout=60, capture=True,
    )
    text = out.decode("utf-8", errors="replace")
    return "\n".join(line for line in text.splitlines() if "file format" not in line)


def _link_and_run(runner, directory, label, unit_obj, driver_obj):
    exe = directory / (label + EXE)
    if os.name == "nt":
        cc = runner.llvm_bin / "clang-cl.exe"
        runner.run(directory, label + "-link", [cc, "/nologo", unit_obj, driver_obj, f"/Fe{exe}"],
                   cwd=directory, timeout=120)
    else:
        cc = runner.llvm_bin / "clang"
        runner.run(directory, label + "-link", [cc, unit_obj, driver_obj, "-o", exe],
                   cwd=directory, timeout=120)
    out, err = runner.run(directory, label + "-run", [exe], cwd=directory, timeout=30, capture=True)
    require(err == b"", f"{label}: unexpected stderr {err!r}")
    text = out.decode("utf-8", errors="replace")
    m = re.search(
        r"oracle=([0-9a-f]{8})\s+tok0=([0-9a-f]{8})\s+tok1=([0-9a-f]{8})\s+"
        r"trig=([0-9]+)\s+bench=([0-9a-f]{8})",
        text,
    )
    require(m is not None, f"{label}: unexpected output {text!r}")
    return m.groups()


def run_suite(runner):
    src = ROOT / "tests/heldout_analysis/heldout.c"
    driver_src = ROOT / "tests/heldout_analysis/driver.c"
    driver_obj = None
    baseline = None
    seed_hashes = {}
    cli_seed42_body = None

    flags_base = [
        "--array-encode",
        "--string-enc",
        "--string-lazy",
        "--function-merge",
        "--indirect-branch",
        "--opaque-symbols",
    ]

    def run_plain(directory):
        nonlocal driver_obj, baseline
        driver_obj = directory / "driver.o"
        plain_obj = directory / "plain.o"
        _compile_unit(runner, directory, "driver", [], driver_src, driver_obj, use_lyra=False)
        _compile_unit(runner, directory, "plain", [], src, plain_obj, use_lyra=False)
        baseline = _link_and_run(runner, directory, "plain", plain_obj, driver_obj)

    if not runner.case("opaque-symbols/plain", run_plain):
        return

    for seed in (0, 1, 42):
        def run_seed(directory, seed=seed):
            nonlocal cli_seed42_body
            obj = directory / f"opaque_seed_{seed}.o"
            records = _compile_unit(
                runner, directory, f"opaque-seed-{seed}",
                [*flags_base, "--seed", str(seed)], src, obj, coverage=True,
            )
            rows = [r for r in records if r["pass"] == "opaque-symbols"]
            require(len(rows) == 1 and rows[0]["functions_renamed"] >= 2 and rows[0]["globals_renamed"] >= 3,
                    f"seed {seed}: unexpected opaque-symbols coverage {rows}")
            disasm = _disasm_body(runner, directory, f"opaque-seed-{seed}", obj)
            syms = _symbol_table(runner, directory, f"opaque-seed-{seed}", obj)
            combined = disasm + "\n" + syms
            for forbidden in FORBIDDEN_TOKENS:
                require(forbidden not in combined,
                        f"seed {seed}: descriptive internal symbol {forbidden!r} survived in object")
            require("heldout_trigger_check" in syms and "heldout_state_machine" in syms and "heldout_token_check" in syms,
                    f"seed {seed}: exported symbols were not preserved")
            seed_hashes[seed] = hashlib.sha256(syms.encode("utf-8")).hexdigest()
            if seed == 42:
                cli_seed42_body = disasm
            actual = _link_and_run(runner, directory, f"opaque-seed-{seed}", obj, driver_obj)
            require(actual == baseline, f"seed {seed}: oracle mismatch {actual!r} != {baseline!r}")

        runner.case(f"opaque-symbols/seed-{seed}", run_seed)

    def check_diversity(directory):
        require(len(set(seed_hashes.values())) == 3,
                f"expected distinct renamed symbol tables across seeds 0/1/42, got {seed_hashes}")

    runner.case("opaque-symbols/seed-diversity", check_diversity)

    def run_profile_equivalence(directory):
        profile = directory / "profile.json"
        profile.write_text(json.dumps({
            "version": 1,
            "seed": 42,
            "passes": [
                "array-encode",
                "string-enc",
                "string-lazy",
                "function-merge",
                "indirect-branch",
                "opaque-symbols",
            ],
        }, indent=2) + "\n", encoding="utf-8")
        obj = directory / "profile.o"
        _compile_unit(runner, directory, "profile", ["--profile", str(profile)], src, obj)
        profile_body = _disasm_body(runner, directory, "profile", obj)
        require(cli_seed42_body is not None and profile_body == cli_seed42_body,
                "profile and CLI --opaque-symbols outputs differed for seed 42")

    runner.case("opaque-symbols/profile-equivalence", run_profile_equivalence)
