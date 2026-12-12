# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Native qualification for ephemeral stack-decoded strings with zero-on-exit (--string-stack)."""

import hashlib
import json
import os

from ci_smoke import EXE, ROOT, coverage_passes, require

CANARIES = (
    b"LYRA_STACK_SECRET_7741",
    b"LYRA_STACK_COPY_8822",
    b"LYRA_STACK_BANNER_9933",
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


def _link_and_run(runner, directory, label, unit_obj):
    exe = directory / ("string_stack" + EXE)
    if os.name == "nt":
        compiler = runner.llvm_bin / "clang-cl.exe"
        runner.run(directory, label + "-link",
                   [compiler, "/nologo", unit_obj, f"/Fe{exe}"],
                   cwd=directory, timeout=120)
    else:
        compiler = runner.llvm_bin / "clang"
        runner.run(directory, label + "-link",
                   [compiler, unit_obj, "-o", exe],
                   cwd=directory, timeout=120)
    stdout, stderr = runner.run(directory, label + "-run", [exe], cwd=directory,
                                timeout=30, capture=True)
    require(stderr == b"", f"{label}: unexpected stderr: {stderr!r}")
    return stdout.replace(b"\r\n", b"\n")


def run_suite(runner):
    src = ROOT / "tests/string_stack.c"
    baseline_stdout = None
    cli_seed42_bytes = None
    seed_hashes = {}

    def reject_without_base(directory):
        out = directory / "out.o"
        sentinel = b"untouched-stack-reject"
        out.write_bytes(sentinel)
        compiler, base_flags = _clang_flags(runner)
        out_flag = [f"/Fo{out}"] if os.name == "nt" else ["-o", out]
        stdout, stderr = runner.run(
            directory, "reject-base",
            [runner.lyra, "cc", "--string-stack", "--", compiler, *base_flags, src, *out_flag],
            cwd=directory, timeout=30, capture=True, expected_codes=(1, 2),
        )
        diag = (stdout + stderr).decode("utf-8", errors="replace")
        require("--string-stack requires --string-enc" in diag, f"unexpected diagnostic: {diag!r}")
        require(out.read_bytes() == sentinel, "rejected --string-stack mutated output")

    runner.case("string-stack/reject-without-base", reject_without_base)

    def reject_conflict_lazy(directory):
        out = directory / "out.o"
        sentinel = b"untouched-conflict-reject"
        out.write_bytes(sentinel)
        compiler, base_flags = _clang_flags(runner)
        out_flag = [f"/Fo{out}"] if os.name == "nt" else ["-o", out]
        runner.run(
            directory, "reject-conflict",
            [runner.lyra, "cc", "--string-enc", "--string-lazy", "--string-stack", "--",
             compiler, *base_flags, src, *out_flag],
            cwd=directory, timeout=30, capture=True, expected_codes=(1, 2),
        )
        require(out.read_bytes() == sentinel, "rejected lazy+stack mutated output")

    runner.case("string-stack/reject-conflict-with-lazy", reject_conflict_lazy)

    def run_plain(directory):
        nonlocal baseline_stdout
        obj = directory / "plain.o"
        _compile_unit(runner, directory, "plain", [], src, obj, use_lyra=False)
        baseline_stdout = _link_and_run(runner, directory, "plain", obj)
        require(baseline_stdout == b"LYRA_STACK_BANNER_9933\nstack_ok matched=1 missed=0 copy=LYRA_STACK_COPY_8822\n",
                f"unexpected baseline: {baseline_stdout!r}")

    if not runner.case("string-stack/plain", run_plain):
        return

    for seed in (0, 1, 42):
        def run_seed(directory, seed=seed):
            nonlocal cli_seed42_bytes
            obj = directory / f"stack_seed_{seed}.o"
            flags = ["--string-enc", "--string-stack", "--seed", str(seed)]
            records = _compile_unit(runner, directory, f"stack-seed-{seed}", flags, src, obj, coverage=True)
            seen = {row["pass"] for row in records}
            require(seen == coverage_passes(["--string-enc", "--string-stack"]),
                    f"unexpected coverage passes: {seen}")
            row = [r for r in records if r["pass"] == "string-enc"][0]
            require(row["stack_strings"] >= 2 and row["stack_call_sites"] >= 2
                    and row["lazy_strings"] == 0,
                    f"unexpected string-stack coverage: {row}")
            raw = obj.read_bytes()
            for canary in CANARIES:
                require(canary not in raw, f"seed {seed}: plaintext canary {canary!r} survived")
            body = _disasm_body(runner, directory, f"stack-seed-{seed}", obj)
            seed_hashes[seed] = hashlib.sha256(body.encode("utf-8")).hexdigest()
            if seed == 42:
                cli_seed42_bytes = body
            actual = _link_and_run(runner, directory, f"stack-seed-{seed}", obj)
            require(actual == baseline_stdout, f"seed {seed} mismatch: {actual!r} != {baseline_stdout!r}")

        runner.case(f"string-stack/seed-{seed}", run_seed)

    def check_diversity(directory):
        require(len(set(seed_hashes.values())) == 3,
                f"expected distinct object hashes across seeds 0/1/42, got {seed_hashes}")

    runner.case("string-stack/seed-diversity", check_diversity)

    def run_profile_equivalence(directory):
        profile = directory / "profile.json"
        profile.write_text(json.dumps({
            "version": 1,
            "seed": 42,
            "passes": ["string-enc", "string-stack"],
        }, indent=2) + "\n", encoding="utf-8")
        obj = directory / "profile.o"
        _compile_unit(runner, directory, "profile", ["--profile", str(profile)], src, obj)
        profile_body = _disasm_body(runner, directory, "profile", obj)
        require(cli_seed42_bytes is not None and profile_body == cli_seed42_bytes,
                "profile and CLI --string-stack outputs differed for seed 42")

    runner.case("string-stack/profile-equivalence", run_profile_equivalence)

    def run_cpp_eh_unwind(directory):
        eh_src = ROOT / "tests/string_stack_eh.cpp"
        if os.name == "nt":
            cxx = runner.llvm_bin / "clang-cl.exe"
            base = ["/nologo", "/O2", "/EHsc", "/c"]
        else:
            cxx = runner.llvm_bin / "clang++"
            base = ["-O2", "-std=c++17", "-fexceptions", "-c"]

        def compile_cxx(label, lyra_flags, out_obj, *, use_lyra=True, cov=False):
            out_flag = [f"/Fo{out_obj}"] if os.name == "nt" else ["-o", out_obj]
            cmd = [cxx, *base, eh_src, *out_flag]
            if use_lyra:
                cmd = [runner.lyra, "cc", *lyra_flags, "--", *cmd]
            prev = runner.env.get("LYRA_COVERAGE")
            if cov:
                runner.env["LYRA_COVERAGE"] = "1"
            try:
                stdout, stderr = runner.run(directory, label, cmd, cwd=directory, timeout=120, capture=True)
            finally:
                if cov:
                    if prev is None:
                        runner.env.pop("LYRA_COVERAGE", None)
                    else:
                        runner.env["LYRA_COVERAGE"] = prev
            if not cov:
                return []
            text = (stdout + b"\n" + stderr).decode("utf-8", errors="replace")
            return [json.loads(line.removeprefix("LYRA_COVERAGE "))
                    for line in text.splitlines() if line.startswith("LYRA_COVERAGE ")]

        def link_run_cxx(label, obj):
            exe = directory / (label + EXE)
            if os.name == "nt":
                runner.run(directory, label + "-link",
                           [cxx, "/nologo", obj, f"/Fe{exe}"], cwd=directory, timeout=120)
            else:
                runner.run(directory, label + "-link",
                           [cxx, obj, "-o", exe], cwd=directory, timeout=120)
            out, err = runner.run(directory, label + "-run", [exe], cwd=directory, timeout=30, capture=True)
            require(err == b"", f"{label}: unexpected stderr {err!r}")
            return out.replace(b"\r\n", b"\n")

        plain_obj = directory / "eh_plain.o"
        compile_cxx("eh-plain", [], plain_obj, use_lyra=False)
        baseline = link_run_cxx("eh-plain", plain_obj)
        require(baseline.startswith(b"stack_eh_ok ") and b"dtors=2" in baseline,
                f"unexpected EH baseline: {baseline!r}")

        obf_obj = directory / "eh_stack.o"
        rows = compile_cxx("eh-stack", ["--string-enc", "--string-stack", "--seed", "42"], obf_obj, cov=True)
        row = [r for r in rows if r["pass"] == "string-enc"][0]
        require(row["stack_strings"] >= 1 and row["stack_call_sites"] >= 1,
                f"expected C++ invoke site to use stack string mode: {row}")
        require(b"LYRA_CPP_EH_STACK_SECRET_4499" not in obf_obj.read_bytes(),
                "plaintext C++ EH secret survived in object")
        actual = link_run_cxx("eh-stack", obf_obj)
        require(actual == baseline, f"C++ EH stack string mismatch: {actual!r} != {baseline!r}")

    runner.case("string-stack/cpp-eh-unwind", run_cpp_eh_unwind)
