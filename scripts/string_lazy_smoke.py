# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded lazy per-use string decoding (--string-enc --string-lazy) native C/IR qualification."""

import os
import re
import shutil
import statistics

from clang_toolchain import crt_imports
from ci_smoke import (ARRAY_FLAGS, EXE, ROOT, coverage_passes, require)

PROFILES = {
    "plain": None,
    "no-passes": [],
    "string-eager": ["--string-enc"],
    "string-lazy": ["--string-enc", "--string-lazy"],
    "string-lazy-flatten-branch": ["--string-enc", "--string-lazy", "--control-flow-flatten", "--indirect-branch"],
    "string-lazy-nonlinear-constant": ["--string-enc", "--string-lazy", "--mba-nonlinear", "--constant-blind"],
    "all-fourteen-array-lazy": [*ARRAY_FLAGS, "--string-lazy"],
}

SEEDS = (0, 1, 42)
IR_LAZY_CANARIES = (
    b"LYRA_LAZY_TAKEN_CANARY42",
    b"LYRA_LAZY_DEFERRED_RACE9",
    b"LYRA_LAZY_UNTAKEN_NEVER7",
)
IR_CTOR_CANARIES = (
    b"LYRA_CTOR_TABLE_FALLBK11",
    b"LYRA_CTOR_PURE_FALLBK222",
)
IR_CANARIES = IR_LAZY_CANARIES + IR_CTOR_CANARIES
PRODUCER_CANARIES = (
    b"LYRA_CLAZY_TAKEN_CANARY1",
    b"LYRA_CLAZY_DEFERRED_THR2",
    b"LYRA_CLAZY_UNTAKEN_PATH3",
)


def prepare(runner, directory):
    prepared = runner.switch_prepare(directory, "string_lazy")
    compiler = runner.llvm_bin / ("clang" + EXE)
    producer = directory / "producer.ll"
    runner.run(directory, "producer-ir", [compiler, *prepared["toolchain"], "-O2", "-std=c11",
               "-S", "-emit-llvm", ROOT / "tests/string_lazy.c", "-o", producer], timeout=30)
    text = producer.read_text(encoding="utf-8")
    require(not re.search(r"\b(?:optnone|noinline|volatile)\b", text),
            "optimized C producer must not suppress optimization to manufacture lazy strings")
    header = [line for line in text.splitlines()
              if line.startswith(("target datalayout =", "target triple ="))]
    require(len(header) == 2, f"missing target header in {producer}")
    targeted_ir = directory / "targeted.ll"
    targeted_ir.write_text("\n".join(header) + "\n\n" + prepared["original"].read_text(encoding="utf-8"),
                           encoding="utf-8")
    canonical = directory / "canonical.ll"
    runner.run(directory, "canonical-ir", [runner.llvm_bin / ("opt" + EXE),
               "-passes=verify", "-S", targeted_ir, "-o", canonical], timeout=30)
    prepared["original"] = canonical
    extra_link = ["-pthread"] if os.name != "nt" else []
    prepared["toolchain"] = [*prepared["toolchain"], *extra_link]
    driver = directory / "producer-driver.o"
    runner.run(directory, "producer-driver", [compiler, *prepared["toolchain"], "-O2", "-std=c11",
               *(["-fPIC"] if os.name != "nt" else []), "-DSL_PRODUCER", "-c",
               ROOT / "tests/string_lazy_driver.c", "-o", driver], timeout=30)
    for name in ("opt", "llc", "llvm-objdump", "llvm-size"):
        tool = runner.llvm_bin / (name + EXE)
        output, error = runner.run(directory, name + "-version", [tool, "--version"], timeout=30, capture=True)
        version = (output + error).decode("utf-8", errors="replace")
        require(re.search(r"LLVM version 23\.", version, re.I) is not None,
                f"{name} must come from the prepared LLVM 23 SDK")
        runner.report["versions"]["llvm"][name] = version
    return {"ir": prepared,
            "producer": {"original": producer, "driver": driver, "toolchain": prepared["toolchain"]}}


def check_coverage(runner, kind, profile, flags, transformed, records):
    expected_passes = coverage_passes(flags)
    seen = {row["pass"] for row in records}
    require(len(records) == len(expected_passes) and seen == expected_passes,
            f"{kind}/{profile}: missing/extra coverage passes: expected={expected_passes} seen={seen}")
    if "--string-enc" not in flags:
        return {}
    rows = [row for row in records if row["pass"] == "string-enc"]
    require(len(rows) == 1, f"{kind}/{profile}: expected one string-enc coverage record: {rows}")
    row = rows[0]
    require(row["considered"] == row["transformed"] + row["skipped"],
            f"{kind}/{profile}: coverage accounting mismatch: {row}")
    out_text = transformed.read_text(encoding="utf-8")
    if profile == "string-eager":
        require(row["lazy_strings"] == 0 and row["lazy_call_sites"] == 0 and row["ctor_strings"] == row["transformed"],
                f"{kind}/{profile}: eager mode must not emit lazy strings: {row}")
        require("__lyra_lazy_dec_" not in out_text,
                f"{kind}/{profile}: eager mode unexpectedly emitted lazy helper")
    elif kind == "ir":
        if profile != "all-fourteen-array-lazy":
            require(row["lazy_strings"] == 3 and row["lazy_call_sites"] == 3 and row["ctor_strings"] == 2,
                    f"{kind}/{profile}: expected 3 lazy + 2 ctor fallback strings, got {row}")
        else:
            # Array encoding runs before string encryption and may encode some byte arrays first.
            require(row["lazy_strings"] >= 0 and row["ctor_strings"] >= 0,
                    f"{kind}/{profile}: invalid all-fourteen-array-lazy accounting: {row}")
        if row["lazy_strings"] > 0:
            require("__lyra_lazy_dec_" in out_text,
                    f"{kind}/{profile}: missing __lyra_lazy_dec_ helper in IR")
    elif kind == "producer":
        if profile != "all-fourteen-array-lazy":
            require(row["lazy_strings"] == 3 and row["lazy_call_sites"] == 3 and row["ctor_strings"] == 0,
                    f"{kind}/{profile}: producer must decode all 3 strings lazily with 0 ctor strings: {row}")
            require("llvm.global_ctors" not in out_text,
                    f"{kind}/{profile}: lazy-only producer must not emit llvm.global_ctors")
            require("__lyra_lazy_dec_" in out_text,
                    f"{kind}/{profile}: missing __lyra_lazy_dec_ helper in producer IR")
    return row


def machine_evidence(runner, directory, timed_name, expect_lazy_helper):
    runner.run(directory, "native-disassembly", [runner.llvm_bin / ("llvm-objdump" + EXE),
               "--disassemble", "--show-all-symbols", directory / "native.o"], timeout=30)
    disassembly = (directory / "native-disassembly.stdout.log").read_text(encoding="utf-8")
    machine = re.search(r"^([0-9a-f]+) <_?" + timed_name + r">:\n"
                        r"(?:\n*\1 <[^>]+>:\n)*(.*?)(?=^[0-9a-f]+ <|\Z)", disassembly, re.M | re.S)
    require(machine is not None, f"native object lost machine-code symbol {timed_name}")
    encoded = re.findall(r"^\s*[0-9a-f]+:\s+((?:(?:[0-9a-f]{8}|[0-9a-f]{2})\s+)+)", machine[2], re.M)
    timed_bytes = sum(len("".join(raw.split())) // 2 for raw in encoded)
    require(timed_bytes > 0, f"{timed_name}: no native instruction-byte evidence")
    lazy_retained = bool(re.search(r"<_?__lyra_lazy_dec_[0-9a-f]+__>:", disassembly))
    if expect_lazy_helper:
        require(lazy_retained, "optimized native object lost __lyra_lazy_dec helper")
    output, _ = runner.run(directory, "native-sections", [runner.llvm_bin / ("llvm-size" + EXE),
                           "--format=sysv", "--radix=10", directory / "native.o"], timeout=30, capture=True)
    sections = {}
    for line in output.decode("utf-8").splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[1].isdigit() and fields[2].isdigit():
            sections[fields[0]] = int(fields[1])
    require(bool(sections), "missing native section-size evidence")
    return {
        "timed_function": timed_name,
        "timed_bytes": timed_bytes,
        "lazy_helper_retained": lazy_retained,
        "section_bytes": sections,
        "disassembly": str((directory / "native-disassembly.stdout.log").relative_to(runner.output)),
        "optimized_ir": str((directory / "optimized.ll").relative_to(runner.output)),
    }


def probe(runner, directory, prepared, kind, profile, flags, seed, *, cost_runs=0):
    original = directory / "original.ll"
    shutil.copy2(prepared["original"], original)
    transformed, records, cov = original, [], {}
    if flags is not None:
        transformed, records = runner.native_transform(directory, original, flags, seed)
        cov = check_coverage(runner, kind, profile, flags, transformed, records)
    artifact = runner.native_build(directory, transformed, optimize=True, support_objects=[prepared["driver"]],
                                   toolchain=prepared["toolchain"])
    expected_out = b"string-lazy-producer-ok\n" if kind == "producer" else b"string-lazy-ir-ok\n"
    stdout, stderr = runner.run(directory, "native-oracle", [artifact], cwd=directory, timeout=30, capture=True)
    require(stdout.replace(b"\r\n", b"\n") == expected_out and stderr == b"",
            f"{kind}/{profile}/seed-{seed}: native oracle failed: stdout={stdout!r} stderr={stderr!r}")

    # Verify plaintext canaries are absent from transformed IR when --string-enc ran,
    # and absent from the opt -O2 native binary for every lazy-decoded string (eager
    # llvm.global_ctors can be folded by post-pass GlobalOpt; real lyra cc -O2 tests
    # full eager + lazy native binary encryption separately below).
    raw_bytes = artifact.read_bytes()
    all_canaries = PRODUCER_CANARIES if kind == "producer" else IR_CANARIES
    if flags and "--string-enc" in flags:
        transformed_bytes = transformed.read_bytes()
        for canary in all_canaries:
            require(canary not in transformed_bytes,
                    f"{kind}/{profile}/seed-{seed}: plaintext canary leaked into transformed.ll: {canary!r}")
        if "--string-lazy" in flags:
            native_canaries = PRODUCER_CANARIES if kind == "producer" else (
                IR_CANARIES if profile == "all-fourteen-array-lazy" else IR_LAZY_CANARIES
            )
            for canary in native_canaries:
                require(canary not in raw_bytes,
                        f"{kind}/{profile}/seed-{seed}: lazy plaintext canary leaked into opt-O2 native binary: {canary!r}")
    else:
        for canary in all_canaries:
            require(canary in raw_bytes,
                    f"{kind}/{profile}/seed-{seed}: plain baseline missing expected canary: {canary!r}")
    timed_name = "sl_c_taken" if kind == "producer" else "sl_get_taken"
    expect_lazy = bool(flags and "--string-lazy" in flags and cov.get("lazy_strings", 0) > 0)
    evidence = machine_evidence(runner, directory, timed_name, expect_lazy)
    if runner.clang_toolchain is not None:
        output, _ = runner.run(directory, "native-crt-imports", [runner.llvm_bin / ("llvm-readobj" + EXE),
                               "--file-headers", "--coff-imports", artifact], timeout=30, capture=True)
        imports = output.decode("utf-8")
        require("Machine: IMAGE_FILE_MACHINE_AMD64" in imports, "focused artifact is not native AMD64 PE")
        evidence["crt_imports"] = crt_imports(re.findall(r"^\s+Name: (.+)$", imports, re.M),
                                              runner.clang_toolchain.target)
    samples = []
    if cost_runs > 0 and seed == 0 and profile in (
        "plain", "no-passes", "string-eager", "string-lazy", "string-lazy-flatten-branch", "string-lazy-nonlinear-constant"
    ):
        for r_idx in range(cost_runs):
            bout, berr = runner.run(directory, f"timed-{r_idx}", [artifact, "--bench", "4"],
                                    cwd=directory, timeout=60, capture=True)
            require(berr == b"", f"{kind}/{profile}: unexpected bench stderr: {berr!r}")
            m = re.fullmatch(r"work_ns=(\d+) checksum=([0-9a-f]+)", bout.decode("utf-8").strip())
            require(m is not None, f"{kind}/{profile}: invalid bench output: {bout!r}")
            samples.append({"work_ns": int(m.group(1)), "checksum": m.group(2)})
    evidence.update(
        coverage=cov,
        all_coverage=records,
        oracle_stdout=expected_out.decode(),
        native_work_samples=samples,
        median_work_ns=int(statistics.median(s["work_ns"] for s in samples)) if samples else None,
        file_bytes=artifact.stat().st_size,
        artifact=str(artifact.relative_to(runner.output)),
    )
    return evidence

def cc_e2e_probe(runner, directory, prepared, profile, flags, seed=0):
    """Verify real `lyra cc -O2` (Clang -> Lyra -> patched llc) keeps all canaries encrypted."""
    compiler = runner.llvm_bin / ("clang" + EXE)
    compile_flags = [arg for arg in prepared["toolchain"] if arg != "-pthread"]
    obj = directory / "native.o"
    previous = runner.env.get("LYRA_COVERAGE")
    runner.env["LYRA_COVERAGE"] = "1"
    try:
        runner.run(directory, "lyra-cc", [
            runner.lyra, "cc", "--seed", str(seed), *flags, "--keep-temps", "--",
            compiler, *compile_flags, "-O2", "-std=c11",
            *(["-fPIC"] if os.name != "nt" else []),
            "-c", ROOT / "tests/string_lazy.c", "-o", obj,
        ], cwd=directory, timeout=60)
    finally:
        if previous is None:
            runner.env.pop("LYRA_COVERAGE", None)
        else:
            runner.env["LYRA_COVERAGE"] = previous
    outputs = list(directory.rglob("transformed.ll"))
    require(len(outputs) == 1, f"cc/{profile}: expected one retained transformed.ll, got {len(outputs)}")
    out_text = outputs[0].read_text(encoding="utf-8")
    if "--string-lazy" in flags:
        require("@llvm.global_ctors" not in out_text,
                f"cc/{profile}: fully-lazy C module must not emit @llvm.global_ctors")
        require("__lyra_lazy_dec_" in out_text,
                f"cc/{profile}: missing __lyra_lazy_dec_ helper in transformed.ll")
    else:
        require("@llvm.global_ctors" in out_text,
                f"cc/{profile}: eager C module expected @llvm.global_ctors")
        require("__lyra_lazy_dec_" not in out_text,
                f"cc/{profile}: eager mode must not emit __lyra_lazy_dec_")
    artifact = directory / ("native" + EXE)
    runner.run(directory, "link", [compiler, *prepared["toolchain"], obj, prepared["driver"], "-o", artifact],
               cwd=directory, timeout=30)
    stdout, stderr = runner.run(directory, "native-oracle", [artifact], cwd=directory, timeout=30, capture=True)
    require(stdout.replace(b"\r\n", b"\n") == b"string-lazy-producer-ok\n" and stderr == b"",
            f"cc/{profile}: native oracle failed: stdout={stdout!r} stderr={stderr!r}")
    raw_bytes = artifact.read_bytes()
    for canary in PRODUCER_CANARIES:
        require(canary not in raw_bytes,
                f"cc/{profile}: plaintext canary leaked into real lyra cc -O2 binary: {canary!r}")
    runner.run(directory, "native-disassembly", [runner.llvm_bin / ("llvm-objdump" + EXE),
               "--disassemble", "--show-all-symbols", obj], timeout=30)
    disassembly = (directory / "native-disassembly.stdout.log").read_text(encoding="utf-8")
    lazy_retained = bool(re.search(r"<_?__lyra_lazy_dec_[0-9a-f]+__>:", disassembly))
    require(lazy_retained == ("--string-lazy" in flags),
            f"cc/{profile}: unexpected __lyra_lazy_dec_ retention={lazy_retained}")
    return {"lazy_helper_retained": lazy_retained, "file_bytes": artifact.stat().st_size}



def run_suite(runner, *, cost_runs=0):
    """Called after Runner.preflight; no Cargo workload or GNU Rust claim."""
    state, measurements = {}, {}
    runner.report["string_lazy_probe"] = {
        "profiles": PROFILES,
        "seeds": list(SEEDS),
        "native_target": runner.target,
        "scope": "native C/IR only; no Rust GNU target qualification",
        "timing_scope": "50000 calls x 4 rounds hot-path read; includes call/loop/checksum accumulation, "
                        "excludes oracle/startup; no general overhead or secrecy claim",
        "measurements": measurements,
    }
    if not runner.case("string-lazy/setup", lambda directory: state.update(prepare(runner, directory))):
        return
    for kind, prepared in state.items():
        for profile, flags in PROFILES.items():
            for seed in ((0,) if not flags else SEEDS):
                def action(directory, kind=kind, prepared=prepared, profile=profile, flags=flags, seed=seed):
                    result = probe(runner, directory, prepared, kind, profile, flags, seed, cost_runs=cost_runs)
                    baseline = measurements.get(f"{kind}/plain/seed-0")
                    if baseline:
                        require(result["oracle_stdout"] == baseline["oracle_stdout"],
                                "native oracle differs from plain baseline")
                        if result["native_work_samples"] and baseline["native_work_samples"]:
                            require({s["checksum"] for s in result["native_work_samples"]}
                                    == {s["checksum"] for s in baseline["native_work_samples"]},
                                    "timed native checksums differ from plain execution")
                    measurements[f"{kind}/{profile}/seed-{seed}"] = result

                runner.case(f"string-lazy/{kind}/{profile}/seed-{seed}", action)
    for profile in ("string-eager", "string-lazy"):
        flags = PROFILES[profile]
        runner.case(
            f"string-lazy/cc/{profile}/seed-0",
            lambda directory, profile=profile, flags=flags: measurements.__setitem__(
                f"cc/{profile}/seed-0", cc_e2e_probe(runner, directory, state["producer"], profile, flags, 0)
            ),
        )
