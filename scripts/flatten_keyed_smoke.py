# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded keyed dispatcher flattening (--control-flow-flatten --flatten-keyed) native C/IR qualification."""

import os
import re
import shutil
import statistics

from clang_toolchain import crt_imports
from ci_smoke import (ARRAY_FLAGS, EXE, ROOT, coverage_passes, require)

PROFILES = {
    "plain": None,
    "no-passes": [],
    "flatten-unkeyed": ["--control-flow-flatten"],
    "flatten-keyed": ["--control-flow-flatten", "--flatten-keyed"],
    "flatten-distributed": ["--control-flow-flatten", "--flatten-keyed", "--flatten-distributed"],
    "flatten-keyed-branch": ["--control-flow-flatten", "--flatten-keyed", "--indirect-branch"],
    "flatten-distributed-branch": [
        "--control-flow-flatten", "--flatten-keyed", "--flatten-distributed", "--indirect-branch",
    ],
    "flatten-keyed-nonlinear-constant": [
        "--control-flow-flatten", "--flatten-keyed", "--mba-nonlinear", "--constant-blind",
    ],
    "all-fourteen-array-keyed": [*ARRAY_FLAGS, "--flatten-keyed"],
}

SEEDS = (0, 1, 42)


def prepare(runner, directory):
    prepared = runner.switch_prepare(directory, "flatten_keyed")
    compiler = runner.llvm_bin / ("clang" + EXE)
    producer = directory / "producer.ll"
    runner.run(directory, "producer-ir", [compiler, *prepared["toolchain"], "-O2", "-std=c11",
               "-S", "-emit-llvm", ROOT / "tests/flatten_keyed.c", "-o", producer], timeout=30)
    text = producer.read_text(encoding="utf-8")
    require(not re.search(r"\b(?:optnone|noinline|volatile)\b", text),
            "optimized C producer must not suppress optimization to manufacture flattened CFGs")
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
               *(["-fPIC"] if os.name != "nt" else []), "-DFK_PRODUCER", "-c",
               ROOT / "tests/flatten_keyed_driver.c", "-o", driver], timeout=30)
    for name in ("opt", "llc", "llvm-objdump", "llvm-size"):
        tool = runner.llvm_bin / (name + EXE)
        output, error = runner.run(directory, name + "-version", [tool, "--version"], timeout=30, capture=True)
        version = (output + error).decode("utf-8", errors="replace")
        require(re.search(r"LLVM version 23\.", version, re.I) is not None,
                f"{name} must come from the prepared LLVM 23 SDK")
        runner.report["versions"]["llvm"][name] = version
    return {"ir": prepared,
            "producer": {"original": producer, "driver": driver, "toolchain": prepared["toolchain"]}}


def check_coverage(kind, profile, flags, transformed, records):
    expected_passes = coverage_passes(flags)
    seen = {row["pass"] for row in records}
    require(seen == expected_passes, f"{kind}/{profile}: coverage passes {seen} != {expected_passes}")
    if "--control-flow-flatten" not in flags:
        return {}
    rows = [row for row in records if row["pass"] == "control-flow-flatten"]
    require(len(rows) == 1, f"{kind}/{profile}: expected one control-flow-flatten coverage row")
    row = rows[0]
    out_text = transformed.read_text(encoding="utf-8")
    if profile == "flatten-unkeyed":
        expected_fns = 3 if kind == "ir" else 2
        require(row["transformed"] == expected_fns,
                f"{kind}/{profile}: expected {expected_fns} flattened fns, got {row}")
        require(row["keyed_functions"] == 0 and row["keyed_transitions"] == 0,
                f"{kind}/{profile}: unkeyed mode must report zero keyed metrics: {row}")
        require("lyra.flatten.key" not in out_text and "lyra.flatten.opaque" not in out_text,
                f"{kind}/{profile}: unkeyed mode must not emit keyed state IR")
    elif "--flatten-keyed" in flags and profile != "all-fourteen-array-keyed":
        expected_fns = 3 if kind == "ir" else 2
        require(row["transformed"] == expected_fns and row["keyed_functions"] == expected_fns,
                f"{kind}/{profile}: expected {expected_fns} keyed flattened fns, got {row}")
        require(row["keyed_transitions"] >= expected_fns * 3,
                f"{kind}/{profile}: expected keyed_transitions >= {expected_fns * 3}, got {row}")
        require("lyra.flatten.key" in out_text and "lyra.flatten.opaque" in out_text,
                f"{kind}/{profile}: missing keyed state IR in transformed.ll")
        if "--flatten-distributed" in flags:
            require(row["dispatchers"] >= expected_fns * 2,
                    f"{kind}/{profile}: expected >= {expected_fns * 2} distributed dispatchers, got {row}")
            require("lyra.flatten.dispatch.0" in out_text and "lyra.flatten.dispatch.1" in out_text,
                    f"{kind}/{profile}: missing distributed dispatcher blocks in transformed.ll")
        else:
            require(row["dispatchers"] == expected_fns,
                    f"{kind}/{profile}: single-hub mode expected {expected_fns} dispatcher(s), got {row}")
    elif profile == "all-fourteen-array-keyed":
        # VM may absorb eligible functions before flattening; verify no malformed accounting.
        require(row["keyed_functions"] == row["transformed"],
                f"{kind}/{profile}: keyed_functions must match transformed count: {row}")
        if row["transformed"] > 0:
            require(row["keyed_transitions"] > 0, f"{kind}/{profile}: missing keyed_transitions: {row}")
    return row


def machine_evidence(runner, directory, timed_name, expect_keyed):
    optimized = (directory / "optimized.ll").read_text(encoding="utf-8")
    asm_retained = bool(re.search(r'call i32 asm "", "=r,0"', optimized))
    runner.run(directory, "native-disassembly", [runner.llvm_bin / ("llvm-objdump" + EXE),
               "--disassemble", "--show-all-symbols", directory / "native.o"], timeout=30)
    disassembly = (directory / "native-disassembly.stdout.log").read_text(encoding="utf-8")
    machine = re.search(r"^([0-9a-f]+) <_?" + timed_name + r">:\n"
                        r"(?:\n*\1 <[^>]+>:\n)*(.*?)(?=^[0-9a-f]+ <|\Z)", disassembly, re.M | re.S)
    require(machine is not None, f"native object lost machine-code symbol {timed_name}")
    body = machine[2]
    encoded = re.findall(r"^\s*[0-9a-f]+:\s+((?:(?:[0-9a-f]{8}|[0-9a-f]{2})\s+)+)", body, re.M)
    timed_bytes = sum(len("".join(raw.split())) // 2 for raw in encoded)
    require(timed_bytes > 0, f"{timed_name}: no native instruction-byte evidence")
    has_mul = bool(re.search(r"\b(?:imull?|mul)\b", body))
    has_xor = bool(re.search(r"\b(?:xorl?|eor)\b", body))
    if expect_keyed:
        require(asm_retained, f"{timed_name}: opt -O2 eliminated keyed tied-register barrier")
        require(has_mul and has_xor,
                f"{timed_name}: optimized native code lost rolling-key mul/xor (mul={has_mul} xor={has_xor})")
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
        "keyed_barrier_retained": asm_retained,
        "native_mul_xor_retained": has_mul and has_xor,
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
        cov = check_coverage(kind, profile, flags, transformed, records)
    artifact = runner.native_build(directory, transformed, optimize=True, support_objects=[prepared["driver"]],
                                   toolchain=prepared["toolchain"])
    expected_out = b"flatten-keyed-producer-ok\n" if kind == "producer" else b"flatten-keyed-ir-ok\n"
    stdout, stderr = runner.run(directory, "native-oracle", [artifact], cwd=directory, timeout=30, capture=True)
    require(stdout.replace(b"\r\n", b"\n") == expected_out and stderr == b"",
            f"{kind}/{profile}/seed-{seed}: native oracle failed: stdout={stdout!r} stderr={stderr!r}")
    timed_name = "fk_c_state_machine" if kind == "producer" else "fk_loop_phi"
    expect_keyed = bool(flags and "--flatten-keyed" in flags and profile != "all-fourteen-array-keyed")
    evidence = machine_evidence(runner, directory, timed_name, expect_keyed)
    if runner.clang_toolchain is not None:
        output, _ = runner.run(directory, "native-crt-imports", [runner.llvm_bin / ("llvm-readobj" + EXE),
                               "--file-headers", "--coff-imports", artifact], timeout=30, capture=True)
        imports = output.decode("utf-8")
        require("Machine: IMAGE_FILE_MACHINE_AMD64" in imports, "focused artifact is not native AMD64 PE")
        evidence["crt_imports"] = crt_imports(re.findall(r"^\s+Name: (.+)$", imports, re.M),
                                              runner.clang_toolchain.target)
    samples = []
    if cost_runs > 0 and seed == 0 and profile in (
        "plain", "no-passes", "flatten-unkeyed", "flatten-keyed",
        "flatten-keyed-branch", "flatten-keyed-nonlinear-constant",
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
    """Verify real `lyra cc -O2` (Clang -> Lyra -> patched llc) for unkeyed vs keyed flattening."""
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
            "-c", ROOT / "tests/flatten_keyed.c", "-o", obj,
        ], cwd=directory, timeout=60)
    finally:
        if previous is None:
            runner.env.pop("LYRA_COVERAGE", None)
        else:
            runner.env["LYRA_COVERAGE"] = previous
    outputs = list(directory.rglob("transformed.ll"))
    require(len(outputs) == 1, f"cc/{profile}: expected one retained transformed.ll, got {len(outputs)}")
    out_text = outputs[0].read_text(encoding="utf-8")
    want_keyed = "--flatten-keyed" in flags
    want_distributed = "--flatten-distributed" in flags
    require(("lyra.flatten.key" in out_text) == want_keyed,
            f"cc/{profile}: unexpected keyed IR presence")
    require(("lyra.flatten.dispatch.1" in out_text) == want_distributed,
            f"cc/{profile}: unexpected distributed dispatcher IR presence")
    artifact = directory / ("native" + EXE)
    runner.run(directory, "link", [compiler, *prepared["toolchain"], obj, prepared["driver"], "-o", artifact],
               cwd=directory, timeout=30)
    stdout, stderr = runner.run(directory, "native-oracle", [artifact], cwd=directory, timeout=30, capture=True)
    require(stdout.replace(b"\r\n", b"\n") == b"flatten-keyed-producer-ok\n" and stderr == b"",
            f"cc/{profile}: native oracle failed: stdout={stdout!r} stderr={stderr!r}")
    return {"keyed_ir_present": "lyra.flatten.key" in out_text, "file_bytes": artifact.stat().st_size}


def run_suite(runner, *, cost_runs=0):
    """Called after Runner.preflight; no Cargo workload or GNU Rust claim."""
    state, measurements = {}, {}
    runner.report["flatten_keyed_probe"] = {
        "profiles": PROFILES,
        "seeds": list(SEEDS),
        "native_target": runner.target,
        "scope": "native C/IR only; no Rust GNU target qualification",
        "timing_scope": "50000 calls x 4 rounds; includes call/loop/checksum accumulation, "
                        "excludes oracle/startup; no general overhead or secrecy claim",
        "measurements": measurements,
    }
    if not runner.case("flatten-keyed/setup", lambda directory: state.update(prepare(runner, directory))):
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

                runner.case(f"flatten-keyed/{kind}/{profile}/seed-{seed}", action)
    for profile in ("flatten-unkeyed", "flatten-keyed", "flatten-distributed"):
        flags = PROFILES[profile]
        runner.case(
            f"flatten-keyed/cc/{profile}/seed-0",
            lambda directory, profile=profile, flags=flags: measurements.__setitem__(
                f"cc/{profile}/seed-0", cc_e2e_probe(runner, directory, state["producer"], profile, flags, 0)
            ),
        )

    def reject_distributed_without_keyed(directory):
        out = directory / "out.ll"
        sentinel = b"untouched-dist-reject"
        out.write_bytes(sentinel)
        stdout, stderr = runner.run(
            directory, "reject-dist",
            [runner.lyra, "ir", "--input", state["ir"]["original"], "--output", out,
             "--control-flow-flatten", "--flatten-distributed"],
            cwd=directory, timeout=30, capture=True, expected_codes=(1, 2),
        )
        diag = (stdout + stderr).decode("utf-8", errors="replace")
        require("--flatten-distributed requires --flatten-keyed" in diag,
                f"unexpected diagnostic: {diag!r}")
        require(out.read_bytes() == sentinel, "rejected --flatten-distributed mutated output")

    runner.case("flatten-keyed/reject-distributed-without-keyed", reject_distributed_without_keyed)
