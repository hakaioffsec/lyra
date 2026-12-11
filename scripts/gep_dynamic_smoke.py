# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded dynamic-index GEP obfuscation (--gep-offset --gep-dynamic) native C/IR qualification."""

import os
import re
import shutil
import statistics

from clang_toolchain import crt_imports
from ci_smoke import (ARRAY_FLAGS, EXE, ROOT, coverage_passes, require)

PROFILES = {
    "plain": None,
    "no-passes": [],
    "gep-const-only": ["--gep-offset"],
    "gep-dynamic": ["--gep-offset", "--gep-dynamic"],
    "gep-dynamic-nonlinear-constant": ["--gep-offset", "--gep-dynamic", "--mba-nonlinear", "--constant-blind"],
    "all-fourteen-array-gep-dynamic": [*ARRAY_FLAGS, "--gep-dynamic"],
}

SEEDS = (0, 1, 42)
IR_CONTROLS = ("gd_unit_i8_neg", "gd_three_terms_neg")


def normalized_body(runner, text, name):
    attributes = dict(re.findall(r"^attributes #(\d+) = \{(.*?)\}$", text, re.M))
    return re.sub(r"#(\d+)", lambda match: attributes[match[1]], runner.gep_function(text, name))

def prepare(runner, directory):
    prepared = runner.switch_prepare(directory, "gep_dynamic")
    compiler = runner.llvm_bin / ("clang" + EXE)
    producer = directory / "producer.ll"
    runner.run(directory, "producer-ir", [compiler, *prepared["toolchain"], "-O2", "-std=c11",
               "-S", "-emit-llvm", ROOT / "tests/gep_dynamic.c", "-o", producer], timeout=30)
    text = producer.read_text(encoding="utf-8")
    require(not re.search(r"\b(?:optnone|noinline|volatile)\b", text),
            "optimized C producer must not suppress optimization to manufacture dynamic GEP candidates")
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
    driver = directory / "producer-driver.o"
    runner.run(directory, "producer-driver", [compiler, *prepared["toolchain"], "-O2", "-std=c11",
               *(["-fPIC"] if os.name != "nt" else []), "-DGD_PRODUCER", "-c",
               ROOT / "tests/gep_dynamic_driver.c", "-o", driver], timeout=30)
    for name in ("opt", "llc", "llvm-objdump", "llvm-size"):
        tool = runner.llvm_bin / (name + EXE)
        output, error = runner.run(directory, name + "-version", [tool, "--version"], timeout=30, capture=True)
        version = (output + error).decode("utf-8", errors="replace")
        require(re.search(r"LLVM version 23\.", version, re.I) is not None,
                f"{name} must come from the prepared LLVM 23 SDK")
        runner.report["versions"]["llvm"][name] = version
    return {"ir": prepared,
            "producer": {"original": producer, "driver": driver, "toolchain": prepared["toolchain"]}}


def check_coverage(runner, kind, profile, flags, original, transformed, records):
    expected_passes = coverage_passes(flags)
    seen = {row["pass"] for row in records}
    require(len(records) == len(expected_passes) and seen == expected_passes,
            f"{kind}/{profile}: missing/extra coverage passes: expected={expected_passes} seen={seen}")
    if "--gep-offset" not in flags:
        return {}
    rows = [row for row in records if row["pass"] == "gep-offset"]
    require(len(rows) == 1, f"{kind}/{profile}: expected one gep-offset coverage record: {rows}")
    row = rows[0]
    require(row["complete"] is True, f"{kind}/{profile}: incomplete gep-offset coverage: {row}")
    require(row["considered"] == row["transformed"] + row["skipped"],
            f"{kind}/{profile}: coverage accounting mismatch: {row}")
    out_text = transformed.read_text(encoding="utf-8")
    if profile == "gep-const-only":
        require(row["dynamic_sites"] == 0 and row["instructions_added"] == row["transformed"] * 2,
                f"{kind}/{profile}: const-only mode must not transform dynamic sites: {row}")
        if kind == "ir":
            require(row["transformed"] == 1 and row.get("skip_reasons", {}).get("dynamic_indices") == 6,
                    f"{kind}/{profile}: expected 1 const site and 6 dynamic skips: {row}")
    elif kind == "ir" and profile != "all-fourteen-array-gep-dynamic":
        require(row["transformed"] == 5 and row["dynamic_sites"] == 4,
                f"{kind}/{profile}: expected 5 transformed (4 dynamic), got {row}")
        require(row.get("skip_reasons", {}).get("unit_stride_zero_offset") == 1
                and row.get("skip_reasons", {}).get("dynamic_term_budget") == 1,
                f"{kind}/{profile}: unexpected negative-control skip reasons: {row}")
        require("!lyra.gep_offset" in out_text,
                f"{kind}/{profile}: missing !lyra.gep_offset metadata in transformed IR")
        if profile == "gep-dynamic":
            orig_text = original.read_text(encoding="utf-8")
            for control in IR_CONTROLS:
                require(normalized_body(runner, out_text, control) == normalized_body(runner, orig_text, control),
                        f"{kind}/{profile}: negative control {control} was unexpectedly modified")
    elif kind == "producer" and profile != "all-fourteen-array-gep-dynamic":
        require(row["dynamic_sites"] >= 2 and row["transformed"] >= 2,
                f"{kind}/{profile}: optimized C producer must transform >=2 dynamic GEP sites: {row}")
    else:
        require(row["dynamic_sites"] >= 0 and row["transformed"] >= 0,
                f"{kind}/{profile}: invalid all-fourteen-array-gep-dynamic accounting: {row}")
    return row


def machine_evidence(runner, directory, timed_name, expect_xor_barrier):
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
    has_xor = bool(re.search(r"\b(?:eor|xor[lqwb]?)\b", body, re.I))
    if expect_xor_barrier:
        require(has_xor, f"{timed_name}: optimized native disassembly lost dynamic GEP XOR decode:\n{body}")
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
        "native_xor_retained": has_xor,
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
        cov = check_coverage(runner, kind, profile, flags, original, transformed, records)
    artifact = runner.native_build(directory, transformed, optimize=True, support_objects=[prepared["driver"]],
                                   toolchain=prepared["toolchain"])
    expected_out = b"gep-dynamic-producer-ok\n" if kind == "producer" else b"gep-dynamic-ir-ok\n"
    stdout, stderr = runner.run(directory, "native-oracle", [artifact], cwd=directory, timeout=30, capture=True)
    require(stdout.replace(b"\r\n", b"\n") == expected_out and stderr == b"",
            f"{kind}/{profile}/seed-{seed}: native oracle failed: stdout={stdout!r} stderr={stderr!r}")
    timed_name = "gd_c_timed" if kind == "producer" else "gd_timed"
    expect_xor = bool(flags and "--gep-dynamic" in flags and profile != "all-fourteen-array-gep-dynamic")
    evidence = machine_evidence(runner, directory, timed_name, expect_xor)
    if runner.clang_toolchain is not None:
        output, _ = runner.run(directory, "native-crt-imports", [runner.llvm_bin / ("llvm-readobj" + EXE),
                               "--file-headers", "--coff-imports", artifact], timeout=30, capture=True)
        imports = output.decode("utf-8")
        require("Machine: IMAGE_FILE_MACHINE_AMD64" in imports, "focused artifact is not native AMD64 PE")
        evidence["crt_imports"] = crt_imports(re.findall(r"^\s+Name: (.+)$", imports, re.M),
                                              runner.clang_toolchain.target)
    samples = []
    if cost_runs > 0 and seed == 0 and profile in (
        "plain", "no-passes", "gep-const-only", "gep-dynamic", "gep-dynamic-nonlinear-constant"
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


def run_suite(runner, *, cost_runs=0):
    """Called after Runner.preflight; no Cargo workload or GNU Rust claim."""
    state, measurements = {}, {}
    runner.report["gep_dynamic_probe"] = {
        "profiles": PROFILES,
        "seeds": list(SEEDS),
        "native_target": runner.target,
        "scope": "native C/IR only; no Rust GNU target qualification",
        "rejected_controls": IR_CONTROLS,
        "timing_scope": "50000 calls x 4 rounds; includes call/loop/checksum accumulation, "
                        "excludes oracle/startup; no general overhead or resistance claim",
        "measurements": measurements,
    }
    if not runner.case("gep-dynamic/setup", lambda directory: state.update(prepare(runner, directory))):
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

                runner.case(f"gep-dynamic/{kind}/{profile}/seed-{seed}", action)
