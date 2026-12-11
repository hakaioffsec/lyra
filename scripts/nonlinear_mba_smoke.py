# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded scalar nonlinear polynomial MBA native C/IR qualification."""

import os
import re
import shutil
import statistics

from clang_toolchain import crt_imports
from ci_smoke import (ARRAY_FLAGS, EXE, ROOT, coverage_passes, require)

PROFILES = {
    "plain": None,
    "no-passes": [],
    "mba": ["--mba"],
    "mba-advanced": ["--mba-advanced"],
    "mba-nonlinear": ["--mba-nonlinear"],
    "mba-nonlinear-constant": ["--mba-nonlinear", "--constant-blind"],
    "mba-nonlinear-branch-call": ["--indirect-branch", "--indirect-call", "--mba-nonlinear"],
    "all-fourteen-array-nonlinear": [
        *(flag for flag in ARRAY_FLAGS if flag not in ("--mba", "--mba-advanced")),
        "--mba-nonlinear",
    ],
}

SEEDS = (0, 1, 42)
IR_FUNCTIONS = ("nl_mba_ops32", "nl_mba_ops64", "nl_mba_widths", "nl_mba_timed")
IR_CONTROLS = ("nl_mba_unproven", "nl_mba_narrow_i7", "nl_mba_wide_i128", "nl_mba_float")
PRODUCER_FUNCTIONS = ("nl_c_mix32", "nl_c_mix64", "nl_c_timed")


def normalized_body(runner, text, name):
    attributes = dict(re.findall(r"^attributes #(\d+) = \{(.*?)\}$", text, re.M))
    return re.sub(r"#(\d+)", lambda match: attributes[match[1]], runner.gep_function(text, name))


def prepare(runner, directory):
    prepared = runner.switch_prepare(directory, "nonlinear_mba")
    canonical = directory / "canonical.ll"
    runner.run(directory, "canonical-ir", [runner.llvm_bin / ("opt" + EXE),
               "-passes=verify", "-S", prepared["original"], "-o", canonical], timeout=30)
    prepared["original"] = canonical
    compiler = runner.llvm_bin / ("clang" + EXE)
    producer = directory / "producer.ll"
    runner.run(directory, "producer-ir", [compiler, *prepared["toolchain"], "-O2", "-std=c11",
               "-S", "-emit-llvm", ROOT / "tests/nonlinear_mba.c", "-o", producer], timeout=30)
    text = producer.read_text(encoding="utf-8")
    require(not re.search(r"\b(?:optnone|noinline|volatile)\b", text),
            "optimized C producer must not manufacture coverage by suppressing optimization")
    driver = directory / "producer-driver.o"
    runner.run(directory, "producer-driver", [compiler, *prepared["toolchain"], "-O2", "-std=c11",
               *(["-fPIC"] if os.name != "nt" else []), "-DNL_MBA_PRODUCER", "-c",
               ROOT / "tests/nonlinear_mba_driver.c", "-o", driver], timeout=30)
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
    if "--mba-nonlinear" not in flags:
        return {}
    rows = [row for row in records if row["pass"] == "mba-nonlinear"]
    require(len(rows) == 1, f"{kind}/{profile}: expected one mba-nonlinear coverage record: {rows}")
    row = rows[0]
    require(row["complete"] is True and row["mode"] == "generated_nonlinear_poly",
            f"{kind}/{profile}: unexpected nonlinear MBA coverage metadata: {row}")
    require(row["degree2_encodes"] == row["transformed"] and row["degree3_inverses"] == row["transformed"],
            f"{kind}/{profile}: degree2/degree3 counts must match transformed sites: {row}")
    require((row["instructions_added"] > 0 if row["transformed"] > 0 else row["instructions_added"] == 0)
            and row["instructions_added"] <= 2048,
            f"{kind}/{profile}: invalid instructions_added: {row}")
    if kind == "ir" and profile != "all-fourteen-array-nonlinear":
        # 5 (ops32) + 5 (ops64) + 5 (widths) + 4 (timed) = 19 eligible sites across 4 functions.
        require(row["transformed"] == 19 and row["functions"] == 4,
                f"{kind}/{profile}: expected 19 transformed sites across 4 functions, got {row}")
        skips = row["skip_reasons"]
        require(skips.get("unproven_operands", 0) == 1 and skips.get("unsupported_width", 0) == 2,
                f"{kind}/{profile}: expected unproven_operands=1 and unsupported_width=2, got {skips}")
        orig_text = original.read_text(encoding="utf-8")
        out_text = transformed.read_text(encoding="utf-8")
        for control in IR_CONTROLS:
            require(normalized_body(runner, out_text, control) == normalized_body(runner, orig_text, control),
                    f"{kind}/{profile}: negative control {control} was unexpectedly modified")
    elif kind == "producer" and profile != "all-fourteen-array-nonlinear":
        require(row["transformed"] > 0 and row["functions"] >= 2,
                f"{kind}/{profile}: producer must transform nonlinear MBA sites: {row}")
    else:
        # all-fourteen-array-nonlinear: VM may select functions before MBA; validate accounting.
        require(row["transformed"] >= 0, f"{kind}/{profile}: negative transformed count: {row}")
    return row


def machine_evidence(runner, directory, names, timed_name):
    runner.run(directory, "native-disassembly", [runner.llvm_bin / ("llvm-objdump" + EXE),
               "--disassemble", "--show-all-symbols", directory / "native.o"], timeout=30)
    disassembly = (directory / "native-disassembly.stdout.log").read_text(encoding="utf-8")
    sizes = {}
    for name in names:
        machine = re.search(r"^([0-9a-f]+) <_?" + name + r">:\n"
                            r"(?:\n*\1 <[^>]+>:\n)*(.*?)(?=^[0-9a-f]+ <|\Z)", disassembly, re.M | re.S)
        require(machine is not None, f"native object lost actual machine-code symbol {name}")
        encoded = re.findall(r"^\s*[0-9a-f]+:\s+((?:(?:[0-9a-f]{8}|[0-9a-f]{2})\s+)+)", machine[2], re.M)
        sizes[name] = sum(len("".join(raw.split())) // 2 for raw in encoded)
        require(sizes[name] > 0, f"{name}: no optimized native instruction-byte evidence")
    output, _ = runner.run(directory, "native-sections", [runner.llvm_bin / ("llvm-size" + EXE),
                           "--format=sysv", "--radix=10", directory / "native.o"], timeout=30, capture=True)
    sections = {}
    for line in output.decode("utf-8").splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[1].isdigit() and fields[2].isdigit():
            sections[fields[0]] = int(fields[1])
    require(bool(sections), "missing optimized native object section-size evidence")
    return {
        "timed_function": timed_name,
        "timed_bytes": sizes[timed_name],
        "native_instruction_bytes_including_padding": sizes,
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
    expected_out = b"nonlinear-mba-producer-ok\n" if kind == "producer" else b"nonlinear-mba-ir-ok\n"
    stdout, stderr = runner.run(directory, "native-oracle", [artifact], cwd=directory, timeout=30, capture=True)
    require(stdout.replace(b"\r\n", b"\n") == expected_out and stderr == b"",
            f"{kind}/{profile}/seed-{seed}: independent native oracle failed: stdout={stdout!r} stderr={stderr!r}")
    names = PRODUCER_FUNCTIONS if kind == "producer" else IR_FUNCTIONS
    timed_name = "nl_c_timed" if kind == "producer" else "nl_mba_timed"
    evidence = machine_evidence(runner, directory, names, timed_name)
    if runner.clang_toolchain is not None:
        output, _ = runner.run(directory, "native-crt-imports", [runner.llvm_bin / ("llvm-readobj" + EXE),
                               "--file-headers", "--coff-imports", artifact], timeout=30, capture=True)
        imports = output.decode("utf-8")
        require("Machine: IMAGE_FILE_MACHINE_AMD64" in imports, "focused artifact is not native AMD64 PE")
        evidence["crt_imports"] = crt_imports(re.findall(r"^\s+Name: (.+)$", imports, re.M),
                                              runner.clang_toolchain.target)
    samples = []
    if cost_runs > 0 and seed == 0 and profile in (
        "plain", "no-passes", "mba", "mba-advanced", "mba-nonlinear", "mba-nonlinear-constant"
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
    runner.report["nonlinear_mba_probe"] = {
        "profiles": PROFILES,
        "seeds": list(SEEDS),
        "native_target": runner.target,
        "scope": "native C/IR only; no Rust GNU target qualification",
        "selected_functions": {"ir": IR_FUNCTIONS, "producer": PRODUCER_FUNCTIONS},
        "rejected_controls": IR_CONTROLS,
        "timing_scope": "100000 direct calls x 4 rounds; includes call/loop/checksum accumulation, "
                        "excludes oracle/startup; no general overhead or resistance claim",
        "measurements": measurements,
    }
    if not runner.case("nonlinear-mba/setup", lambda directory: state.update(prepare(runner, directory))):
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
                        if profile == "mba-nonlinear":
                            require(result["timed_bytes"] > baseline["timed_bytes"],
                                    f"{kind}/{profile}/seed-{seed}: nonlinear MBA timed function did not retain "
                                    f"larger optimized native code ({result['timed_bytes']} <= {baseline['timed_bytes']})")
                        if result["native_work_samples"] and baseline["native_work_samples"]:
                            require({s["checksum"] for s in result["native_work_samples"]}
                                    == {s["checksum"] for s in baseline["native_work_samples"]},
                                    "timed native checksums differ from plain execution")
                    measurements[f"{kind}/{profile}/seed-{seed}"] = result

                runner.case(f"nonlinear-mba/{kind}/{profile}/seed-{seed}", action)
