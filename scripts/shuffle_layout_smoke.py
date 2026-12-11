# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded function-order & pure-DAG instruction layout diversification (--shuffle-blocks --shuffle-layout)."""

import hashlib
import os
import re
import shutil
import statistics

from clang_toolchain import crt_imports
from ci_smoke import (ARRAY_FLAGS, EXE, ROOT, coverage_passes, require)

PROFILES = {
    "plain": None,
    "no-passes": [],
    "shuffle-blocks-only": ["--shuffle-blocks"],
    "shuffle-layout": ["--shuffle-blocks", "--shuffle-layout"],
    "shuffle-layout-flatten-branch": [
        "--shuffle-blocks", "--shuffle-layout", "--control-flow-flatten", "--indirect-branch",
    ],
    "shuffle-layout-nonlinear-constant": [
        "--shuffle-blocks", "--shuffle-layout", "--mba-nonlinear", "--constant-blind",
    ],
    "all-fourteen-array-layout": [*ARRAY_FLAGS, "--shuffle-layout"],
}

SEEDS = (0, 1, 42)
IR_FNS = ("sl_dag_one", "sl_dag_two", "sl_dag_three", "sl_dag_four", "sl_dag_five")
PRODUCER_FNS = ("sl_c_dag_one", "sl_c_dag_two", "sl_c_dag_three", "sl_c_dag_four", "sl_c_dag_five")


def prepare(runner, directory):
    prepared = runner.switch_prepare(directory, "shuffle_layout")
    compiler = runner.llvm_bin / ("clang" + EXE)
    producer = directory / "producer.ll"
    runner.run(directory, "producer-ir", [compiler, *prepared["toolchain"], "-O2", "-std=c11",
               "-S", "-emit-llvm", ROOT / "tests/shuffle_layout.c", "-o", producer], timeout=30)
    text = producer.read_text(encoding="utf-8")
    require(not re.search(r"\b(?:optnone|noinline|volatile)\b", text),
            "optimized C producer must not suppress optimization to manufacture layout DAGs")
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
               *(["-fPIC"] if os.name != "nt" else []), "-DSL_LAY_PRODUCER", "-c",
               ROOT / "tests/shuffle_layout_driver.c", "-o", driver], timeout=30)
    for name in ("opt", "llc", "llvm-objdump", "llvm-size"):
        tool = runner.llvm_bin / (name + EXE)
        output, error = runner.run(directory, name + "-version", [tool, "--version"], timeout=30, capture=True)
        version = (output + error).decode("utf-8", errors="replace")
        require(re.search(r"LLVM version 23\.", version, re.I) is not None,
                f"{name} must come from the prepared LLVM 23 SDK")
        runner.report["versions"]["llvm"][name] = version
    return {"ir": prepared,
            "producer": {"original": producer, "driver": driver, "toolchain": prepared["toolchain"]}}


def check_coverage(kind, profile, flags, records):
    expected_passes = coverage_passes(flags)
    seen = {row["pass"] for row in records}
    require(seen == expected_passes, f"{kind}/{profile}: coverage passes {seen} != {expected_passes}")
    if "--shuffle-blocks" not in flags:
        return {}
    rows = [row for row in records if row["pass"] == "shuffle-blocks"]
    require(len(rows) == 1, f"{kind}/{profile}: expected one shuffle-blocks coverage row")
    row = rows[0]
    if profile == "shuffle-blocks-only":
        require(row["functions_reordered"] == 0 and row["instructions_reordered"] == 0 and row["runs_reordered"] == 0,
                f"{kind}/{profile}: base shuffle-blocks must report zero layout metrics: {row}")
    elif profile == "shuffle-layout":
        require(row["functions_reordered"] >= 2,
                f"{kind}/{profile}: expected >=2 reordered functions, got {row}")
        require(row["instructions_reordered"] >= 4 and row["runs_reordered"] >= 1,
                f"{kind}/{profile}: expected reordered pure DAG instructions, got {row}")
    return row


def extract_symbol_order(disassembly, target_names):
    found = []
    for m in re.finditer(r"^([0-9a-f]+) <_?(" + "|".join(target_names) + r")>:$", disassembly, re.M):
        addr = int(m.group(1), 16)
        name = m.group(2)
        if name not in [n for _, n in found]:
            found.append((addr, name))
    found.sort(key=lambda item: item[0])
    return [name for _, name in found]


def machine_evidence(runner, directory, timed_name, target_names):
    runner.run(directory, "native-disassembly", [runner.llvm_bin / ("llvm-objdump" + EXE),
               "--disassemble", "--show-all-symbols", directory / "native.o"], timeout=30)
    disassembly = (directory / "native-disassembly.stdout.log").read_text(encoding="utf-8")
    obj_order = extract_symbol_order(disassembly, target_names)
    machine = re.search(r"^([0-9a-f]+) <_?" + timed_name + r">:\n"
                        r"(?:\n*\1 <[^>]+>:\n)*(.*?)(?=^[0-9a-f]+ <|\Z)", disassembly, re.M | re.S)
    require(machine is not None, f"native object lost machine-code symbol {timed_name}")
    encoded = re.findall(r"^\s*[0-9a-f]+:\s+((?:(?:[0-9a-f]{8}|[0-9a-f]{2})\s+)+)", machine[2], re.M)
    raw_hex = "".join("".join(raw.split()) for raw in encoded)
    timed_bytes = len(raw_hex) // 2
    require(timed_bytes > 0, f"{timed_name}: no native instruction-byte evidence")
    timed_sha = hashlib.sha256(bytes.fromhex(raw_hex)).hexdigest()[:16]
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
        "timed_code_sha16": timed_sha,
        "object_fn_order": obj_order,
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
        cov = check_coverage(kind, profile, flags, records)
    artifact = runner.native_build(directory, transformed, optimize=True, support_objects=[prepared["driver"]],
                                   toolchain=prepared["toolchain"])
    expected_out = b"shuffle-layout-producer-ok\n" if kind == "producer" else b"shuffle-layout-ir-ok\n"
    stdout, stderr = runner.run(directory, "native-oracle", [artifact], cwd=directory, timeout=30, capture=True)
    require(stdout.replace(b"\r\n", b"\n") == expected_out and stderr == b"",
            f"{kind}/{profile}/seed-{seed}: native oracle failed: stdout={stdout!r} stderr={stderr!r}")
    timed_name = "sl_c_dag_one" if kind == "producer" else "sl_dag_one"
    target_names = PRODUCER_FNS if kind == "producer" else IR_FNS
    evidence = machine_evidence(runner, directory, timed_name, target_names)
    if runner.clang_toolchain is not None:
        output, _ = runner.run(directory, "native-crt-imports", [runner.llvm_bin / ("llvm-readobj" + EXE),
                               "--file-headers", "--coff-imports", artifact], timeout=30, capture=True)
        imports = output.decode("utf-8")
        require("Machine: IMAGE_FILE_MACHINE_AMD64" in imports, "focused artifact is not native AMD64 PE")
        evidence["crt_imports"] = crt_imports(re.findall(r"^\s+Name: (.+)$", imports, re.M),
                                              runner.clang_toolchain.target)
    samples = []
    if cost_runs > 0 and seed == 0 and profile in (
        "plain", "no-passes", "shuffle-blocks-only", "shuffle-layout",
        "shuffle-layout-flatten-branch", "shuffle-layout-nonlinear-constant",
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
    """Verify real `lyra cc -O2` (Clang -> Lyra -> patched llc) retains diversified native function order."""
    compiler = runner.llvm_bin / ("clang" + EXE)
    obj = directory / "native.o"
    previous = runner.env.get("LYRA_COVERAGE")
    runner.env["LYRA_COVERAGE"] = "1"
    try:
        runner.run(directory, "lyra-cc", [
            runner.lyra, "cc", "--seed", str(seed), *flags, "--keep-temps", "--",
            compiler, *prepared["toolchain"], "-O2", "-std=c11",
            *(["-fPIC"] if os.name != "nt" else []),
            "-c", ROOT / "tests/shuffle_layout.c", "-o", obj,
        ], cwd=directory, timeout=60)
    finally:
        if previous is None:
            runner.env.pop("LYRA_COVERAGE", None)
        else:
            runner.env["LYRA_COVERAGE"] = previous
    artifact = directory / ("native" + EXE)
    runner.run(directory, "link", [compiler, *prepared["toolchain"], obj, prepared["driver"], "-o", artifact],
               cwd=directory, timeout=30)
    stdout, stderr = runner.run(directory, "native-oracle", [artifact], cwd=directory, timeout=30, capture=True)
    require(stdout.replace(b"\r\n", b"\n") == b"shuffle-layout-producer-ok\n" and stderr == b"",
            f"cc/{profile}: native oracle failed: stdout={stdout!r} stderr={stderr!r}")
    runner.run(directory, "native-disassembly", [runner.llvm_bin / ("llvm-objdump" + EXE),
               "--disassemble", "--show-all-symbols", obj], timeout=30)
    disassembly = (directory / "native-disassembly.stdout.log").read_text(encoding="utf-8")
    obj_order = extract_symbol_order(disassembly, PRODUCER_FNS)
    return {"object_fn_order": obj_order, "file_bytes": artifact.stat().st_size}


def run_suite(runner, *, cost_runs=0):
    """Called after Runner.preflight; no Cargo workload or GNU Rust claim."""
    state, measurements = {}, {}
    runner.report["shuffle_layout_probe"] = {
        "profiles": PROFILES,
        "seeds": list(SEEDS),
        "native_target": runner.target,
        "scope": "native C/IR only; no Rust GNU target qualification",
        "timing_scope": "50000 calls x 4 rounds; includes call/loop/checksum accumulation, "
                        "excludes oracle/startup; no general overhead or secrecy claim",
        "measurements": measurements,
    }
    if not runner.case("shuffle-layout/setup", lambda directory: state.update(prepare(runner, directory))):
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

                runner.case(f"shuffle-layout/{kind}/{profile}/seed-{seed}", action)

        # Verify actual native object function order actually diversified across seeds vs plain.
        def check_native_diversity(_dir, kind=kind):
            plain_order = measurements[f"{kind}/plain/seed-0"]["object_fn_order"]
            orders = {tuple(measurements[f"{kind}/shuffle-layout/seed-{s}"]["object_fn_order"]) for s in SEEDS}
            require(len(plain_order) == 5, f"{kind}: missing symbols in plain object: {plain_order}")
            require(any(order != tuple(plain_order) for order in orders),
                    f"{kind}: backend did not retain any diversified native function order (plain={plain_order}, seeds={orders})")
            require(len(orders) >= 2,
                    f"{kind}: expected distinct native function orders across seeds 0/1/42, got {orders}")

        runner.case(f"shuffle-layout/{kind}/native-order-retention", check_native_diversity)

    for profile in ("shuffle-blocks-only", "shuffle-layout"):
        flags = PROFILES[profile]
        runner.case(
            f"shuffle-layout/cc/{profile}/seed-0",
            lambda directory, profile=profile, flags=flags: measurements.__setitem__(
                f"cc/{profile}/seed-0", cc_e2e_probe(runner, directory, state["producer"], profile, flags, 0)
            ),
        )
