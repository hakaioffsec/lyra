# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded scalar funnel-shift, min/max, and abs VM intrinsics: native C/IR qualification."""

import json
import os
import re
import shutil
import statistics

from clang_toolchain import crt_imports
from ci_smoke import (ARRAY_ADVANCED_FLAGS, ARRAY_FLAGS, EXE, ROOT,
                      coverage_passes, require, validate_vm_stats)

FIELDS = ("funnel_shift_calls", "minmax_calls", "abs_calls")
FUNCTIONS = ("vm_si_funnel", "vm_si_minmax", "vm_si_abs", "vm_si_timed")
CONTROLS = tuple("vm_si_" + name for name in
                 ("smul_fix", "umul_fix", "vector", "wide", "abs_poison", "sdiv_fix", "overflow", "fabs"))
PRODUCER_FUNCTIONS = ("vm_si_c_rotate", "vm_si_c_minmax", "vm_si_c_abs", "vm_si_c_timed")

BASE_PROFILES = {
    "vm": ["--virtualize"],
    "vm-super": ["--virtualize", "--vm-superinstructions"],
    "vm-diversify": ["--virtualize", "--vm-handler-diversify"],
    "vm-super-diversify": ["--virtualize", "--vm-superinstructions", "--vm-handler-diversify"],
    "vm-mba": ["--virtualize", "--mba"],
    "vm-mba-advanced": ["--virtualize", "--mba-advanced"],
    "vm-constant": ["--virtualize", "--constant-blind"],
    "all-fourteen-array": ARRAY_FLAGS,
    "all-fourteen-array-advanced": ARRAY_ADVANCED_FLAGS,
    "all-fourteen-array-super-diversify": [*ARRAY_FLAGS, "--vm-superinstructions", "--vm-handler-diversify"],
    "all-fourteen-array-advanced-super-diversify": [
        *ARRAY_ADVANCED_FLAGS, "--vm-superinstructions", "--vm-handler-diversify"
    ],
}
PROFILES = {"plain": None, "no-passes": [], **BASE_PROFILES}
INTRINSIC_RE = re.compile(r"\bcall\b[^\n]*@llvm\.(fshl|fshr|smin|smax|umin|umax|abs)\.i(\d+)\(")


def normalized_body(runner, text, name):
    attributes = dict(re.findall(r"^attributes #(\d+) = \{(.*?)\}$", text, re.M))
    return re.sub(r"#(\d+)", lambda match: attributes[match[1]], runner.gep_function(text, name))


def prepare(runner, directory):
    prepared = runner.switch_prepare(directory, "vm_scalar_intrinsics")
    canonical = directory / "canonical.ll"
    runner.run(directory, "canonical-ir", [runner.llvm_bin / ("opt" + EXE),
               "-passes=verify", "-S", prepared["original"], "-o", canonical], timeout=30)
    prepared["original"] = canonical
    compiler = runner.llvm_bin / ("clang" + EXE)
    producer = directory / "producer.ll"
    runner.run(directory, "producer-ir", [compiler, *prepared["toolchain"], "-O2", "-std=c11",
               "-S", "-emit-llvm", ROOT / "tests/vm_scalar_intrinsics.c", "-o", producer], timeout=30)
    text = producer.read_text(encoding="utf-8")
    require(not re.search(r"\b(?:optnone|noinline|volatile)\b", text),
            "optimized C producer must not manufacture coverage by suppressing optimization")
    emitted = {op for op, _ in INTRINSIC_RE.findall(text)}
    require(bool(emitted & {"fshl", "fshr"}) and bool(emitted & {"smin", "smax", "umin", "umax"})
            and "abs" in emitted,
            f"optimized Clang -O2 producer did not emit funnel-shift, min/max, and abs intrinsics: {emitted}")
    driver = directory / "producer-driver.o"
    runner.run(directory, "producer-driver", [compiler, *prepared["toolchain"], "-O2", "-std=c11",
               *(["-fPIC"] if os.name != "nt" else []), "-DVM_SI_PRODUCER", "-c",
               ROOT / "tests/vm_scalar_intrinsics_driver.c", "-o", driver], timeout=30)
    for name in ("opt", "llc", "llvm-objdump", "llvm-size"):
        tool = runner.llvm_bin / (name + EXE)
        output, error = runner.run(directory, name + "-version", [tool, "--version"], timeout=30, capture=True)
        version = (output + error).decode("utf-8", errors="replace")
        require(re.search(r"LLVM version 23\.", version, re.I) is not None,
                f"{name} must come from the prepared LLVM 23 SDK")
        runner.report["versions"]["llvm"][name] = version
    return {"ir": prepared,
            "producer": {"original": producer, "driver": driver, "toolchain": prepared["toolchain"]}}


def coverage(runner, directory, original, transformed, records, flags, producer):
    names = PRODUCER_FUNCTIONS if producer else FUNCTIONS
    super_on = "--vm-superinstructions" in flags
    div_on = "--vm-handler-diversify" in flags
    row = runner.vm_coverage(transformed, records, names, switches=0, cases=0)
    validate_vm_stats(row, super_on, div_on)
    text = transformed.read_text(encoding="utf-8")
    require(".lyra.vm.candidate" not in text, "temporary VM candidate escaped transactional publication")
    if not producer:
        require((row["funnel_shift_calls"], row["minmax_calls"], row["abs_calls"]) == (14, 14, 8),
                f"expected IR intrinsic counts (14, 14, 8), got {row}")
        # Verify llvm.abs(..., false) and llvm.abs(..., true) keep separate handlers.
        abs_body = runner.gep_function(text, "vm_si_abs")
        require(re.search(r"call i32 @llvm\.abs\.i32\(i32 %vm\.value\d*, i1 (?:immarg )?false\)", abs_body) is not None
                and re.search(r"call i32 @llvm\.abs\.i32\(i32 %vm\.value\d*, i1 (?:immarg )?true\)", abs_body) is not None,
                "vm_si_abs must retain separate handlers for i1 false and i1 true immarg flags")
    else:
        require(all(row[field] > 0 for field in FIELDS),
                f"optimized C producer must report positive funnel/minmax/abs counts: {row}")
    for name in names:
        body = runner.gep_function(text, name)
        require(not re.search(r"\bptr\s+@llvm\.(?:fshl|fshr|smin|smax|umin|umax|abs)\.", body),
                f"{name}: scalar intrinsic callee was allocated a pointer register")
        blocks = re.findall(r"^([\w.-]+):[^\n]*\n(.*?)(?=^[\w.-]+:|\Z)", body, re.M | re.S)
        for label, block in blocks:
            calls = INTRINSIC_RE.findall(block)
            if calls:
                require(label.startswith("vm.handler") and not label.startswith("vm.handler.div")
                        and len(calls) == 1,
                        f"{name}: scalar intrinsic must stay a standalone direct-call handler")
    if flags in (["--virtualize"], ["--virtualize", "--vm-superinstructions", "--vm-handler-diversify"]):
        if not producer:
            require(row["considered"] == 12 and row["skipped"] == 8
                    and "module_budget" not in row["skip_reasons"],
                    f"negative controls must reject before the four-function cap: {row}")
            before = original.read_text(encoding="utf-8")
            for name in CONTROLS:
                require(normalized_body(runner, before, name) == normalized_body(runner, text, name),
                        f"{name}: standalone VM altered a rejected control")
        repeated = directory / "repeat"
        repeated.mkdir()
        again, repeated_rows = runner.native_transform(repeated, transformed, flags, 42)
        repeated_vm = [entry for entry in repeated_rows if entry["pass"] == "virtualize"]
        require(len(repeated_vm) == 1 and repeated_vm[0]["transformed"] == 0
                and all(repeated_vm[0].get(field) == 0 for field in FIELDS),
                "repeated application counted intrinsic handlers as new source calls")
        strip_module_id = lambda value: re.sub(r"^; ModuleID = .*\n", "", value, flags=re.M)
        require(strip_module_id(text) == strip_module_id(again.read_text(encoding="utf-8")),
                "repeated virtualization was not a byte-for-byte IR no-op apart from ModuleID")
        runner.run(repeated, "verify", [runner.llvm_bin / ("opt" + EXE), "-passes=verify",
                   "-disable-output", again], timeout=30)
    return {"vm_coverage": row}


def machine_evidence(runner, directory, names, enabled, producer):
    optimized = (directory / "optimized.ll").read_text(encoding="utf-8")
    timed_name = "vm_si_c_timed" if producer else "vm_si_timed"
    timed = runner.gep_function(optimized, timed_name)
    interpreter = ".lyra.vm.bytecode" in timed and bool(re.search(r"\bswitch i32\b", timed))
    if enabled:
        require(interpreter, f"{timed_name}: optimized native workload lost its real VM interpreter")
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
    return {"optimized_interpreter": interpreter, "timed_function": timed_name,
            "native_instruction_bytes_including_padding": sizes, "section_bytes": sections,
            "disassembly": str((directory / "native-disassembly.stdout.log").relative_to(runner.output)),
            "optimized_ir": str((directory / "optimized.ll").relative_to(runner.output))}


def probe(runner, directory, prepared, flags, seed, *, producer=False, cost_runs=0):
    original = directory / "original.ll"
    shutil.copy2(prepared["original"], original)
    transformed, records, evidence = original, [], {}
    if flags is not None:
        transformed, records = runner.native_transform(directory, original, flags, seed)
        require(len(records) == len(coverage_passes(flags))
                and {row["pass"] for row in records} == coverage_passes(flags),
                "missing/extra coverage stage; scalar VM intrinsics are not a separate pass")
    enabled = "--virtualize" in (flags or [])
    if enabled:
        evidence.update(coverage(runner, directory, original, transformed, records, flags, producer))
    else:
        require(".lyra.vm.bytecode" not in transformed.read_text(encoding="utf-8"),
                "plain/no-pass baseline unexpectedly contains VM bytecode")
    artifact = runner.native_build(directory, transformed, optimize=True, support_objects=[prepared["driver"]],
                                   toolchain=prepared["toolchain"])
    output, error = runner.run(directory, "native-oracle", [artifact, "0x123456789abcdef"],
                               cwd=directory, timeout=30, capture=True)
    expected = b"VM scalar intrinsics producer ok\n" if producer else b"VM scalar intrinsics ok\n"
    require(output.replace(b"\r\n", b"\n") == expected and not error,
            f"independent optimized native oracle failed: {output!r}, {error!r}")
    names = PRODUCER_FUNCTIONS if producer else FUNCTIONS
    evidence.update(machine_evidence(runner, directory, names, enabled, producer))
    if runner.clang_toolchain is not None:
        output, _ = runner.run(directory, "native-crt-imports", [runner.llvm_bin / ("llvm-readobj" + EXE),
                               "--file-headers", "--coff-imports", artifact], timeout=30, capture=True)
        imports = output.decode("utf-8")
        require("Machine: IMAGE_FILE_MACHINE_AMD64" in imports, "focused artifact is not native AMD64 PE")
        evidence["crt_imports"] = crt_imports(re.findall(r"^\s+Name: (.+)$", imports, re.M),
                                              runner.clang_toolchain.target)
    samples = []
    for repeat in range(cost_runs):
        output, error = runner.run(directory, f"timed-{repeat}", [artifact, "--bench"],
                                   cwd=directory, timeout=10, capture=True)
        sample = json.loads(output)
        require(not error and sample["calls"] == 2000 and sample["rounds"] == 4
                and type(sample["work_ns"]) is int and sample["work_ns"] > 0
                and type(sample["checksum"]) is int and 0 <= sample["checksum"] <= (1 << 64) - 1,
                "invalid bounded native work micro-cost sample")
        samples.append(sample)
    evidence.update(coverage=records, oracle_stdout=expected.decode(), native_work_samples=samples,
                    median_work_ns=statistics.median(sample["work_ns"] for sample in samples) if samples else None,
                    file_bytes=artifact.stat().st_size, artifact=str(artifact.relative_to(runner.output)))
    return evidence


def run_suite(runner, *, cost_runs=0):
    """Called after Runner.preflight; no Cargo workload or GNU Rust claim."""
    state, measurements = {}, {}
    runner.report["vm_scalar_intrinsics_probe"] = {
        "profiles": PROFILES, "seeds": [0, 1, 42], "native_target": runner.target,
        "scope": "native C/IR only; no Rust GNU target qualification",
        "selected_functions": {"ir": FUNCTIONS, "producer": PRODUCER_FUNCTIONS},
        "rejected_controls_before_selected_functions": CONTROLS,
        "timing_scope": "2000 direct calls x 4 rounds; includes call/loop/checksum accumulation, "
                        "excludes oracle/startup; no general overhead or resistance claim",
        "measurements": measurements,
    }
    if not runner.case("vm-scalar-intrinsics/setup", lambda directory: state.update(prepare(runner, directory))):
        return
    for kind, prepared in state.items():
        for profile, flags in PROFILES.items():
            for seed in ((0,) if not flags else (0, 1, 42)):
                def action(directory):
                    result = probe(runner, directory, prepared, flags, seed,
                                   producer=kind == "producer", cost_runs=cost_runs)
                    baseline = measurements.get(f"{kind}/plain/seed-0")
                    if baseline:
                        require(result["oracle_stdout"] == baseline["oracle_stdout"],
                                "native oracle differs from the plain optimized baseline")
                        if cost_runs:
                            require({sample["checksum"] for sample in result["native_work_samples"]}
                                    == {sample["checksum"] for sample in baseline["native_work_samples"]},
                                    "timed native checksums differ from plain execution")
                    measurements[f"{kind}/{profile}/seed-{seed}"] = result
                runner.case(f"vm-scalar-intrinsics/{kind}/{profile}/seed-{seed}", action)
