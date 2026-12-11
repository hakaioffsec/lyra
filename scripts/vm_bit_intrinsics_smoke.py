# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded scalar bit intrinsics: independent C oracles and optimized native code."""

from collections import Counter
import json
import os
import re
import shutil
import statistics

from clang_toolchain import crt_imports
from ci_smoke import (ARRAY_ADVANCED_FLAGS, ARRAY_FLAGS, EXE, GEP_ADVANCED_FLAGS,
                      GEP_FLAGS, GLOBAL_ADVANCED_FLAGS, GLOBAL_FLAGS, ROOT,
                      VM_SWITCH_PROFILES, coverage_passes, require)

WIDTHS = (1, 7, 8, 13, 16, 32, 48, 64)
FIELDS = ("bswap_calls", "bitreverse_calls", "ctpop_calls")
FUNCTIONS = ("vm_bits_bswap", "vm_bits_reverse", "vm_bits_popcount", "vm_bits_effects")
PRODUCER_CONTROLS = ("vm_producer_bswap", "vm_producer_reverse", "vm_producer_popcount")
PRODUCER_SELECTED = ("vm_producer_pair",)
PRODUCER_FUNCTIONS = (*PRODUCER_CONTROLS, *PRODUCER_SELECTED)
CONTROLS = tuple("vm_bits_" + name for name in
                 ("ctlz", "cttz", "vector", "wide", "poison", "undef", "unsafe", "memory", "fp", "overflow"))
SHAPES = {
    FUNCTIONS[0]: {("bswap", width) for width in (16, 32, 48, 64)},
    FUNCTIONS[1]: {("bitreverse", width) for width in WIDTHS},
    FUNCTIONS[2]: {("ctpop", width) for width in WIDTHS},
    FUNCTIONS[3]: {(operation, 64) for operation in ("bswap", "bitreverse", "ctpop")},
    PRODUCER_FUNCTIONS[0]: {("bswap", 64)},
    PRODUCER_FUNCTIONS[1]: {("bitreverse", 64)},
    PRODUCER_FUNCTIONS[2]: {("ctpop", 64)},
    PRODUCER_FUNCTIONS[3]: {("bswap", 32), ("bitreverse", 32), ("ctpop", 64)},
}
BASE_PROFILES = {
    "vm": ["--virtualize"],
    **{name: flags for name, flags in VM_SWITCH_PROFILES.items()
       if name != "virtualize" and "--vm-superinstructions" not in flags},
    "all-twelve-gep": GEP_FLAGS, "all-twelve-gep-advanced": GEP_ADVANCED_FLAGS,
    "all-thirteen-global": GLOBAL_FLAGS, "all-thirteen-global-advanced": GLOBAL_ADVANCED_FLAGS,
    "all-fourteen-array": ARRAY_FLAGS, "all-fourteen-array-advanced": ARRAY_ADVANCED_FLAGS,
}
PROFILES = {"plain": None, "no-passes": [], **BASE_PROFILES,
            **{name + "-super": [*flags, "--vm-superinstructions"] for name, flags in BASE_PROFILES.items()}}
CALL = re.compile(r"\bcall\b[^\n]*@llvm\.(bswap|bitreverse|ctpop)\.i(\d+)\(")


def intrinsic_calls(text):
    return Counter((operation, int(width)) for operation, width in CALL.findall(text))


def normalized_body(runner, text, name):
    attributes = dict(re.findall(r"^attributes #(\d+) = \{(.*?)\}$", text, re.M))
    return re.sub(r"#(\d+)", lambda match: attributes[match[1]], runner.gep_function(text, name))


def prepare(runner, directory):
    # Use the same SDK/CRT flags and separate C-object convention as the native
    # switch fixtures. All lowering is the prepared SDK's opt and patched llc.
    prepared = runner.switch_prepare(directory, "vm_bit_intrinsics")
    canonical = directory / "canonical.ll"
    runner.run(directory, "canonical-ir", [runner.llvm_bin / ("opt" + EXE),
               "-passes=verify", "-S", prepared["original"], "-o", canonical], timeout=30)
    prepared["original"] = canonical
    compiler = runner.llvm_bin / ("clang" + EXE)
    producer = directory / "producer.ll"
    runner.run(directory, "producer-ir", [compiler, *prepared["toolchain"], "-O2", "-std=c11",
               "-S", "-emit-llvm", ROOT / "tests/vm_bit_intrinsics.c", "-o", producer], timeout=30)
    text = producer.read_text(encoding="utf-8")
    require(not re.search(r"\b(?:optnone|noinline|volatile)\b", text),
            "optimized C producer must not manufacture coverage by suppressing optimization")
    for name in PRODUCER_FUNCTIONS:
        require(intrinsic_calls(runner.gep_function(text, name)) == Counter({shape: 1 for shape in SHAPES[name]}),
                f"{name}: optimized Clang did not emit the exact expected scalar intrinsic forms")
    driver = directory / "producer-driver.o"
    runner.run(directory, "producer-driver", [compiler, *prepared["toolchain"], "-O2", "-std=c11",
               *(["-fPIC"] if os.name != "nt" else []), "-DVM_BITS_PRODUCER", "-c",
               ROOT / "tests/vm_bit_intrinsics_driver.c", "-o", driver], timeout=30)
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
    names = PRODUCER_SELECTED if producer else FUNCTIONS
    expected = (1, 1, 1) if producer else (5, 9, 10)
    row = runner.vm_coverage(transformed, records, names, switches=0, cases=0)
    require(tuple(row.get(field) for field in FIELDS) == expected,
            f"expected successful original intrinsic source counts {expected}, got {row}")
    require(all(type(row[field]) is int and row[field] >= 0 for field in FIELDS)
            and sum(row[field] for field in FIELDS) <= row["bytecode_records"],
            "source intrinsic counters must fit the emitted operation records")
    text = transformed.read_text(encoding="utf-8")
    slots, bytecode, handlers = {}, {}, {}
    for name, count in re.findall(r"^@(\w+)\.lyra\.vm\.bytecode\s*=\s*[^\n]*?\[(\d+) x \[16 x i32\]\]", text, re.M):
        bytecode[name] = int(count) * 64
    require(set(bytecode) == set(names) and sum(bytecode.values()) == row["bytecode_records"] * 64,
            "actual bytecode arrays disagree with successful record accounting")
    for name in names:
        body = runner.gep_function(text, name)
        calls = intrinsic_calls(body)
        require(calls == Counter({shape: 1 for shape in SHAPES[name]}),
                f"{name}: handlers must separate intrinsic/type shapes and share equivalent source calls: {calls}")
        require(not re.search(r"\bptr\s+@llvm\.(?:bswap|bitreverse|ctpop)\.", body),
                f"{name}: intrinsic callee was allocated a pointer register")
        blocks = re.findall(r"^([\w.-]+):[^\n]*\n(.*?)(?=^[\w.-]+:|\Z)", body, re.M | re.S)
        handlers[name] = sum(label.startswith(("vm.handler", "vm.super.")) for label, _ in blocks)
        for label, block in blocks:
            if intrinsic_calls(block):
                require(label.startswith("vm.handler") and sum(intrinsic_calls(block).values()) == 1,
                        f"{name}: intrinsic operation must remain a standalone direct-call handler")
        slots[name] = sum(int(count) for count in re.findall(
            r"%vm\.registers[\w.]* = alloca \[(\d+) x (?:i\d+|ptr)\]", body))
        require(0 < slots[name] <= 256 and 0 < bytecode[name] <= 512 * 64
                and 0 < handlers[name] <= 512, f"{name}: actual VM arrays/handlers exceeded per-function bounds")
    require(sum(slots.values()) == row["register_slots"] and sum(handlers.values()) == row["handlers"],
            "actual register slots or dispatch handlers disagree with VM coverage")
    require(".lyra.vm.candidate" not in text, "temporary VM candidate escaped transactional publication")
    if not producer and "--vm-superinstructions" in flags:
        require(row["superinstructions"] > 0 and row["superinstruction_handlers"] > 0,
                "bounded arithmetic/compare pairs around intrinsic boundaries failed to fuse")
    if flags in (["--virtualize"], ["--virtualize", "--vm-superinstructions"]):
        require(row["considered"] == (4 if producer else 14)
                and row["skipped"] == (3 if producer else 10)
                and "module_budget" not in row["skip_reasons"],
                "unsupported controls must be rejected before, not hidden behind, the four-function cap")
        if producer:
            # The ordinary one-operation wrappers compile to two instructions.
            # They must stay below the unchanged four-instruction VM floor.
            require(row["skip_reasons"] == {"instruction_budget": 3},
                    f"small C wrappers must remain instruction-floor controls: {row}")
        before = original.read_text(encoding="utf-8")
        for name in (PRODUCER_CONTROLS if producer else CONTROLS):
            require(normalized_body(runner, before, name) == normalized_body(runner, text, name),
                    f"{name}: standalone VM changed a rejected control")
        repeated = directory / "repeat"
        repeated.mkdir()
        again, repeated_rows = runner.native_transform(repeated, transformed, flags, 42)
        repeated_vm = [entry for entry in repeated_rows if entry["pass"] == "virtualize"]
        require(len(repeated_vm) == 1 and repeated_vm[0]["transformed"] == 0
                and all(repeated_vm[0].get(field) == 0 for field in FIELDS),
                "repeated application counted handlers as new source operations")
        strip_module_id = lambda value: re.sub(r"^; ModuleID = .*\n", "", value, flags=re.M)
        require(strip_module_id(text) == strip_module_id(again.read_text(encoding="utf-8")),
                "repeated virtualization was not a byte-for-byte IR no-op apart from ModuleID")
        runner.run(repeated, "verify", [runner.llvm_bin / ("opt" + EXE), "-passes=verify",
                   "-disable-output", again], timeout=30)
    return {"vm_coverage": row, "register_slots_by_function": slots,
            "bytecode_bytes_by_function": bytecode, "handlers_by_function": handlers}


def machine_evidence(runner, directory, names, enabled, producer):
    optimized = (directory / "optimized.ll").read_text(encoding="utf-8")
    timed_name = "vm_producer_pair" if producer else "vm_bits_effects"
    timed = runner.gep_function(optimized, timed_name)
    interpreter = ".lyra.vm.bytecode" in timed and bool(re.search(r"\bswitch i32\b", timed))
    if enabled:
        require(interpreter, f"{timed_name}: optimized native workload lost its real VM interpreter")
    output, _ = runner.run(directory, "native-disassembly", [runner.llvm_bin / ("llvm-objdump" + EXE),
                           "--disassemble", "--show-all-symbols", directory / "native.o"], timeout=30, capture=True)
    disassembly = output.decode("utf-8")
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
                "missing/extra coverage stage; VM fusion and bit intrinsics are not separate passes")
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
    expected = b"VM bit producer ok\n" if producer else b"VM bit intrinsics ok\n"
    require(output.replace(b"\r\n", b"\n") == expected and not error,
            f"independent optimized native bit/ABI/reached-effect oracle failed: {output!r}, {error!r}")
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
        require(not error and sample["calls"] == 2000 and sample["rounds"] == (0 if producer else 3)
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
    runner.report["vm_bit_intrinsics_probe"] = {
        "profiles": PROFILES, "seeds": [0, 1, 42], "native_target": runner.target,
        "scope": "native C/IR only; no Rust GNU target qualification",
        "source_call_counts": {"ir": dict(zip(FIELDS, (5, 9, 10))), "producer": dict(zip(FIELDS, (1, 1, 1)))},
        "selected_functions": {"ir": FUNCTIONS, "producer": PRODUCER_SELECTED},
        "producer_instruction_floor_controls": PRODUCER_CONTROLS,
        "rejected_controls_before_selected_functions": CONTROLS,
        "timing_scope": "2000 direct calls: IR effects with three rounds and callbacks, or C producer pair; "
                        "includes call/loop/checksum accumulation, excludes oracle/startup; no speedup claim",
        "measurements": measurements,
    }
    if not runner.case("vm-bit-intrinsics/setup", lambda directory: state.update(prepare(runner, directory))):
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
                runner.case(f"vm-bit-intrinsics/{kind}/{profile}/seed-{seed}", action)
