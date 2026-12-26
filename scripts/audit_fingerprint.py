#!/usr/bin/env python3
# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Red-team Kerckhoffs anti-fingerprinting audit for Lyra binaries and IR.

Assumes the analyst has Lyra's complete source code and scans compiled binaries
and transformed IR for fixed open-source Lyra signatures:
  1. Literal `lyra` / helper token leaks in symbol tables or disassembly.
  2. Synthetic opaque-symbols regex signature (`^_?[sd]_[0-9a-f]{8}$`).
  3. Fixed RSA-512 `e=65537` (`step == 17/18`) + `264 B`/`328 B` table layout.
  4. Fixed VM geometry: `64 B` (`<< 6`) record stride, `& 15` periodic tag
     cadence, and fixed `<< 16` Klimov-Shamir PC/opcode shift.
  5. Adjacent `256 B` SplitA/SplitB `.rodata` tables satisfying `A[i]^B[i]==i`.
  6. Identical opaque-zero MBA template cloning across functions.
  7. Uniform single-variant `TFunctionU32` (`u + (u^2 | C)`) homogeneity.
  8. Cross-seed structural polymorphism (distinct RSA exponent/table size,
     VM record stride, and symbol sets across seeds 0, 1, 42).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

LYRA_LITERAL_RE = re.compile(
    r"(?:__lyra_[a-z0-9_]+|\blyra_(?:ib_tbl|ic_tbl|ig_tbl|dec_strings|decrypt_strings|"
    r"stack_dec|str_state|outline|merged|vm_a2b|vm_read|vm_write|pf_check|pf_memeq|"
    r"pf_dyneq|flatten)\b|\.lyra\.(?:vm|pf|flatten|merge|ib|ic|ig|str|arr))",
    re.IGNORECASE,
)
SYNTHETIC_HEX_SYM_RE = re.compile(r"^_?[sd]_[0-9a-f]{8}$")
RSA_STEP17_AARCH64_RE = re.compile(r"\bcmp\s+w\d+,\s*#(?:0x11|17)\b")
RSA_STEP17_X86_RE = re.compile(r"\bcmp[lq]?\s+\$(?:0x11|17),|\bcmp\s+e[a-z0-9]+,\s*(?:0x11|17)\b")
RSA_LIMB8_AARCH64_RE = re.compile(r"\bcmp\s+w\d+,\s*#(?:0x8|8|0x9|9)\b")
RSA_LIMB8_X86_RE = re.compile(r"\bcmp[lq]?\s+\$(?:0x8|8|0x9|9),|\bcmp\s+e[a-z0-9]+,\s*(?:0x8|8|0x9|9)\b")
VM_STRIDE64_AARCH64_RE = re.compile(r"\b(?:lsl\s+#6|uxtw\s+#6|sxtw\s+#6)\b")
VM_STRIDE64_X86_RE = re.compile(r"\bshl[lq]?\s+\$0x6,|\bshl\s+[re][a-z0-9]+,\s*6\b")
VM_TAG1023_AARCH64_RE = re.compile(r"\b(?:and|tst)\s+[wx]\d+,\s*[wx]\d+,\s*#0x3ff\b")
VM_TAG1023_X86_RE = re.compile(r"\b(?:and|test)[lq]?\s+\$0x3ff,|\b(?:and|test)\s+[re][a-z0-9]+,\s*0x3ff\b")
KS_SHL16_AARCH64_RE = re.compile(r"\beor\s+w\d+,\s*w\d+,\s*w\d+,\s*lsl\s+#16\b")
KS_SHL16_X86_RE = re.compile(
    r"\b(?:shll\s+\$0x10,\s*(%[a-z0-9]+)\n[^\n]*\bxorl\s+\1,|\bshl\s+(e[a-z0-9]+|r\d+d),\s*16\n[^\n]*\bxor\s+[^\n]*\2\b)"
)
TRAP_LANDMARK_RE = re.compile(r"\b(?:brk\s+#|ud2\b)")


def resolve_llvm_bin(explicit: str | None = None) -> Path:
    if explicit:
        p = Path(explicit)
        if (p / "clang++").exists():
            return p
    for env_key in ("LYRA_LLVM_BIN", "LLVM_SYS_231_PREFIX"):
        val = os.environ.get(env_key)
        if not val:
            continue
        p = Path(val)
        cand = p / "bin" if (p / "bin" / "clang++").exists() else p
        if (cand / "clang++").exists():
            return cand
    raise RuntimeError("Could not locate LYRA_LLVM_BIN / LLVM_SYS_231_PREFIX")


def run_tool(cmd: list[str], env: dict[str, str] | None = None) -> str:
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    if proc.returncode != 0:
        raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stderr[:800]}")
    return proc.stdout


def scan_rodata_split_pairs(blob: bytes) -> dict[str, int]:
    """Scan binary bytes for contiguous 256-byte SplitA/SplitB pairs with A[i]^B[i]==i."""
    n = len(blob)
    adjacent_xor_id = 0
    adjacent_add_id = 0
    stride2_xor_id = 0
    i = 0
    while i + 512 <= n:
        # Fast prefilter on first 4 bytes before full 256-byte verify.
        if (
            (blob[i] ^ blob[i + 256]) == 0
            and (blob[i + 1] ^ blob[i + 257]) == 1
            and (blob[i + 2] ^ blob[i + 258]) == 2
            and (blob[i + 3] ^ blob[i + 259]) == 3
        ):
            if all((blob[i + k] ^ blob[i + 256 + k]) == k for k in range(256)):
                adjacent_xor_id += 1
                i += 512
                continue
        if (
            ((blob[i] + blob[i + 256]) & 0xFF) == 0
            and ((blob[i + 1] + blob[i + 257]) & 0xFF) == 1
            and ((blob[i + 2] + blob[i + 258]) & 0xFF) == 2
            and ((blob[i + 3] + blob[i + 259]) & 0xFF) == 3
        ):
            if all(((blob[i + k] + blob[i + 256 + k]) & 0xFF) == k for k in range(256)):
                adjacent_add_id += 1
                i += 512
                continue
        if (
            (blob[i] ^ blob[i + 1]) == 0
            and (blob[i + 2] ^ blob[i + 3]) == 1
            and (blob[i + 4] ^ blob[i + 5]) == 2
            and (blob[i + 6] ^ blob[i + 7]) == 3
        ):
            if all((blob[i + 2 * k] ^ blob[i + 2 * k + 1]) == k for k in range(256)):
                stride2_xor_id += 1
                i += 512
                continue
        i += 1
    return {
        "adjacent_256b_xor_pairs": adjacent_xor_id,
        "adjacent_256b_add_pairs": adjacent_add_id,
        "stride2_512b_xor_pairs": stride2_xor_id,
    }


def parse_nm_symbols(nm_out: str) -> list[tuple[str, int, str]]:
    """Parse `llvm-nm --print-size` output into (name, size, sym_type)."""
    syms: list[tuple[str, int, str]] = []
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) == 4:
            # addr size type name
            try:
                sz = int(parts[1], 16)
            except ValueError:
                sz = 0
            syms.append((parts[3], sz, parts[2]))
        elif len(parts) == 3:
            # addr type name
            syms.append((parts[2], 0, parts[1]))
    return syms


def split_disasm_functions(disasm: str) -> dict[str, str]:
    funcs: dict[str, list[str]] = {}
    cur: str | None = None
    hdr_re = re.compile(r"^[0-9a-fA-F]+\s+<([^>]+)>:\s*$")
    for line in disasm.splitlines():
        m = hdr_re.match(line)
        if m:
            cur = m.group(1)
            funcs[cur] = []
        elif cur is not None:
            funcs[cur].append(line)
    return {k: "\n".join(v) for k, v in funcs.items()}


def audit_binary(
    binary_path: Path,
    llvm_bin: Path,
    *,
    vm_symbol_hints: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Audit a single compiled binary or object file for open-source Lyra fingerprints."""
    nm_bin = str(llvm_bin / "llvm-nm")
    objdump_bin = str(llvm_bin / "llvm-objdump")
    nm_out = run_tool([nm_bin, "--print-size", "--defined-only", str(binary_path)])
    disasm = run_tool([objdump_bin, "-d", str(binary_path)])
    raw_bytes = binary_path.read_bytes()

    syms = parse_nm_symbols(nm_out)
    sym_names = [s[0] for s in syms]

    lyra_sym_leaks = sorted({name for name in sym_names if LYRA_LITERAL_RE.search(name)})
    lyra_disasm_leaks = sorted(set(LYRA_LITERAL_RE.findall(disasm)))
    synthetic_hex_syms = sorted({name for name in sym_names if SYNTHETIC_HEX_SYM_RE.match(name)})

    # Fixed 264-byte (33*8) or 328-byte (41*8) data symbols in .rodata / local data.
    rsa264_syms = sorted({name for name, sz, st in syms if st in ("r", "R", "d", "D", "s", "S") and sz in (264, 328)})

    # Function-level structural signatures.
    fn_bodies = split_disasm_functions(disasm)
    rsa65537_helper_hits: list[str] = []
    vm_stride64_hits: list[str] = []
    vm_tag1023_hits: list[str] = []
    ks_shl16_hits: list[str] = []
    vm_trap_hits: list[str] = []
    for fname, body in fn_bodies.items():
        has_step17 = bool(RSA_STEP17_AARCH64_RE.search(body) or RSA_STEP17_X86_RE.search(body))
        has_limb8 = bool(RSA_LIMB8_AARCH64_RE.search(body) or RSA_LIMB8_X86_RE.search(body))
        has_mul_loop = ("umulh" in body or "mul\t" in body or "mulq" in body)
        if has_step17 and has_limb8 and has_mul_loop:
            rsa65537_helper_hits.append(fname)

        is_vm_fn = (
            any(h in fname for h in vm_symbol_hints)
            if vm_symbol_hints
            else ("br\tx" in body or "jmpq\t*" in body or "jmp\t*" in body)
        )
        if is_vm_fn:
            if VM_STRIDE64_AARCH64_RE.search(body) or VM_STRIDE64_X86_RE.search(body):
                vm_stride64_hits.append(fname)
            if VM_TAG1023_AARCH64_RE.search(body) or VM_TAG1023_X86_RE.search(body):
                vm_tag1023_hits.append(fname)
            if KS_SHL16_AARCH64_RE.search(body) or KS_SHL16_X86_RE.search(body):
                ks_shl16_hits.append(fname)
            if TRAP_LANDMARK_RE.search(body):
                vm_trap_hits.append(fname)

    split_scan = scan_rodata_split_pairs(raw_bytes)

    return {
        "binary": str(binary_path),
        "defined_symbols": len(syms),
        "lyra_symbol_leaks": lyra_sym_leaks,
        "lyra_disasm_leaks": lyra_disasm_leaks,
        "synthetic_hex_symbols": len(synthetic_hex_syms),
        "synthetic_hex_sample": synthetic_hex_syms[:8],
        "rsa_fixed_264_328_data_syms": len(rsa264_syms),
        "rsa_fixed_65537_helpers": sorted(rsa65537_helper_hits),
        "vm_fixed_stride64_fns": sorted(vm_stride64_hits),
        "vm_fixed_tag1023_fns": sorted(vm_tag1023_hits),
        "vm_fixed_ks_shl16_fns": sorted(ks_shl16_hits),
        "vm_trap_landmark_fns": sorted(vm_trap_hits),
        **split_scan,
    }


def audit_ir_text(ir_text: str) -> dict[str, Any]:
    """Audit transformed LLVM IR for template homogeneity & leaked metadata/labels."""
    lyra_leaks = sorted(set(LYRA_LITERAL_RE.findall(ir_text)))
    hex_syms = sorted(set(re.findall(r"@([sd]_[0-9a-f]{8})\b", ir_text)))

    # Inspect RSA param table lengths: `[N x i64]` constant arrays used by PF.
    pf_table_lens = sorted({
        int(m.group(1))
        for m in re.finditer(r"private unnamed_addr constant \[(\d+) x i64\]", ir_text)
        if 30 <= int(m.group(1)) <= 52
    })
    # Inspect VM bytecode record strides: `[N x [W x i32]]`
    vm_record_words = sorted({
        int(m.group(1))
        for m in re.finditer(r"constant \[\d+ x \[(\d+) x i32\]\]", ir_text)
        if 12 <= int(m.group(1)) <= 32
    })
    # Inspect opaque-zero variant annotations or structural patterns in IR.
    oz_patterns: set[str] = set()
    if re.search(r"lyra\.z\.xr.*?\n.*?lyra\.z\.an.*?\n.*?lyra\.z\.sh.*?\n.*?lyra\.z\.lhs", ir_text):
        oz_patterns.add("v0_xor_add_2and")
    for m in re.finditer(r"%lyra\.z\.v(\d+)\.", ir_text):
        oz_patterns.add(f"v{m.group(1)}")
    # Inspect TFunctionU32 variant diversity in IR via decoder markers/ops.
    tfunc_variants: set[str] = set()
    for m in re.finditer(r"%idx_mix\.v(\d+)", ir_text):
        tfunc_variants.add(f"v{m.group(1)}")
    if not tfunc_variants and re.search(r"mul i32 .*?\n.*?or i32 .*?\n.*?add i32 ", ir_text):
        tfunc_variants.add("v0_add_or_sq")

    return {
        "ir_lyra_leaks": lyra_leaks,
        "ir_synthetic_hex_symbols": len(hex_syms),
        "pf_table_word_counts": pf_table_lens,
        "vm_record_word_strides": vm_record_words,
        "opaque_zero_variants_observed": sorted(oz_patterns),
        "tfunc_variants_observed": sorted(tfunc_variants),
    }


def compile_and_audit(
    lyra_bin: Path,
    llvm_bin: Path,
    *,
    seeds: tuple[int, ...] = (0, 1, 42),
) -> dict[str, Any]:
    """Compile trace_devirt_bench.cpp and v13_telemetry_core.cpp across seeds and audit."""
    env = os.environ.copy()
    env["LYRA_LLVM_BIN"] = str(llvm_bin)
    sdkroot = env.get("SDKROOT")
    if not sdkroot and sys.platform == "darwin":
        sdkroot = run_tool(["xcrun", "--sdk", "macosx", "--show-sdk-path"]).strip()
        env["SDKROOT"] = sdkroot

    results: dict[str, Any] = {"seeds": {}, "cross_seed": {}}
    bench_src = ROOT / "tests/heldout_analysis/trace_devirt_bench.cpp"
    v13_src = ROOT / "tests/heldout_analysis/v13_telemetry_core.cpp"

    with tempfile.TemporaryDirectory(prefix="lyra-fp-audit-") as td:
        tdir = Path(td)
        all_pf_lens: set[int] = set()
        all_vm_strides: set[int] = set()
        all_oz_variants: set[str] = set()
        all_tf_variants: set[str] = set()
        seed_sym_sets: dict[int, set[str]] = {}

        for seed in seeds:
            sdir = tdir / f"seed-{seed}"
            sdir.mkdir()
            # 1. VM-hardened AArch64 ELF (all 5 trace_devirt targets).
            vm_obj = sdir / "td_vm.o"
            vm_ir_in = sdir / "td_vm.in.ll"
            vm_ir_out = sdir / "td_vm.out.ll"
            run_tool(
                [
                    str(llvm_bin / "clang++"),
                    "-target", "aarch64-unknown-linux-gnu",
                    "-O2", "-std=c++20", "-ffreestanding", "-fno-exceptions", "-fno-rtti",
                    "-DLYRA_USE_ANNOTATIONS", f"-I{ROOT / 'include'}",
                    "-S", "-emit-llvm", str(bench_src), "-o", str(vm_ir_in),
                ],
                env=env,
            )
            run_tool(
                [
                    str(lyra_bin), "ir",
                    "--input", str(vm_ir_in), "--output", str(vm_ir_out),
                    "--preset", "vm-hardened", "--strict-annotations",
                    "--seed", str(seed),
                ],
                env=env,
            )
            run_tool(
                [
                    str(llvm_bin / "llc"),
                    "-filetype=obj", "-O2",
                    str(vm_ir_out), "-o", str(vm_obj),
                ],
                env=env,
            )
            vm_bin_rep = audit_binary(
                vm_obj,
                llvm_bin,
                vm_symbol_hints=("td_arx_mix", "td_tier_policy", "td_state_crc", "td_auth_gate", "td_dense_dispatch"),
            )
            vm_ir_rep = audit_ir_text(vm_ir_out.read_text(encoding="utf-8", errors="replace"))

            # 2. Non-VM max-nonlinear AArch64 ELF (v13_telemetry_core + non-VM trace_devirt).
            nvm_obj = sdir / "td_nvm.o"
            nvm_ir_out = sdir / "td_nvm.out.ll"
            run_tool(
                [
                    str(lyra_bin), "ir",
                    "--input", str(vm_ir_in), "--output", str(nvm_ir_out),
                    "--array-encode", "--array-encode-indexed",
                    "--string-enc", "--string-lazy",
                    "--opaque-predicates", "--opaque-predicates-coupled",
                    "--control-flow-flatten", "--flatten-keyed",
                    "--shuffle-blocks", "--shuffle-layout",
                    "--indirect-branch", "--indirect-global", "--indirect-global-extended",
                    "--indirect-call", "--gep-offset", "--gep-dynamic",
                    "--mba-nonlinear", "--constant-blind", "--constant-blind-icmp",
                    "--opaque-symbols", "--seed", str(seed),
                ],
                env=env,
            )
            run_tool(
                [
                    str(llvm_bin / "llc"),
                    "-filetype=obj", "-O2",
                    str(nvm_ir_out), "-o", str(nvm_obj),
                ],
                env=env,
            )
            nvm_bin_rep = audit_binary(nvm_obj, llvm_bin)
            nvm_ir_rep = audit_ir_text(nvm_ir_out.read_text(encoding="utf-8", errors="replace"))

            # 3. Suite v13 host native object via `lyra cc`.
            v13_obj = sdir / "v13_core.o"
            v13_cmd = [
                str(lyra_bin), "cc",
                "--preset", "vm-hardened", "--strict-annotations", "--seed", str(seed),
                "--",
                str(llvm_bin / "clang++"),
                "-std=c++20", "-O2", f"-I{ROOT / 'include'}",
                "-c", str(v13_src), "-o", str(v13_obj),
            ]
            run_tool(v13_cmd, env=env)
            v13_bin_rep = audit_binary(
                v13_obj,
                llvm_bin,
                vm_symbol_hints=("telemetry_route_packet", "telemetry_accumulate_window"),
            )

            # 4 & 5. Windows x86_64-pc-windows-msvc & aarch64-pc-windows-msvc PE/COFF objects.
            coff_reps: dict[str, dict[str, Any]] = {}
            for coff_label, coff_triple in (
                ("win_x64_coff", "x86_64-pc-windows-msvc"),
                ("win_arm64_coff", "aarch64-pc-windows-msvc"),
            ):
                c_in = sdir / f"{coff_label}.in.ll"
                c_out = sdir / f"{coff_label}.out.ll"
                c_obj = sdir / f"{coff_label}.obj"
                run_tool(
                    [
                        str(llvm_bin / "clang++"),
                        "-target", coff_triple,
                        "-O2", "-std=c++20", "-ffreestanding", "-fno-exceptions", "-fno-rtti",
                        "-DLYRA_USE_ANNOTATIONS", f"-I{ROOT / 'include'}",
                        "-S", "-emit-llvm", str(bench_src), "-o", str(c_in),
                    ],
                    env=env,
                )
                run_tool(
                    [
                        str(lyra_bin), "ir",
                        "--input", str(c_in), "--output", str(c_out),
                        "--preset", "vm-hardened", "--strict-annotations",
                        "--seed", str(seed),
                    ],
                    env=env,
                )
                run_tool(
                    [
                        str(llvm_bin / "llc"),
                        "-filetype=obj", "-O2",
                        str(c_out), "-o", str(c_obj),
                    ],
                    env=env,
                )
                coff_reps[coff_label] = audit_binary(
                    c_obj,
                    llvm_bin,
                    vm_symbol_hints=("td_arx_mix", "td_tier_policy", "td_state_crc", "td_auth_gate", "td_dense_dispatch"),
                )

            all_pf_lens.update(vm_ir_rep["pf_table_word_counts"])
            all_pf_lens.update(nvm_ir_rep["pf_table_word_counts"])
            all_vm_strides.update(vm_ir_rep["vm_record_word_strides"])
            all_oz_variants.update(vm_ir_rep["opaque_zero_variants_observed"])
            all_oz_variants.update(nvm_ir_rep["opaque_zero_variants_observed"])
            all_tf_variants.update(nvm_ir_rep["tfunc_variants_observed"])

            nm_out = run_tool([str(llvm_bin / "llvm-nm"), "--defined-only", str(v13_obj)])
            seed_sym_sets[seed] = {ln.split()[-1] for ln in nm_out.splitlines() if ln.split()}

            results["seeds"][str(seed)] = {
                "vm_elf": vm_bin_rep,
                "vm_ir": vm_ir_rep,
                "non_vm_elf": nvm_bin_rep,
                "non_vm_ir": nvm_ir_rep,
                "v13_host_obj": v13_bin_rep,
                **coff_reps,
            }

        results["cross_seed"] = {
            "distinct_pf_table_word_counts": sorted(all_pf_lens),
            "distinct_vm_record_strides": sorted(all_vm_strides),
            "distinct_opaque_zero_variants": sorted(all_oz_variants),
            "distinct_tfunc_variants": sorted(all_tf_variants),
            "v13_seed_symbol_sets_distinct": len({frozenset(s) for s in seed_sym_sets.values()}) == len(seeds),
        }

    return results


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--lyra", required=True, help="Path to lyra executable")
    ap.add_argument("--llvm-bin", default=None, help="Path to prepared LLVM 23.1.6 bin directory")
    ap.add_argument("--seeds", default="0,1,42", help="Comma-separated seeds")
    ap.add_argument("--json-out", default=None, help="Optional JSON output path")
    ap.add_argument("--strict", action="store_true", help="Exit nonzero if any hard fingerprint is detected")
    args = ap.parse_args(argv)

    llvm_bin = resolve_llvm_bin(args.llvm_bin)
    seeds = tuple(int(s.strip()) for s in args.seeds.split(",") if s.strip())
    rep = compile_and_audit(Path(args.lyra), llvm_bin, seeds=seeds)
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")

    # Concise summary table
    print(
        f"{'Seed':>4s} {'Target':<14s} {'LyraLk':>6s} {'HexSym':>6s} {'RSA65537':>8s} "
        f"{'Strd64':>6s} {'Tag1023':>7s} {'Shl16':>5s} {'Traps':>5s} {'SplitTbl':>8s}"
    )
    print("-" * 84)
    hard_failures: list[str] = []
    for seed_s, sdata in rep["seeds"].items():
        for label in ("vm_elf", "non_vm_elf", "v13_host_obj", "win_x64_coff", "win_arm64_coff"):
            d = sdata[label]
            leaks = len(d["lyra_symbol_leaks"]) + len(d["lyra_disasm_leaks"])
            hex_s = d["synthetic_hex_symbols"]
            rsa_h = len(d["rsa_fixed_65537_helpers"])
            st64 = len(d["vm_fixed_stride64_fns"])
            t1023 = len(d["vm_fixed_tag1023_fns"])
            s16 = len(d["vm_fixed_ks_shl16_fns"])
            traps = len(d["vm_trap_landmark_fns"])
            sp256 = (
                d["adjacent_256b_xor_pairs"]
                + d["adjacent_256b_add_pairs"]
                + d["stride2_512b_xor_pairs"]
            )
            print(
                f"{seed_s:>4s} {label:<14s} {leaks:>6d} {hex_s:>6d} {rsa_h:>8d} "
                f"{st64:>6d} {t1023:>7d} {s16:>5d} {traps:>5d} {sp256:>8d}"
            )
            if leaks > 0:
                hard_failures.append(f"seed {seed_s} {label}: lyra leaks={d['lyra_symbol_leaks'] + d['lyra_disasm_leaks']}")
            if hex_s > 0:
                hard_failures.append(f"seed {seed_s} {label}: synthetic hex symbols={hex_s} ({d['synthetic_hex_sample']})")
            if sp256 > 0:
                hard_failures.append(f"seed {seed_s} {label}: split table pairs={sp256}")
            if rsa_h > 0:
                hard_failures.append(f"seed {seed_s} {label}: fixed RSA-65537 helpers={d['rsa_fixed_65537_helpers']}")
            if st64 > 0:
                hard_failures.append(f"seed {seed_s} {label}: fixed 64B VM stride={d['vm_fixed_stride64_fns']}")
            if s16 > 0:
                hard_failures.append(f"seed {seed_s} {label}: fixed << 16 KS shift={d['vm_fixed_ks_shl16_fns']}")
            if label in ("vm_elf", "non_vm_elf", "win_x64_coff", "win_arm64_coff") and traps > 0:
                hard_failures.append(f"seed {seed_s} {label}: crash-oracle trap landmarks={d['vm_trap_landmark_fns']}")

    cs = rep["cross_seed"]
    print("\nCross-seed structural polymorphism:")
    print(f"  PF table word counts   : {cs['distinct_pf_table_word_counts']}")
    print(f"  VM record word strides : {cs['distinct_vm_record_strides']}")
    print(f"  Opaque-zero variants   : {cs['distinct_opaque_zero_variants']}")
    print(f"  TFunctionU32 variants  : {cs['distinct_tfunc_variants']}")
    print(f"  v13 seed syms distinct : {cs['v13_seed_symbol_sets_distinct']}")

    if args.strict:
        if len(cs["distinct_pf_table_word_counts"]) < 2:
            hard_failures.append(f"PF table layout not polymorphic across seeds: {cs['distinct_pf_table_word_counts']}")
        if len(cs["distinct_vm_record_strides"]) < 2:
            hard_failures.append(f"VM record stride not polymorphic across seeds: {cs['distinct_vm_record_strides']}")
        if len(cs["distinct_opaque_zero_variants"]) < 3:
            hard_failures.append(f"Opaque-zero MBA not polymorphic: {cs['distinct_opaque_zero_variants']}")
        if len(cs["distinct_tfunc_variants"]) < 3:
            hard_failures.append(f"TFunctionU32 not polymorphic: {cs['distinct_tfunc_variants']}")
        if not cs["v13_seed_symbol_sets_distinct"]:
            hard_failures.append("v13 seed symbol sets not distinct")
        if hard_failures:
            print("\nSTRICT FINGERPRINT FAILURES:")
            for f in hard_failures:
                print(f"  - {f}")
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
