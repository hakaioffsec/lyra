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
import platform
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
INDBR_INSN_RE = re.compile(r"\b(?:br\s+x\d+|jmpq?\s+\*)")
ANOMALOUS_LYRA_SECTION_RE = re.compile(r"(?:\.lyra(?:\.|$)|__lyra_)", re.IGNORECASE)
ALLOWED_OPTIN_SECTION_RE = re.compile(r"(?:\.text\.lyra\.preinit\b|__lyra_preinit\b)", re.IGNORECASE)
UNWIND_SECTION_NAMES = frozenset({
    ".eh_frame",
    ".eh_frame_hdr",
    "__eh_frame",
    "__unwind_info",
    ".pdata",
    ".xdata",
})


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


def parse_section_names(readobj_sections_out: str) -> list[str]:
    """Extract section names from `llvm-readobj --sections` output across ELF, Mach-O, and COFF."""
    names: list[str] = []
    # Matches `Name: .text (2E 74 ...)` (ELF/COFF) and `Name: __text (5F 5F ...)` (Mach-O).
    sec_re = re.compile(r"^\s*Name:\s*([^\s(]+)")
    for line in readobj_sections_out.splitlines():
        m = sec_re.match(line)
        if m:
            name = m.group(1).strip()
            if name and name != "(0)":
                names.append(name)
    return names


def classify_section_metadata(section_names: list[str]) -> dict[str, list[str]]:
    """Identify anomalous Lyra sections and present unwind metadata sections."""
    anomalous = sorted({
        s for s in section_names
        if ANOMALOUS_LYRA_SECTION_RE.search(s) and not ALLOWED_OPTIN_SECTION_RE.search(s)
    })
    unwind = sorted({s for s in section_names if s in UNWIND_SECTION_NAMES})
    return {
        "anomalous_lyra_sections": anomalous,
        "unwind_sections": unwind,
    }


def scan_rodata_lyra_leaks(raw_bytes: bytes) -> list[str]:
    """Scan raw binary bytes for leaked ASCII open-source Lyra identifiers/markers."""
    ascii_text = raw_bytes.decode("latin-1")
    return sorted(set(LYRA_LITERAL_RE.findall(ascii_text)))


def _has_local_rsa65537_loop(body: str, window: int = 80) -> bool:
    """Return True if a compact <=`window`-line slice contains step-17, limb-8/9, and wide mul."""
    lines = body.splitlines()
    for idx, line in enumerate(lines):
        if RSA_STEP17_AARCH64_RE.search(line) or RSA_STEP17_X86_RE.search(line):
            lo = max(0, idx - window)
            hi = min(len(lines), idx + window + 1)
            chunk = "\n".join(lines[lo:hi])
            has_limb8 = bool(RSA_LIMB8_AARCH64_RE.search(chunk) or RSA_LIMB8_X86_RE.search(chunk))
            has_mul = ("umulh" in chunk or "mul\t" in chunk or "mulq" in chunk)
            if has_limb8 and has_mul:
                return True
    return False


def count_disasm_instructions_and_indbr(disasm: str) -> tuple[int, int]:
    """Count total disassembled instructions and indirect-branch instructions."""
    insn_re = re.compile(r"^\s*[0-9a-fA-F]+:\s+[0-9a-fA-F ]+\t")
    total = 0
    indbr = 0
    for line in disasm.splitlines():
        if insn_re.match(line):
            total += 1
            if INDBR_INSN_RE.search(line):
                indbr += 1
    return total, indbr


def audit_binary(
    binary_path: Path,
    llvm_bin: Path,
    *,
    vm_symbol_hints: tuple[str, ...] = (),
    scan_all_traps: bool = False,
) -> dict[str, Any]:
    """Audit a single compiled binary, shared library, or object file for Lyra fingerprints."""
    nm_bin = str(llvm_bin / "llvm-nm")
    objdump_bin = str(llvm_bin / "llvm-objdump")
    readobj_bin = str(llvm_bin / "llvm-readobj")
    # Stripped binaries (ELF/PE) may have empty symtabs; handle non-fatal llvm-nm output cleanly.
    nm_proc = subprocess.run(
        [nm_bin, "--print-size", "--defined-only", str(binary_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    nm_out = nm_proc.stdout if nm_proc.returncode == 0 else ""
    ext_proc = subprocess.run(
        [nm_bin, "--extern-only", "--defined-only", str(binary_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    ext_out = ext_proc.stdout if ext_proc.returncode == 0 else ""
    disasm = run_tool([objdump_bin, "-d", str(binary_path)])
    sec_out = run_tool([readobj_bin, "--sections", str(binary_path)])
    raw_bytes = binary_path.read_bytes()

    syms = parse_nm_symbols(nm_out)
    sym_names = [s[0] for s in syms]
    ext_names = [ln.split()[-1] for ln in ext_out.splitlines() if ln.split()]

    lyra_sym_leaks = sorted({name for name in sym_names if LYRA_LITERAL_RE.search(name)})
    lyra_disasm_leaks = sorted(set(LYRA_LITERAL_RE.findall(disasm)))
    exported_lyra_leaks = sorted({name for name in ext_names if LYRA_LITERAL_RE.search(name)})
    exported_hex_syms = sorted({name for name in ext_names if SYNTHETIC_HEX_SYM_RE.match(name)})
    synthetic_hex_syms = sorted({name for name in sym_names if SYNTHETIC_HEX_SYM_RE.match(name)})
    sec_meta = classify_section_metadata(parse_section_names(sec_out))
    rodata_leaks = scan_rodata_lyra_leaks(raw_bytes)
    total_insns, total_indbr = count_disasm_instructions_and_indbr(disasm)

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
        is_vm_fn = (
            any(h in fname for h in vm_symbol_hints)
            if vm_symbol_hints
            else ("br\tx" in body or "jmpq\t*" in body or "jmp\t*" in body)
        )
        has_indbr = ("br\tx" in body or "jmpq\t*" in body or "jmp\t*" in body)
        # Detect legacy fixed e=65537 Montgomery helpers: a compact <=80-line window
        # in a non-VM, indirect-branch-free function combining step==17, limb==8/9,
        # and wide multiply (stripped binaries can merge VM opcode 0x11 checks into
        # an adjacent exported symbol).
        if not is_vm_fn and not has_indbr and _has_local_rsa65537_loop(body):
            rsa65537_helper_hits.append(fname)
        if is_vm_fn:
            if VM_STRIDE64_AARCH64_RE.search(body) or VM_STRIDE64_X86_RE.search(body):
                vm_stride64_hits.append(fname)
            if VM_TAG1023_AARCH64_RE.search(body) or VM_TAG1023_X86_RE.search(body):
                vm_tag1023_hits.append(fname)
            if KS_SHL16_AARCH64_RE.search(body) or KS_SHL16_X86_RE.search(body):
                ks_shl16_hits.append(fname)
            if TRAP_LANDMARK_RE.search(body):
                vm_trap_hits.append(fname)
        elif scan_all_traps and TRAP_LANDMARK_RE.search(body):
            vm_trap_hits.append(fname)

    # For fully stripped binaries where objdump may emit no <fn> headers, still scan raw disasm.
    if scan_all_traps and not fn_bodies and TRAP_LANDMARK_RE.search(disasm):
        vm_trap_hits.append("<stripped:.text>")

    split_scan = scan_rodata_split_pairs(raw_bytes)

    return {
        "binary": str(binary_path),
        "size_bytes": len(raw_bytes),
        "total_instructions": total_insns,
        "total_indirect_branches": total_indbr,
        "defined_symbols": len(syms),
        "lyra_symbol_leaks": lyra_sym_leaks,
        "lyra_disasm_leaks": lyra_disasm_leaks,
        "exported_lyra_leaks": exported_lyra_leaks,
        "exported_synthetic_hex_syms": exported_hex_syms,
        "rodata_lyra_leaks": rodata_leaks,
        "anomalous_lyra_sections": sec_meta["anomalous_lyra_sections"],
        "unwind_sections": sec_meta["unwind_sections"],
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


def _find_tool(llvm_bin: Path, stem: str) -> Path | None:
    for cand in (llvm_bin / stem, llvm_bin / f"{stem}.exe"):
        if cand.is_file():
            return cand
    return None


def _sdk_has_full_lto(llvm_bin: Path) -> bool:
    receipt = llvm_bin.parent / ".lyra-llvm-sdk.json"
    if not receipt.is_file():
        return False
    try:
        data = json.loads(receipt.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    return bool(data.get("lto"))


def compile_and_audit(
    lyra_bin: Path,
    llvm_bin: Path,
    *,
    seeds: tuple[int, ...] = (0, 1, 42),
    audit_linked: bool = True,
) -> dict[str, Any]:
    """Compile trace_devirt_bench.cpp and v13_telemetry_core.cpp across seeds and audit."""
    env = os.environ.copy()
    env["LYRA_LLVM_BIN"] = str(llvm_bin)
    env["LLVM_SYS_231_PREFIX"] = str(llvm_bin.parent)
    sdkroot = env.get("SDKROOT")
    if not sdkroot and sys.platform == "darwin":
        sdkroot = run_tool(["xcrun", "--sdk", "macosx", "--show-sdk-path"]).strip()
        env["SDKROOT"] = sdkroot

    ld_lld = _find_tool(llvm_bin, "ld.lld")
    lld_link = _find_tool(llvm_bin, "lld-link")
    llvm_strip = _find_tool(llvm_bin, "llvm-strip")
    host_sys = platform.system()
    has_full_lto = _sdk_has_full_lto(llvm_bin) and (
        (_find_tool(llvm_bin, "ld64.lld") is not None) if host_sys == "Darwin"
        else (lld_link is not None if host_sys == "Windows" else ld_lld is not None)
    )

    results: dict[str, Any] = {
        "audit_linked": audit_linked,
        "has_full_lto_sdk": has_full_lto,
        "seeds": {},
        "cross_seed": {},
    }
    bench_src = ROOT / "tests/heldout_analysis/trace_devirt_bench.cpp"
    v13_src = ROOT / "tests/heldout_analysis/v13_telemetry_core.cpp"
    v13_frame_src = ROOT / "tests/heldout_analysis/v13_telemetry_frame.cpp"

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
                    "-target", "aarch64-unknown-linux-gnu", "-fPIC",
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
                    "-filetype=obj", "-relocation-model=pic", "-O2",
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
                    "-filetype=obj", "-relocation-model=pic", "-O2",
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

            linked_reps: dict[str, dict[str, Any]] = {}
            lto_retention: dict[str, Any] | None = None
            td_exports = (
                "td_arx_mix", "td_tier_policy", "td_state_crc",
                "td_auth_gate", "td_dense_dispatch",
            )
            if audit_linked:
                # 6 & 7. Linked & stripped AArch64 ELF shared libraries (.so) via ld.lld.
                if ld_lld is not None:
                    for lbl, src_obj, hints in (
                        ("vm_elf_so", vm_obj, td_exports),
                        ("non_vm_elf_so", nvm_obj, ()),
                    ):
                        so_path = sdir / f"{lbl}.so"
                        run_tool(
                            [str(ld_lld), "-shared", "--gc-sections", "-o", str(so_path), str(src_obj)],
                            env=env,
                        )
                        if llvm_strip is not None:
                            run_tool([str(llvm_strip), "--strip-unneeded", str(so_path)], env=env)
                        linked_reps[lbl] = audit_binary(
                            so_path, llvm_bin, vm_symbol_hints=hints, scan_all_traps=True,
                        )

                # 8 & 9. Linked & stripped Windows x64 and ARM64 PE/COFF DLLs via lld-link.
                if lld_link is not None:
                    for lbl, obj_name in (
                        ("win_x64_dll", "win_x64_coff.obj"),
                        ("win_arm64_dll", "win_arm64_coff.obj"),
                    ):
                        dll_path = sdir / f"{lbl}.dll"
                        exp_flags = [f"/export:{sym}" for sym in td_exports]
                        run_tool(
                            [
                                str(lld_link), "/dll", "/noentry", "/nodefaultlib", "/opt:ref",
                                *exp_flags, f"/out:{dll_path}", str(sdir / obj_name),
                            ],
                            env=env,
                        )
                        linked_reps[lbl] = audit_binary(
                            dll_path, llvm_bin, vm_symbol_hints=td_exports, scan_all_traps=True,
                        )

                # 10. Linked & stripped host native shared library (Mach-O dylib / ELF so)
                # for multi-TU C++20 v13_telemetry_core + v13_telemetry_frame.
                if host_sys in ("Darwin", "Linux"):
                    v13_frame_obj = sdir / "v13_frame.o"
                    run_tool(
                        [
                            str(lyra_bin), "cc",
                            "--preset", "vm-hardened", "--strict-annotations", "--seed", str(seed + 1),
                            "--",
                            str(llvm_bin / "clang++"),
                            "-std=c++20", "-O2", "-fPIC", f"-I{ROOT / 'include'}",
                            "-c", str(v13_frame_src), "-o", str(v13_frame_obj),
                        ],
                        env=env,
                    )
                    ext = "dylib" if host_sys == "Darwin" else "so"
                    host_lib = sdir / f"v13_host.{ext}"
                    link_flag = "-dynamiclib" if host_sys == "Darwin" else "-shared"
                    run_tool(
                        [
                            str(llvm_bin / "clang++"), link_flag, "-O2",
                            str(v13_obj), str(v13_frame_obj), "-o", str(host_lib),
                        ],
                        env=env,
                    )
                    if host_sys == "Darwin":
                        run_tool(["strip", "-x", str(host_lib)], env=env)
                    elif llvm_strip is not None:
                        run_tool([str(llvm_strip), "--strip-unneeded", str(host_lib)], env=env)
                    linked_reps["v13_host_lib"] = audit_binary(
                        host_lib,
                        llvm_bin,
                        vm_symbol_hints=("telemetry_route_packet", "telemetry_accumulate_window"),
                    )

                    # 11. Full-LTO linked & stripped host shared library + retention ratio.
                    if has_full_lto:
                        lto_core_bc = sdir / "v13_core.bc.o"
                        lto_frame_bc = sdir / "v13_frame.bc.o"
                        for bc_out, src_tu, s_off in (
                            (lto_core_bc, v13_src, 0),
                            (lto_frame_bc, v13_frame_src, 1),
                        ):
                            run_tool(
                                [
                                    str(lyra_bin), "cc",
                                    "--preset", "vm-hardened", "--strict-annotations",
                                    "--seed", str(seed + s_off),
                                    "--",
                                    str(llvm_bin / "clang++"),
                                    "-std=c++20", "-O2", "-fPIC", "-flto=full",
                                    f"-I{ROOT / 'include'}",
                                    "-c", str(src_tu), "-o", str(bc_out),
                                ],
                                env=env,
                            )
                        lto_lib = sdir / f"v13_host_lto.{ext}"
                        lld_path = _find_tool(llvm_bin, "ld64.lld" if host_sys == "Darwin" else "ld.lld")
                        run_tool(
                            [
                                str(lyra_bin), "cc", "--full-lto-link", "--",
                                str(llvm_bin / "clang++"), link_flag, "-flto=full",
                                "-fuse-ld=lld", f"--ld-path={lld_path}",
                                str(lto_core_bc), str(lto_frame_bc), "-o", str(lto_lib),
                            ],
                            env=env,
                        )
                        if host_sys == "Darwin":
                            run_tool(["strip", "-x", str(lto_lib)], env=env)
                        elif llvm_strip is not None:
                            run_tool([str(llvm_strip), "--strip-unneeded", str(lto_lib)], env=env)
                        lto_rep = audit_binary(
                            lto_lib,
                            llvm_bin,
                            vm_symbol_hints=("telemetry_route_packet", "telemetry_accumulate_window"),
                        )
                        linked_reps["v13_host_lto_lib"] = lto_rep
                        non_lto_rep = linked_reps["v13_host_lib"]
                        lto_retention = {
                            "non_lto_instructions": non_lto_rep["total_instructions"],
                            "lto_instructions": lto_rep["total_instructions"],
                            "instruction_retention_ratio": round(
                                lto_rep["total_instructions"] / max(1, non_lto_rep["total_instructions"]),
                                3,
                            ),
                            "non_lto_indirect_branches": non_lto_rep["total_indirect_branches"],
                            "lto_indirect_branches": lto_rep["total_indirect_branches"],
                            "indirect_branch_retention_ratio": round(
                                lto_rep["total_indirect_branches"] / max(1, non_lto_rep["total_indirect_branches"]),
                                3,
                            ),
                        }

            results["seeds"][str(seed)] = {
                "vm_elf": vm_bin_rep,
                "vm_ir": vm_ir_rep,
                "non_vm_elf": nvm_bin_rep,
                "non_vm_ir": nvm_ir_rep,
                "v13_host_obj": v13_bin_rep,
                **coff_reps,
                **linked_reps,
                **({"post_lto_retention": lto_retention} if lto_retention is not None else {}),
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
    ap.add_argument(
        "--no-linked",
        action="store_true",
        help="Audit relocatable objects only (skip fully linked & stripped ELF/Mach-O/PE-COFF and full-LTO binaries)",
    )
    ap.add_argument("--strict", action="store_true", help="Exit nonzero if any hard fingerprint is detected")
    args = ap.parse_args(argv)

    llvm_bin = resolve_llvm_bin(args.llvm_bin)
    seeds = tuple(int(s.strip()) for s in args.seeds.split(",") if s.strip())
    rep = compile_and_audit(Path(args.lyra), llvm_bin, seeds=seeds, audit_linked=not args.no_linked)
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")

    # Concise summary table
    print(
        f"{'Seed':>4s} {'Target':<16s} {'LyraLk':>6s} {'HexSym':>6s} {'RSA65537':>8s} "
        f"{'Strd64':>6s} {'Shl16':>5s} {'Traps':>5s} {'SplitTbl':>8s} {'AnomSec':>7s} {'RoLk':>4s}"
    )
    print("-" * 92)
    target_order = (
        "vm_elf", "non_vm_elf", "v13_host_obj", "win_x64_coff", "win_arm64_coff",
        "vm_elf_so", "non_vm_elf_so", "win_x64_dll", "win_arm64_dll",
        "v13_host_lib", "v13_host_lto_lib",
    )
    trap_strict_targets = frozenset({
        "vm_elf", "non_vm_elf", "win_x64_coff", "win_arm64_coff",
        "vm_elf_so", "non_vm_elf_so", "win_x64_dll", "win_arm64_dll",
    })
    hard_failures: list[str] = []
    for seed_s, sdata in rep["seeds"].items():
        for label in target_order:
            if label not in sdata:
                continue
            d = sdata[label]
            leaks = (
                len(d["lyra_symbol_leaks"])
                + len(d["lyra_disasm_leaks"])
                + len(d["exported_lyra_leaks"])
            )
            hex_s = d["synthetic_hex_symbols"] + len(d["exported_synthetic_hex_syms"])
            rsa_h = len(d["rsa_fixed_65537_helpers"])
            st64 = len(d["vm_fixed_stride64_fns"])
            s16 = len(d["vm_fixed_ks_shl16_fns"])
            traps = len(d["vm_trap_landmark_fns"])
            sp256 = (
                d["adjacent_256b_xor_pairs"]
                + d["adjacent_256b_add_pairs"]
                + d["stride2_512b_xor_pairs"]
            )
            anom_sec = len(d["anomalous_lyra_sections"])
            ro_lk = len(d["rodata_lyra_leaks"])
            print(
                f"{seed_s:>4s} {label:<16s} {leaks:>6d} {hex_s:>6d} {rsa_h:>8d} "
                f"{st64:>6d} {s16:>5d} {traps:>5d} {sp256:>8d} {anom_sec:>7d} {ro_lk:>4d}"
            )
            if leaks > 0:
                hard_failures.append(
                    f"seed {seed_s} {label}: lyra leaks={d['lyra_symbol_leaks'] + d['lyra_disasm_leaks'] + d['exported_lyra_leaks']}"
                )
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
            if anom_sec > 0:
                hard_failures.append(f"seed {seed_s} {label}: anomalous Lyra sections={d['anomalous_lyra_sections']}")
            if ro_lk > 0:
                hard_failures.append(f"seed {seed_s} {label}: rodata Lyra leaks={d['rodata_lyra_leaks']}")
            if label in trap_strict_targets and traps > 0:
                hard_failures.append(f"seed {seed_s} {label}: crash-oracle trap landmarks={d['vm_trap_landmark_fns']}")
        if "post_lto_retention" in sdata:
            lr = sdata["post_lto_retention"]
            print(
                f"     -> post-LTO retention (seed {seed_s}): "
                f"insns {lr['lto_instructions']}/{lr['non_lto_instructions']} ({lr['instruction_retention_ratio']:.3f}x), "
                f"indbr {lr['lto_indirect_branches']}/{lr['non_lto_indirect_branches']} ({lr['indirect_branch_retention_ratio']:.3f}x)"
            )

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
