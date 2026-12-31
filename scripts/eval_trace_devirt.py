#!/usr/bin/env python3
# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""White-box trace-based devirtualization and VTIL-style lifting benchmark.

Compiles freestanding AArch64 targets (`tests/heldout_analysis/trace_devirt_bench.cpp`)
under `plain`, `balanced-vm`, `vm-hardened`, or custom Lyra flags, executes them in
Unicorn (`UC_ARCH_ARM64`), and runs five automated devirtualization attacks:

  1. VMHunt / VTIL Structural & Landmark Analysis (dispatcher BR concentration,
     shared VM helper BL concentration).
  2. VTIL-Style Stack/Memory-Normalized Straight-Line Trace Lifting -> LLVM
     `opt -passes='default<O3>'` (with per-instruction concrete self-verification
     and post-opt semantic verification against Unicorn).
  3. Triton/Saturn-Style Backward Taint Slicing (from return value to inputs).
  4. Z3 Symbolic BitVec Solving + Concolic Branch-Flip Forgery Resilience.
  5. Syntia/QSynthesis-Style Handler I/O Synthesis over traced handler slices.
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from unicorn import (
    UC_ARCH_ARM64,
    UC_HOOK_CODE,
    UC_HOOK_MEM_READ,
    UC_HOOK_MEM_WRITE,
    UC_MODE_ARM,
    UC_PROT_ALL,
    Uc,
    UcError,
)
from unicorn import arm64_const as u64
import z3

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SRC = ROOT / "tests" / "heldout_analysis" / "trace_devirt_bench.cpp"
DEFAULT_LYRA = ROOT / "target" / "release" / "lyra"

MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
STACK_BASE = 0x7F00_0000
STACK_SIZE = 0x0010_0000  # 1 MiB
STACK_TOP = STACK_BASE + STACK_SIZE - 0x1000
SENTINEL_PC = 0xDEAD_0000
SENTINEL_SIZE = 0x1000

UC_XREGS = [
    u64.UC_ARM64_REG_X0, u64.UC_ARM64_REG_X1, u64.UC_ARM64_REG_X2, u64.UC_ARM64_REG_X3,
    u64.UC_ARM64_REG_X4, u64.UC_ARM64_REG_X5, u64.UC_ARM64_REG_X6, u64.UC_ARM64_REG_X7,
    u64.UC_ARM64_REG_X8, u64.UC_ARM64_REG_X9, u64.UC_ARM64_REG_X10, u64.UC_ARM64_REG_X11,
    u64.UC_ARM64_REG_X12, u64.UC_ARM64_REG_X13, u64.UC_ARM64_REG_X14, u64.UC_ARM64_REG_X15,
    u64.UC_ARM64_REG_X16, u64.UC_ARM64_REG_X17, u64.UC_ARM64_REG_X18, u64.UC_ARM64_REG_X19,
    u64.UC_ARM64_REG_X20, u64.UC_ARM64_REG_X21, u64.UC_ARM64_REG_X22, u64.UC_ARM64_REG_X23,
    u64.UC_ARM64_REG_X24, u64.UC_ARM64_REG_X25, u64.UC_ARM64_REG_X26, u64.UC_ARM64_REG_X27,
    u64.UC_ARM64_REG_X28, u64.UC_ARM64_REG_X29, u64.UC_ARM64_REG_X30,
]

TARGET_SPECS: list[dict[str, Any]] = [
    {
        "name": "td_arx_mix",
        "args": [0x1234_5678_9ABC_DEF0, 0x0FED_CBA9_8765_4321],
        "alt_args": [
            [0xCAFE_BABE_DEAD_BEEF, 0x1357_9BDF_2468_ACE0],
            [0x0000_0000_0000_0001, 0xFFFF_FFFF_FFFF_FFFE],
        ],
        "secrets": [
            0x9E37_79B9_7F4A_7C15,
            0xBF58_476D_1CE4_E5B9,
            0x517C_C1B7_2722_0A95,
            0x94D0_49BB_1331_11EB,
            0x2545_F491_4F6C_DD1D,
            0x6C62_272E_07BB_0142,
        ],
        "valid_alt_check": None,
    },
    {
        "name": "td_tier_policy",
        "args": [50, 0x5A7C_19E3],
        "alt_args": [
            [5, 0x5A7C_19E3],
            [500, 0x7E41_B209],
        ],
        "secrets": [1250, 1125, 1000, 990, 0x5A7C_19E3, 0x7E41_B209],
        "valid_alt_check": "tier_policy",
    },
    {
        "name": "td_state_crc",
        "args": [0xCAFE_BABE_1337_4242, 3],
        "alt_args": [
            [0x1122_3344_5566_7788, 2],
            [0xDEAD_C0DE_FEED_FACE, 4],
        ],
        "secrets": [
            0xD6E8_FEB8_6659_FD93,
            0x5851_F42D_4C95_7F2D,
            0x2545_F491_4F6C_DD1D,
            0x1405_7B7E_F767_814F,
        ],
        "valid_alt_check": "state_crc",
    },
    {
        "name": "td_auth_gate",
        # Deliberately invalid token so the reject branch runs; branch-flip
        # test checks whether forcing the branch forges a 0x1000... proof!
        "args": [0x1122_3344_5566_7788, 0xAABB_CCDD_EEFF_0011],
        "alt_args": [
            [0x9988_7766_5544_3322, 0x0123_4567_89AB_CDEF],
            [0x0000_0000_0000_0000, 0x1111_1111_1111_1111],
        ],
        "secrets": [
            0x428A_2F98_D728_AE22,
            0x7137_4491_23EF_65CD,
            0x4F91_C2A7_D83B_6E15,
            0x61C8_8646_80B5_83EB,
        ],
        "valid_alt_check": "auth_gate",
    },
    {
        "name": "td_dense_dispatch",
        "args": [2, 0x1357_9BDF_2468_ACE0],
        "alt_args": [
            [0, 0xCAFE_BABE_DEAD_BEEF],
            [7, 0x0123_4567_89AB_CDEF],
        ],
        "secrets": [
            0x3C6E_F372_FE94_F82B,
            0xA54F_F53A_5F1D_36F1,
            0x510E_527F_ADE6_82D1,
            0x9B05_688C_2B3E_6C1F,
        ],
        "valid_alt_check": "dense_dispatch",
    },
]


def resolve_llvm_bin(explicit: str | None) -> Path:
    for cand in (
        explicit,
        os.environ.get("LYRA_LLVM_BIN"),
        os.path.join(os.environ["LLVM_SYS_231_PREFIX"], "bin")
        if os.environ.get("LLVM_SYS_231_PREFIX")
        else None,
    ):
        if cand and Path(cand).is_dir():
            return Path(cand)
    raise RuntimeError("Set --llvm-bin or LYRA_LLVM_BIN / LLVM_SYS_231_PREFIX")


# ---------------------------------------------------------------------------
# Pure-Python ELF64 AArch64 loader
# ---------------------------------------------------------------------------


class ElfImage:
    def __init__(self, path: Path):
        data = path.read_bytes()
        if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
            raise RuntimeError(f"Expected 64-bit little-endian ELF: {path}")
        (
            _e_type,
            e_machine,
            _e_version,
            _e_entry,
            e_phoff,
            e_shoff,
            _e_flags,
            _e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        ) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
        if e_machine != 183:  # EM_AARCH64
            raise RuntimeError(f"Expected EM_AARCH64 (183), got {e_machine}")

        self.segments: list[tuple[int, int, int, bytes]] = []
        self.ro_bytes: dict[int, int] = {}
        self.text_size = 0
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = (
                struct.unpack_from("<IIQQQQQQ", data, off)
            )
            if p_type == 1:  # PT_LOAD
                seg_data = data[p_offset : p_offset + p_filesz]
                self.segments.append((p_vaddr, p_memsz, p_flags, seg_data))
                for idx, b in enumerate(seg_data):
                    self.ro_bytes[p_vaddr + idx] = b

        shdrs = []
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            shdrs.append(struct.unpack_from("<IIQQQQIIQQ", data, off))
        shstr_off = shdrs[e_shstrndx][4]
        shstr_sz = shdrs[e_shstrndx][5]
        shstrtab = data[shstr_off : shstr_off + shstr_sz]

        def cstr(tab: bytes, idx: int) -> str:
            end = tab.find(b"\x00", idx)
            return tab[idx : end if end != -1 else len(tab)].decode("utf-8", "replace")

        self.symbols: dict[str, tuple[int, int]] = {}
        self.addr_to_sym: dict[int, str] = {}
        for sh in shdrs:
            sh_name, sh_type, _flags, _addr, sh_off, sh_size, sh_link, _info, _align, sh_entsize = sh
            name = cstr(shstrtab, sh_name)
            if name == ".text":
                self.text_size = sh_size
            if sh_type == 2 and sh_entsize > 0:  # SHT_SYMTAB
                str_sh = shdrs[sh_link]
                strtab = data[str_sh[4] : str_sh[4] + str_sh[5]]
                count = sh_size // sh_entsize
                for j in range(count):
                    st_name, st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from(
                        "<IBBHQQ", data, sh_off + j * sh_entsize
                    )
                    if st_shndx == 0 or st_value == 0:
                        continue
                    sname = cstr(strtab, st_name)
                    if sname:
                        self.symbols[sname] = (st_value, st_size)
                        if (st_info & 0xF) == 2:  # STT_FUNC
                            self.addr_to_sym[st_value] = sname

    def map_into(self, mu: Uc) -> None:
        mapped_pages: set[int] = set()
        for vaddr, memsz, _flags, seg_data in self.segments:
            start = vaddr & ~0xFFF
            end = (vaddr + memsz + 0xFFF) & ~0xFFF
            for page in range(start, end, 0x1000):
                if page not in mapped_pages:
                    mu.mem_map(page, 0x1000, UC_PROT_ALL)
                    mapped_pages.add(page)
            if seg_data:
                mu.mem_write(vaddr, seg_data)
        mu.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_ALL)
        mu.mem_map(SENTINEL_PC, SENTINEL_SIZE, UC_PROT_ALL)
        mu.mem_write(SENTINEL_PC, struct.pack("<I", 0xD503201F))  # nop


# ---------------------------------------------------------------------------
# AArch64 Bitfield Decoding + VTIL-Style Symbolic SSA Graph
# ---------------------------------------------------------------------------


def sxt(val: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (val & (sign - 1)) - (val & sign)


def decode_bitmask_imm(n: int, imms: int, immr: int, reg_bits: int) -> int:
    """ARMv8 DecodeBitMasks (immediate) returning unsigned bitmask."""
    len_bits = ((n << 6) | (~imms & 0x3F)).bit_length() - 1
    if len_bits < 1:
        raise ValueError("Invalid bitmask immediate")
    levels = (1 << len_bits) - 1
    s = imms & levels
    r = immr & levels
    esize = 1 << len_bits
    welem = (1 << (s + 1)) - 1
    r %= esize
    if r != 0:
        welem = ((welem >> r) | ((welem << (esize - r)) & ((1 << esize) - 1))) & ((1 << esize) - 1)
    out = 0
    for shift in range(0, reg_bits, esize):
        out |= welem << shift
    return out & ((1 << reg_bits) - 1)


class SSAGraph:
    """VTIL-style straight-line SSA trace IR with concrete self-verification."""

    def __init__(self, num_args: int, arg_vals: list[int]):
        self.nodes: list[tuple[str, int, tuple[Any, ...], int, int]] = []
        # tuple: (op, width, args, concrete_val, trace_step)
        self.const_cache: dict[tuple[int, int], int] = {}
        self.arg_ids: list[int] = []
        self._live_args_cache: list[frozenset[int]] = []
        self.ro_tables: dict[tuple[int, int], bytes] = {}
        for i in range(num_args):
            nid = self._add("arg", 64, (i,), arg_vals[i] & MASK64, -1)
            self.arg_ids.append(nid)

    def _add(self, op: str, width: int, args: tuple[Any, ...], cval: int, step: int) -> int:
        mask = (1 << width) - 1
        cval &= mask
        nid = len(self.nodes)
        self.nodes.append((op, width, args, cval, step))
        if op == "arg":
            self._live_args_cache.append(frozenset((args[0],)))
        elif op == "const":
            self._live_args_cache.append(frozenset())
        elif op == "tbl_load":
            # args = (idx_nid, base_addr, tbl_len, nbytes)
            self._live_args_cache.append(self._live_args_cache[args[0]])
        else:
            la: set[int] = set()
            for a in args:
                if isinstance(a, int) and 0 <= a < len(self._live_args_cache):
                    la.update(self._live_args_cache[a])
            self._live_args_cache.append(frozenset(la))
        return nid

    def live_args_of(self, nid: int) -> frozenset[int]:
        return self._live_args_cache[nid]

    def tbl_load(
        self,
        base_addr: int,
        idx_nid: int,
        tbl_bytes: bytes,
        nbytes: int,
        concrete_val: int,
        step: int,
    ) -> int:
        tbl_len = len(tbl_bytes)
        self.ro_tables[(base_addr, tbl_len)] = tbl_bytes
        if self.is_const(idx_nid):
            return self.const(nbytes * 8, concrete_val, step)
        return self._add("tbl_load", nbytes * 8, (idx_nid, base_addr, tbl_len, nbytes), concrete_val, step)

    def const(self, width: int, val: int, step: int = -1) -> int:
        mask = (1 << width) - 1
        v = val & mask
        key = (width, v)
        if key not in self.const_cache:
            self.const_cache[key] = self._add("const", width, (v,), v, step)
        return self.const_cache[key]

    def val(self, nid: int) -> int:
        return self.nodes[nid][3]

    def width(self, nid: int) -> int:
        return self.nodes[nid][1]

    def is_const(self, nid: int) -> bool:
        return self.nodes[nid][0] == "const"

    def zext(self, nid: int, to_w: int, step: int) -> int:
        w = self.width(nid)
        if w == to_w:
            return nid
        if self.is_const(nid):
            return self.const(to_w, self.val(nid), step)
        return self._add("zext", to_w, (nid,), self.val(nid), step)

    def sext(self, nid: int, to_w: int, step: int) -> int:
        w = self.width(nid)
        if w == to_w:
            return nid
        cv = sxt(self.val(nid), w) & ((1 << to_w) - 1)
        if self.is_const(nid):
            return self.const(to_w, cv, step)
        return self._add("sext", to_w, (nid,), cv, step)

    def trunc(self, nid: int, to_w: int, step: int) -> int:
        w = self.width(nid)
        if w == to_w:
            return nid
        mask = (1 << to_w) - 1
        cv = self.val(nid) & mask
        if self.is_const(nid):
            return self.const(to_w, cv, step)
        return self._add("trunc", to_w, (nid,), cv, step)

    def binop(self, op: str, a: int, b: int, step: int) -> int:
        w = self.width(a)
        assert w == self.width(b), f"width mismatch {op}: {w} vs {self.width(b)}"
        mask = (1 << w) - 1
        av, bv = self.val(a), self.val(b)
        if op == "add":
            cv = (av + bv) & mask
        elif op == "sub":
            cv = (av - bv) & mask
        elif op == "mul":
            cv = (av * bv) & mask
        elif op == "and":
            cv = av & bv
        elif op == "or":
            cv = av | bv
        elif op == "xor":
            cv = av ^ bv
        elif op == "shl":
            cv = (av << (bv % w)) & mask
        elif op == "lshr":
            cv = av >> (bv % w)
        elif op == "ashr":
            sv = sxt(av, w)
            cv = (sv >> (bv % w)) & mask
        elif op == "udiv":
            cv = 0 if bv == 0 else (av // bv) & mask
        elif op == "sdiv":
            sa, sb = sxt(av, w), sxt(bv, w)
            if sb == 0:
                cv = 0
            elif sa == -(1 << (w - 1)) and sb == -1:
                cv = sa & mask
            else:
                q = abs(sa) // abs(sb)
                if (sa < 0) ^ (sb < 0):
                    q = -q
                cv = q & mask
        elif op == "umulh":
            cv = ((av * bv) >> w) & mask
        elif op == "smulh":
            cv = ((sxt(av, w) * sxt(bv, w)) >> w) & mask
        else:
            raise ValueError(f"unknown binop {op}")
        if self.is_const(a) and self.is_const(b):
            return self.const(w, cv, step)
        if op == "shl" or op == "lshr" or op == "ashr":
            # Clamp shift count mod w just like AArch64 variable shifts
            if not self.is_const(b):
                b = self.binop("and", b, self.const(w, w - 1, step), step)
            else:
                sh = bv % w
                if sh == 0:
                    return a
                b = self.const(w, sh, step)
        return self._add(op, w, (a, b), cv, step)

    def ror(self, a: int, amt: int, step: int) -> int:
        w = self.width(a)
        if self.is_const(amt):
            sh = self.val(amt) % w
            if sh == 0:
                return a
            hi = self.binop("lshr", a, self.const(w, sh, step), step)
            lo = self.binop("shl", a, self.const(w, w - sh, step), step)
            return self.binop("or", hi, lo, step)
        sh = self.binop("and", amt, self.const(w, w - 1, step), step)
        inv = self.binop("and", self.binop("sub", self.const(w, w, step), sh, step), self.const(w, w - 1, step), step)
        return self.binop("or", self.binop("lshr", a, sh, step), self.binop("shl", a, inv, step), step)

    def icmp(self, pred: str, a: int, b: int, step: int) -> int:
        w = self.width(a)
        av, bv = self.val(a), self.val(b)
        if pred == "eq":
            cv = int(av == bv)
        elif pred == "ne":
            cv = int(av != bv)
        elif pred == "ult":
            cv = int(av < bv)
        elif pred == "uge":
            cv = int(av >= bv)
        elif pred == "slt":
            cv = int(sxt(av, w) < sxt(bv, w))
        elif pred == "sge":
            cv = int(sxt(av, w) >= sxt(bv, w))
        else:
            raise ValueError(f"unknown icmp pred {pred}")
        if self.is_const(a) and self.is_const(b):
            return self.const(1, cv, step)
        return self._add(f"icmp_{pred}", 1, (a, b), cv, step)

    def select(self, cond: int, tval: int, fval: int, step: int) -> int:
        w = self.width(tval)
        cv = self.val(tval) if self.val(cond) else self.val(fval)
        if self.is_const(cond):
            return tval if self.val(cond) else fval
        if tval == fval:
            return tval
        return self._add("select", w, (cond, tval, fval), cv, step)

    def unary(self, op: str, a: int, step: int) -> int:
        w = self.width(a)
        av = self.val(a)
        if op == "clz":
            cv = w if av == 0 else w - av.bit_length()
        elif op == "rbit":
            cv = int(f"{av:0{w}b}"[::-1], 2)
        elif op == "bswap":
            nb = w // 8
            cv = int.from_bytes(av.to_bytes(nb, "little"), "big")
        elif op == "ctpop":
            cv = av.bit_count()
        else:
            raise ValueError(f"unknown unary {op}")
        if self.is_const(a):
            return self.const(w, cv, step)
        return self._add(op, w, (a,), cv, step)

    def backward_slice(self, root: int) -> tuple[set[int], set[int], set[int]]:
        """Return (reachable_ssa_nodes, reachable_trace_steps, live_arg_indices)."""
        visited: set[int] = set()
        steps: set[int] = set()
        live_args: set[int] = set()
        stack = [root]
        while stack:
            nid = stack.pop()
            if nid in visited:
                continue
            visited.add(nid)
            op, _w, args, _cv, st = self.nodes[nid]
            if st >= 0:
                steps.add(st)
            if op == "arg":
                live_args.add(args[0])
            elif op == "tbl_load":
                if args[0] not in visited:
                    stack.append(args[0])
            elif op != "const":
                for a in args:
                    if isinstance(a, int) and a not in visited:
                        stack.append(a)
        return visited, steps, live_args

    def forward_backward_slice(self, root: int) -> tuple[set[int], set[int], set[int]]:
        """Return forward-from-inputs intersected with backward-from-output (Sec 15).

        Strips pure constant/rolling-key history that never depends on any input arg.
        """
        bwd_nodes, _bwd_steps, live_args = self.backward_slice(root)
        fwd_bwd_nodes = {nid for nid in bwd_nodes if bool(self._live_args_cache[nid])}
        fwd_bwd_steps = {self.nodes[nid][4] for nid in fwd_bwd_nodes if self.nodes[nid][4] >= 0}
        return fwd_bwd_nodes, fwd_bwd_steps, live_args

    def to_llvm_ir(self, root: int, fn_name: str = "vtil_lifted") -> tuple[str, int]:
        """Emit reachable SSA subgraph as valid straight-line LLVM IR."""
        visited, _, _ = self.backward_slice(root)
        ordered = sorted(visited)
        arg_sig = ", ".join(f"i64 %arg{i}" for i in range(len(self.arg_ids)))
        header = [
            'target datalayout = "e-m:e-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128"',
            'target triple = "aarch64-unknown-linux-gnu"',
            "",
        ]
        used_tables: dict[tuple[int, int], str] = {}
        for nid in ordered:
            op, _w, args, _cv, _st = self.nodes[nid]
            if op == "tbl_load":
                key = (args[1], args[2])
                if key not in used_tables:
                    tname = f"@.ro_tbl_{args[1]:x}_{args[2]}"
                    used_tables[key] = tname
                    raw = self.ro_tables[key]
                    arr_elems = ", ".join(f"i8 {b}" for b in raw)
                    header.append(f"{tname} = private unnamed_addr constant [{len(raw)} x i8] [{arr_elems}], align 1")
        if used_tables:
            header.append("")
        lines = [
            *header,
            f"define i64 @{fn_name}({arg_sig}) local_unnamed_addr {{",
            "entry:",
        ]
        val_name: dict[int, str] = {}
        decls: set[str] = set()
        ir_insns = 0

        for nid in ordered:
            op, w, args, cv, _st = self.nodes[nid]
            if op == "arg":
                val_name[nid] = f"%arg{args[0]}"
                continue
            if op == "const":
                val_name[nid] = str(cv)
                continue
            v = f"%v{nid}"
            val_name[nid] = v
            ty = f"i{w}"
            ir_insns += 1
            if op in ("add", "sub", "mul", "and", "or", "xor", "shl", "lshr", "ashr", "udiv", "sdiv"):
                lines.append(f"  {v} = {op} {ty} {val_name[args[0]]}, {val_name[args[1]]}")
            elif op in ("umulh", "smulh"):
                ext = "zext" if op == "umulh" else "sext"
                dw = w * 2
                lines.append(f"  {v}.a = {ext} {ty} {val_name[args[0]]} to i{dw}")
                lines.append(f"  {v}.b = {ext} {ty} {val_name[args[1]]} to i{dw}")
                lines.append(f"  {v}.m = mul i{dw} {v}.a, {v}.b")
                lines.append(f"  {v}.s = lshr i{dw} {v}.m, {w}")
                lines.append(f"  {v} = trunc i{dw} {v}.s to {ty}")
                ir_insns += 4
            elif op in ("zext", "sext", "trunc"):
                src_ty = f"i{self.width(args[0])}"
                lines.append(f"  {v} = {op} {src_ty} {val_name[args[0]]} to {ty}")
            elif op.startswith("icmp_"):
                pred = op[5:]
                src_ty = f"i{self.width(args[0])}"
                lines.append(f"  {v} = icmp {pred} {src_ty} {val_name[args[0]]}, {val_name[args[1]]}")
            elif op == "select":
                lines.append(
                    f"  {v} = select i1 {val_name[args[0]]}, {ty} {val_name[args[1]]}, {ty} {val_name[args[2]]}"
                )
            elif op == "clz":
                decls.add(f"declare {ty} @llvm.ctlz.{ty}({ty}, i1 immarg)")
                lines.append(f"  {v} = call {ty} @llvm.ctlz.{ty}({ty} {val_name[args[0]]}, i1 false)")
            elif op == "rbit":
                decls.add(f"declare {ty} @llvm.bitreverse.{ty}({ty})")
                lines.append(f"  {v} = call {ty} @llvm.bitreverse.{ty}({ty} {val_name[args[0]]})")
            elif op == "bswap":
                decls.add(f"declare {ty} @llvm.bswap.{ty}({ty})")
                lines.append(f"  {v} = call {ty} @llvm.bswap.{ty}({ty} {val_name[args[0]]})")
            elif op == "ctpop":
                decls.add(f"declare {ty} @llvm.ctpop.{ty}({ty})")
                lines.append(f"  {v} = call {ty} @llvm.ctpop.{ty}({ty} {val_name[args[0]]})")
            elif op == "tbl_load":
                idx_id, base_addr, tbl_len, _nbytes = args
                tname = used_tables[(base_addr, tbl_len)]
                idx_v = val_name[idx_id]
                if self.width(idx_id) != 64:
                    lines.append(f"  {v}.i64 = zext i{self.width(idx_id)} {idx_v} to i64")
                    idx_v = f"{v}.i64"
                    ir_insns += 1
                if (tbl_len & (tbl_len - 1)) == 0:
                    lines.append(f"  {v}.m = and i64 {idx_v}, {tbl_len - 1}")
                else:
                    lines.append(f"  {v}.m = urem i64 {idx_v}, {tbl_len}")
                lines.append(f"  {v}.p = getelementptr inbounds [{tbl_len} x i8], ptr {tname}, i64 0, i64 {v}.m")
                lines.append(f"  {v} = load {ty}, ptr {v}.p, align 1")
                ir_insns += 2
            else:
                raise ValueError(f"unhandled LLVM IR op: {op}")

        ret_v = val_name[root]
        if self.width(root) != 64:
            lines.append(f"  %ret64 = zext i{self.width(root)} {ret_v} to i64")
            ret_v = "%ret64"
            ir_insns += 1
        lines.append(f"  ret i64 {ret_v}")
        lines.append("}")
        if decls:
            lines.append("")
            lines.extend(sorted(decls))
        return "\n".join(lines) + "\n", ir_insns


# ---------------------------------------------------------------------------
# Unicorn Execution + Trace Recording + Branch-Flip Re-Execution
# ---------------------------------------------------------------------------


def execute_and_trace(
    elf: ElfImage,
    fn_addr: int,
    args: list[int],
    *,
    max_steps: int = 250_000,
    flip_step: int | None = None,
    flip_target_pc: int | None = None,
    flip_reg: int | None = None,
    flip_reg_val: int | None = None,
) -> dict[str, Any]:
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    elf.map_into(mu)
    mu.reg_write(u64.UC_ARM64_REG_SP, STACK_TOP)
    mu.reg_write(u64.UC_ARM64_REG_X30, SENTINEL_PC)
    for i, a in enumerate(args):
        mu.reg_write(UC_XREGS[i], a & MASK64)

    trace: list[dict[str, Any]] = []
    cur_reads: list[tuple[int, int, int]] = []
    cur_writes: list[tuple[int, int, int]] = []
    step_count = 0
    trapped = False
    trap_reason = ""
    flipped_done = False

    def flush_prev(uc: Uc) -> None:
        if trace:
            prev = trace[-1]
            prev["reads"] = list(cur_reads)
            prev["writes"] = list(cur_writes)
            prev["regs_after"] = [uc.reg_read(r) for r in UC_XREGS]
            prev["sp_after"] = uc.reg_read(u64.UC_ARM64_REG_SP)
            prev["nzcv_after"] = uc.reg_read(u64.UC_ARM64_REG_NZCV)
        cur_reads.clear()
        cur_writes.clear()

    def hook_code(uc: Uc, addr: int, size: int, _user: Any) -> None:
        nonlocal step_count, trapped, trap_reason, flipped_done
        flush_prev(uc)
        if addr == SENTINEL_PC:
            uc.emu_stop()
            return
        if flip_step is not None and not flipped_done and step_count == flip_step:
            flipped_done = True
            if flip_reg is not None and flip_reg_val is not None:
                # Overwrite a tainted CSEL/virtual-branch destination with the untaken arm!
                uc.reg_write(UC_XREGS[flip_reg], flip_reg_val & MASK64)
            elif flip_target_pc is not None:
                # Force PC to the untaken branch target without modifying registers!
                uc.reg_write(u64.UC_ARM64_REG_PC, flip_target_pc)
                return
        if step_count >= max_steps:
            trapped = True
            trap_reason = "step_limit"
            uc.emu_stop()
            return
        word = struct.unpack("<I", uc.mem_read(addr, 4))[0]
        if (word & 0xFFE0001F) == 0xD4200000:  # BRK
            trapped = True
            trap_reason = "brk_trap"
            uc.emu_stop()
            return
        trace.append(
            {
                "step": step_count,
                "pc": addr,
                "word": word,
                "regs_before": [uc.reg_read(r) for r in UC_XREGS],
                "sp_before": uc.reg_read(u64.UC_ARM64_REG_SP),
                "nzcv_before": uc.reg_read(u64.UC_ARM64_REG_NZCV),
                "reads": [],
                "writes": [],
            }
        )
        step_count += 1

    def hook_mem_read(uc: Uc, _access: int, addr: int, size: int, _value: int, _user: Any) -> None:
        # Unicorn passes value=0 for UC_HOOK_MEM_READ callbacks; read actual
        # bytes directly from guest memory so sub-trace lifting has real values.
        raw = int.from_bytes(uc.mem_read(addr, size), "little")
        cur_reads.append((addr, size, raw))

    def hook_mem_write(_uc: Uc, _access: int, addr: int, size: int, value: int, _user: Any) -> None:
        cur_writes.append((addr, size, value))

    mu.hook_add(UC_HOOK_CODE, hook_code)
    mu.hook_add(UC_HOOK_MEM_READ, hook_mem_read)
    mu.hook_add(UC_HOOK_MEM_WRITE, hook_mem_write)

    try:
        mu.emu_start(fn_addr, SENTINEL_PC)
    except UcError as exc:
        trapped = True
        trap_reason = f"uc_error:{exc}"
    flush_prev(mu)
    ret_x0 = mu.reg_read(u64.UC_ARM64_REG_X0)
    return {
        "ret": ret_x0,
        "trapped": trapped,
        "trap_reason": trap_reason,
        "steps": len(trace),
        "trace": trace,
    }


# ---------------------------------------------------------------------------
# Exact Self-Verifying AArch64 Trace Lifter -> VTIL-Normalized SSA
# ---------------------------------------------------------------------------


def eval_cond_ssa(g: SSAGraph, cond_code: int, flags: dict[str, int], step: int) -> int:
    c = cond_code & 0xF
    base = c >> 1
    N, Z, C, V = flags["N"], flags["Z"], flags["C"], flags["V"]
    if base == 0:  # EQ / NE
        res = Z
    elif base == 1:  # CS(HS) / CC(LO)
        res = C
    elif base == 2:  # MI / PL
        res = N
    elif base == 3:  # VS / VC
        res = V
    elif base == 4:  # HI / LS: C && !Z
        res = g.binop("and", C, g.binop("xor", Z, g.const(1, 1, step), step), step)
    elif base == 5:  # GE / LT: N == V
        res = g.icmp("eq", N, V, step)
    elif base == 6:  # GT / LE: !Z && (N == V)
        nz = g.binop("xor", Z, g.const(1, 1, step), step)
        res = g.binop("and", nz, g.icmp("eq", N, V, step), step)
    else:  # AL / NV
        return g.const(1, 1, step)
    if (c & 1) == 1:
        res = g.binop("xor", res, g.const(1, 1, step), step)
    return res


def lift_trace_to_vtil_ssa(
    elf: ElfImage,
    trace: list[dict[str, Any]],
    args: list[int],
    verify_every_step: bool = True,
    symbolic_rodata_tables: bool = False,
    seed_mem_from_reads: bool = False,
) -> dict[str, Any]:
    g = SSAGraph(len(args), args)
    regs: list[int] = [g.const(64, 0) for _ in range(31)]
    for i, aid in enumerate(g.arg_ids):
        regs[i] = aid
    regs[30] = g.const(64, SENTINEL_PC)
    # 128-bit NEON vector registers (pairs of 64-bit lo/hi for memset/STP Q)
    vregs: list[tuple[int, int]] = [(g.const(64, 0), g.const(64, 0)) for _ in range(32)]
    flags: dict[str, int] = {
        "N": g.const(1, 0),
        "Z": g.const(1, 0),
        "C": g.const(1, 0),
        "V": g.const(1, 0),
    }
    # Byte-addressed VTIL stack/memory SSA map
    mem_bytes: dict[int, int] = {}

    # Structural / landmark / branch telemetry collected simultaneously
    br_sites: collections.Counter[int] = collections.Counter()
    bl_targets: collections.Counter[int] = collections.Counter()
    tainted_cond_branches: list[dict[str, Any]] = []
    handler_segments: list[dict[str, Any]] = []
    ro_table_loads: list[dict[str, Any]] = []
    symbolic_rodata_table_loads = 0
    seg_start_idx = 0

    def try_split_ro_table_addr(addr_nid: int, concrete_addr: int, nbytes: int) -> tuple[int, int, int] | None:
        """If `addr_nid` indexes a bounded immutable `.rodata` table, return (tbl_base, idx_nid, tbl_len)."""
        # Flatten nested `add` chains (e.g. `add(add(tbl_base, idx << 1), pad_offset)`)
        # so offset-padded and strided interleaved tables are lifted honestly in Mode B.
        const_terms: list[int] = []
        dyn_terms: list[int] = []
        stack = [addr_nid]
        while stack:
            nid = stack.pop()
            op, _w, a_args, _cv, _st = g.nodes[nid]
            if op == "add":
                stack.append(a_args[0])
                stack.append(a_args[1])
            elif not g.live_args_of(nid):
                const_terms.append(g.val(nid))
            else:
                dyn_terms.append(nid)
        if not const_terms or not dyn_terms:
            return None
        cand_base = sum(const_terms) & MASK64
        cand_idx = dyn_terms[0]
        for extra_id in dyn_terms[1:]:
            cand_idx = g.binop("add", cand_idx, extra_id, g.nodes[addr_nid][4])
        off = concrete_addr - cand_base
        if off < 0 or off >= 4096:
            return None
        if not all((cand_base + bi) in elf.ro_bytes for bi in range(off + nbytes)):
            return None
        # Choose smallest power-of-two table span covering the full index domain
        # (256 for unscaled byte tables, 512 for stride-2 interleaved byte tables, up to 4096).
        idx_op, _iw, idx_args, _icv, _ist = g.nodes[cand_idx]
        min_span = 512 if (idx_op == "shl" and g.val(idx_args[1]) == 1) else 256
        need = max(min_span, off + nbytes)
        lim = min(4096, 1 << (need - 1).bit_length())
        while lim > off + nbytes and not all((cand_base + bi) in elf.ro_bytes for bi in range(lim)):
            lim = max(off + nbytes, lim // 2)
        if not all((cand_base + bi) in elf.ro_bytes for bi in range(lim)):
            return None
        return cand_base, cand_idx, lim

    def read_reg(r: int, w: int, step: int, sp_concrete: int, allow_sp: bool = False) -> int:
        if r == 31:
            return g.const(w, sp_concrete) if allow_sp else g.const(w, 0)
        return regs[r] if w == 64 else g.trunc(regs[r], w, step)

    def write_reg(r: int, nid: int, step: int, allow_sp: bool = False) -> None:
        if r == 31:
            return
        regs[r] = nid if g.width(nid) == 64 else g.zext(nid, 64, step)

    def mem_store_val(addr: int, val_id: int, nbytes: int, step: int) -> None:
        w = g.width(val_id)
        for bi in range(nbytes):
            if bi == 0:
                b = g.trunc(val_id, 8, step) if w > 8 else val_id
            else:
                sh = g.binop("lshr", val_id, g.const(w, bi * 8, step), step)
                b = g.trunc(sh, 8, step)
            mem_bytes[addr + bi] = b

    # Optional concrete read-fallback table for mid-trace sub-segment lifting
    # (handler synthesis): maps (step, addr) -> concrete byte value observed by
    # Unicorn so pre-segment stack slots do not silently read as 0.
    read_fallback: dict[tuple[int, int], int] = {}
    if seed_mem_from_reads:
        for entry in trace:
            est = entry["step"]
            for r_addr, r_sz, r_val in entry["reads"]:
                for bi in range(r_sz):
                    read_fallback[(est, r_addr + bi)] = (r_val >> (bi * 8)) & 0xFF

    def _fallback_byte(addr: int, step: int) -> int:
        if seed_mem_from_reads and (step, addr) in read_fallback:
            return read_fallback[(step, addr)]
        return elf.ro_bytes.get(addr, 0)

    def mem_load_val(addr: int, nbytes: int, step: int) -> int:
        # Fast path: check if all bytes are untouched immutable binary bytes
        if all((addr + bi) not in mem_bytes for bi in range(nbytes)):
            v = 0
            for bi in range(nbytes):
                v |= _fallback_byte(addr + bi, step) << (bi * 8)
            return g.const(nbytes * 8, v, step)
        tw = nbytes * 8
        acc: int | None = None
        for bi in range(nbytes):
            if (addr + bi) in mem_bytes:
                b = mem_bytes[addr + bi]
            else:
                b = g.const(8, _fallback_byte(addr + bi, step), step)
            ext = g.zext(b, tw, step) if tw > 8 else b
            if bi > 0:
                ext = g.binop("shl", ext, g.const(tw, bi * 8, step), step)
            acc = ext if acc is None else g.binop("or", acc, ext, step)
        assert acc is not None
        return acc

    def set_add_flags(a: int, b: int, res: int, sub: bool, step: int) -> None:
        w = g.width(res)
        # N = MSB(res), Z = (res == 0)
        flags["N"] = g.trunc(g.binop("lshr", res, g.const(w, w - 1, step), step), 1, step)
        flags["Z"] = g.icmp("eq", res, g.const(w, 0, step), step)
        if not sub:
            # C = (res <u a)
            flags["C"] = g.icmp("ult", res, a, step)
            # V = ((~(a ^ b) & (a ^ res)) >> (w-1)) & 1
            axb = g.binop("xor", a, b, step)
            not_axb = g.binop("xor", axb, g.const(w, (1 << w) - 1, step), step)
            axr = g.binop("xor", a, res, step)
            ov = g.binop("and", not_axb, axr, step)
            flags["V"] = g.trunc(g.binop("lshr", ov, g.const(w, w - 1, step), step), 1, step)
        else:
            # ARM SUBS: C = (a >=u b) (no borrow!)
            flags["C"] = g.icmp("uge", a, b, step)
            # V = (((a ^ b) & (a ^ res)) >> (w-1)) & 1
            axb = g.binop("xor", a, b, step)
            axr = g.binop("xor", a, res, step)
            ov = g.binop("and", axb, axr, step)
            flags["V"] = g.trunc(g.binop("lshr", ov, g.const(w, w - 1, step), step), 1, step)

    def set_logic_flags(res: int, step: int) -> None:
        w = g.width(res)
        flags["N"] = g.trunc(g.binop("lshr", res, g.const(w, w - 1, step), step), 1, step)
        flags["Z"] = g.icmp("eq", res, g.const(w, 0, step), step)
        flags["C"] = g.const(1, 0, step)
        flags["V"] = g.const(1, 0, step)

    def shift_op(val: int, sh_type: int, amt: int, step: int) -> int:
        if amt == 0:
            return val
        w = g.width(val)
        c = g.const(w, amt, step)
        if sh_type == 0:
            return g.binop("shl", val, c, step)
        if sh_type == 1:
            return g.binop("lshr", val, c, step)
        if sh_type == 2:
            return g.binop("ashr", val, c, step)
        return g.ror(val, c, step)

    def extend_op(val: int, opt: int, amt: int, w: int, step: int) -> int:
        # opt: 0=UXTB,1=UXTH,2=UXTW,3=UXTX, 4=SXTB,5=SXTH,6=SXTW,7=SXTX
        src_bits = (8, 16, 32, 64)[opt & 3]
        signed = (opt & 4) != 0
        if src_bits < w:
            narrow = g.trunc(val, src_bits, step)
            ext = g.sext(narrow, w, step) if signed else g.zext(narrow, w, step)
        else:
            ext = g.trunc(val, w, step) if g.width(val) > w else val
        if amt:
            ext = g.binop("shl", ext, g.const(w, amt, step), step)
        return ext

    for idx, entry in enumerate(trace):
        st = entry["step"]
        pc = entry["pc"]
        insn = entry["word"]
        sp_b = entry["sp_before"]
        reads = entry["reads"]
        writes = entry["writes"]
        next_pc = trace[idx + 1]["pc"] if idx + 1 < len(trace) else SENTINEL_PC

        op0 = (insn >> 25) & 0xF
        rd = insn & 0x1F
        rn = (insn >> 5) & 0x1F
        rm = (insn >> 16) & 0x1F
        sf = (insn >> 31) & 1
        w = 64 if sf else 32
        handled = False
        dst_check: int | None = None

        # --- 1. Data Processing - Immediate (op0 in 100x -> 8, 9) ---
        if (op0 & 0xE) == 0x8:
            op23 = (insn >> 23) & 0x7
            if op23 in (0, 1):  # ADR / ADRP
                immlo = (insn >> 29) & 3
                immhi = (insn >> 5) & 0x7FFFF
                imm = sxt((immhi << 2) | immlo, 21)
                if (insn >> 31) & 1:  # ADRP
                    res = ((pc & ~0xFFF) + (imm << 12)) & MASK64
                else:
                    res = (pc + imm) & MASK64
                write_reg(rd, g.const(64, res, st), st)
                dst_check = rd
                handled = True
            elif op23 in (2, 3):  # ADD/ADDS/SUB/SUBS immediate
                op_sub = (insn >> 30) & 1
                set_f = (insn >> 29) & 1
                sh = (insn >> 22) & 1
                imm12 = (insn >> 10) & 0xFFF
                if sh:
                    imm12 <<= 12
                a = read_reg(rn, w, st, sp_b, allow_sp=True)
                b = g.const(w, imm12, st)
                res = g.binop("sub" if op_sub else "add", a, b, st)
                if set_f:
                    set_add_flags(a, b, res, bool(op_sub), st)
                    write_reg(rd, res, st, allow_sp=False)
                    if rd != 31:
                        dst_check = rd
                else:
                    write_reg(rd, res, st, allow_sp=True)
                    if rd != 31:
                        dst_check = rd
                handled = True
            elif op23 == 4:  # Logical immediate (AND/ORR/EOR/ANDS)
                opc = (insn >> 29) & 3
                n_bit = (insn >> 22) & 1
                immr = (insn >> 16) & 0x3F
                imms = (insn >> 10) & 0x3F
                imm = decode_bitmask_imm(n_bit, imms, immr, w)
                a = read_reg(rn, w, st, sp_b, allow_sp=False)
                b = g.const(w, imm, st)
                if opc == 0:
                    res = g.binop("and", a, b, st)
                elif opc == 1:
                    res = g.binop("or", a, b, st)
                elif opc == 2:
                    res = g.binop("xor", a, b, st)
                else:
                    res = g.binop("and", a, b, st)
                    set_logic_flags(res, st)
                write_reg(rd, res, st, allow_sp=(opc != 3))
                if rd != 31:
                    dst_check = rd
                handled = True
            elif op23 == 5:  # Move wide immediate (MOVN/MOVZ/MOVK)
                opc = (insn >> 29) & 3
                hw = (insn >> 21) & 3
                imm16 = (insn >> 5) & 0xFFFF
                pos = hw * 16
                mask = (1 << w) - 1
                if opc == 0:  # MOVN
                    res = g.const(w, (~(imm16 << pos)) & mask, st)
                elif opc == 2:  # MOVZ
                    res = g.const(w, (imm16 << pos) & mask, st)
                elif opc == 3:  # MOVK
                    cur = read_reg(rd, w, st, sp_b, allow_sp=False)
                    clr = (~(0xFFFF << pos)) & mask
                    res = g.binop("or", g.binop("and", cur, g.const(w, clr, st), st), g.const(w, imm16 << pos, st), st)
                else:
                    raise RuntimeError(f"bad mov wide opc={opc}")
                write_reg(rd, res, st)
                dst_check = rd
                handled = True
            elif op23 == 6:  # Bitfield (SBFM / BFM / UBFM)
                opc = (insn >> 29) & 3
                immr = (insn >> 16) & 0x3F
                imms = (insn >> 10) & 0x3F
                src = read_reg(rn, w, st, sp_b)
                mask_w = (1 << w) - 1
                if opc == 2:  # UBFM
                    if imms >= immr:
                        width_bf = imms - immr + 1
                        shifted = g.binop("lshr", src, g.const(w, immr, st), st) if immr else src
                        res = g.binop("and", shifted, g.const(w, (1 << width_bf) - 1, st), st)
                    else:
                        sh = w - immr
                        width_bf = imms + 1
                        masked = g.binop("and", src, g.const(w, (1 << width_bf) - 1, st), st)
                        res = g.binop("shl", masked, g.const(w, sh, st), st)
                elif opc == 0:  # SBFM
                    if imms >= immr:
                        width_bf = imms - immr + 1
                        shifted = g.binop("lshr", src, g.const(w, immr, st), st) if immr else src
                        # Sign-extend from width_bf bits via shl + ashr
                        top = w - width_bf
                        res = g.binop("ashr", g.binop("shl", shifted, g.const(w, top, st), st), g.const(w, top, st), st)
                    else:
                        sh = w - immr
                        width_bf = imms + 1
                        top = w - (width_bf + sh)
                        shl_v = g.binop("shl", src, g.const(w, w - width_bf, st), st)
                        res = g.binop("ashr", shl_v, g.const(w, w - width_bf - sh, st), st)
                        res = g.binop("and", res, g.const(w, (mask_w << sh) & mask_w, st), st)
                elif opc == 1:  # BFM (e.g. BFXIL / BFI)
                    dst_v = read_reg(rd, w, st, sp_b)
                    if imms >= immr:
                        width_bf = imms - immr + 1
                        bf_mask = (1 << width_bf) - 1
                        src_part = g.binop(
                            "and",
                            g.binop("lshr", src, g.const(w, immr, st), st) if immr else src,
                            g.const(w, bf_mask, st),
                            st,
                        )
                        dst_clr = g.binop("and", dst_v, g.const(w, (~bf_mask) & mask_w, st), st)
                        res = g.binop("or", dst_clr, src_part, st)
                    else:
                        lsb = w - immr
                        width_bf = imms + 1
                        bf_mask = ((1 << width_bf) - 1) << lsb
                        src_part = g.binop(
                            "shl",
                            g.binop("and", src, g.const(w, (1 << width_bf) - 1, st), st),
                            g.const(w, lsb, st),
                            st,
                        )
                        dst_clr = g.binop("and", dst_v, g.const(w, (~bf_mask) & mask_w, st), st)
                        res = g.binop("or", dst_clr, src_part, st)
                else:
                    raise RuntimeError(f"bad bitfield opc={opc}")
                write_reg(rd, res, st)
                dst_check = rd
                handled = True
            elif op23 == 7:  # EXTR (including ROR immediate!)
                imms = (insn >> 10) & 0x3F
                a = read_reg(rn, w, st, sp_b)
                b = read_reg(rm, w, st, sp_b)
                if imms == 0:
                    res = b
                elif rn == rm:
                    res = g.ror(b, g.const(w, imms, st), st)
                else:
                    lo = g.binop("lshr", b, g.const(w, imms, st), st)
                    hi = g.binop("shl", a, g.const(w, w - imms, st), st)
                    res = g.binop("or", hi, lo, st)
                write_reg(rd, res, st)
                dst_check = rd
                handled = True

        # --- 2. Branches / System (op0 in 101x -> 10, 11) ---
        elif (op0 & 0xE) == 0xA:
            op31_26 = (insn >> 26) & 0x3F
            if op31_26 == 0x05:  # B
                handled = True
            elif op31_26 == 0x25:  # BL
                write_reg(30, g.const(64, (pc + 4) & MASK64, st), st)
                bl_targets[next_pc] += 1
                dst_check = 30
                handled = True
            elif (insn & 0xFF000010) == 0x54000000:  # B.cond
                cc = insn & 0xF
                imm19 = sxt((insn >> 5) & 0x7FFFF, 19)
                taken_pc = (pc + (imm19 << 2)) & MASK64
                fall_pc = (pc + 4) & MASK64
                cval_id = eval_cond_ssa(g, cc, flags, st)
                if not g.is_const(cval_id):
                    untaken = fall_pc if next_pc == taken_pc else taken_pc
                    tainted_cond_branches.append(
                        {"step": st, "pc": pc, "kind": "b.cond", "taken": next_pc == taken_pc, "untaken_pc": untaken}
                    )
                handled = True
            elif (insn & 0x7E000000) == 0x34000000:  # CBZ / CBNZ
                is_nz = (insn >> 24) & 1
                imm19 = sxt((insn >> 5) & 0x7FFFF, 19)
                taken_pc = (pc + (imm19 << 2)) & MASK64
                fall_pc = (pc + 4) & MASK64
                v = read_reg(rd, w, st, sp_b)
                if not g.is_const(v):
                    untaken = fall_pc if next_pc == taken_pc else taken_pc
                    tainted_cond_branches.append(
                        {"step": st, "pc": pc, "kind": "cbnz" if is_nz else "cbz", "taken": next_pc == taken_pc, "untaken_pc": untaken}
                    )
                handled = True
            elif (insn & 0x7E000000) == 0x36000000:  # TBZ / TBNZ
                is_nz = (insn >> 24) & 1
                imm14 = sxt((insn >> 5) & 0x3FFF, 14)
                taken_pc = (pc + (imm14 << 2)) & MASK64
                fall_pc = (pc + 4) & MASK64
                v = read_reg(rd, 64, st, sp_b)
                if not g.is_const(v):
                    untaken = fall_pc if next_pc == taken_pc else taken_pc
                    tainted_cond_branches.append(
                        {"step": st, "pc": pc, "kind": "tbnz" if is_nz else "tbz", "taken": next_pc == taken_pc, "untaken_pc": untaken}
                    )
                handled = True
            elif (insn & 0xFE1FFC1F) == 0xD61F0000:  # BR / BLR / RET
                op_br = (insn >> 21) & 3
                if op_br == 0:  # BR Xn
                    br_sites[pc] += 1
                    # Record dynamic handler segment (between BRs)
                    if idx > seg_start_idx:
                        handler_segments.append(
                            {
                                "entry_pc": trace[seg_start_idx]["pc"],
                                "br_pc": pc,
                                "start_idx": seg_start_idx,
                                "end_idx": idx,
                            }
                        )
                    seg_start_idx = idx + 1
                    handled = True
                elif op_br == 1:  # BLR Xn
                    write_reg(30, g.const(64, (pc + 4) & MASK64, st), st)
                    bl_targets[next_pc] += 1
                    dst_check = 30
                    handled = True
                elif op_br == 2:  # RET
                    handled = True
            elif (insn & 0xFFFFF01F) == 0xD503201F:  # NOP / HINT / BTI
                handled = True

        # --- 3. Loads and Stores (op0 in x1x0 -> 4, 6, 12, 14) ---
        elif (op0 & 0x5) == 0x4:
            # Load/Store Pair (LDP / STP / LDPSW): bits 29..27=101, bit 25=0
            if (insn & 0x3A000000) == 0x28000000:
                opc = (insn >> 30) & 3
                is_vec = (insn >> 26) & 1
                is_load = (insn >> 22) & 1
                rt2 = (insn >> 10) & 0x1F
                if is_vec:
                    # STP/LDP Q/D/S
                    ebytes = 4 << opc
                    if is_load:
                        assert len(reads) >= 2
                        a0 = reads[0][0]
                        if ebytes == 16:
                            vregs[rd] = (mem_load_val(a0, 8, st), mem_load_val(a0 + 8, 8, st))
                            vregs[rt2] = (mem_load_val(a0 + 16, 8, st), mem_load_val(a0 + 24, 8, st))
                        else:
                            vregs[rd] = (mem_load_val(a0, ebytes, st), g.const(64, 0, st))
                            vregs[rt2] = (mem_load_val(a0 + ebytes, ebytes, st), g.const(64, 0, st))
                    else:
                        assert len(writes) >= 1
                        a0 = writes[0][0]
                        if ebytes == 16:
                            mem_store_val(a0, vregs[rd][0], 8, st)
                            mem_store_val(a0 + 8, vregs[rd][1], 8, st)
                            mem_store_val(a0 + 16, vregs[rt2][0], 8, st)
                            mem_store_val(a0 + 24, vregs[rt2][1], 8, st)
                        else:
                            mem_store_val(a0, vregs[rd][0], ebytes, st)
                            mem_store_val(a0 + ebytes, vregs[rt2][0], ebytes, st)
                    handled = True
                else:
                    nbytes = 8 if opc == 2 else 4
                    signed = opc == 1
                    if is_load:
                        a0 = reads[0][0]
                        v0 = mem_load_val(a0, nbytes, st)
                        v1 = mem_load_val(a0 + nbytes, nbytes, st)
                        if signed:
                            v0 = g.sext(v0, 64, st)
                            v1 = g.sext(v1, 64, st)
                        write_reg(rd, v0, st)
                        write_reg(rt2, v1, st)
                        if rd != 31:
                            dst_check = rd
                    else:
                        a0 = writes[0][0]
                        v0 = read_reg(rd, nbytes * 8, st, sp_b)
                        v1 = read_reg(rt2, nbytes * 8, st, sp_b)
                        mem_store_val(a0, v0, nbytes, st)
                        mem_store_val(a0 + nbytes, v1, nbytes, st)
                    # Handle pre/post-indexed base writeback (rn != 31 -> update rn)
                    wb_mode = (insn >> 23) & 3
                    if wb_mode in (1, 3) and rn != 31:
                        imm7 = sxt((insn >> 15) & 0x7F, 7)
                        base = read_reg(rn, 64, st, sp_b)
                        write_reg(rn, g.binop("add", base, g.const(64, (imm7 * nbytes) & MASK64, st), st), st)
                    handled = True
            # Load/Store Register (unsigned imm, unscaled imm, reg offset, pre/post-index)
            elif ((insn >> 27) & 0x3) == 0x3 and ((insn >> 25) & 0x3) == 0x2:
                # Actually caught above or below; check bit 29..27: (insn & 0x3b000000) == 0x38000000 or 0x39000000
                pass
            if not handled and ((insn >> 24) & 0x3B) in (0x38, 0x39):
                size_f = (insn >> 30) & 3
                is_vec = (insn >> 26) & 1
                opc = (insn >> 22) & 3
                if is_vec:
                    is_load = (opc & 1) == 1
                    ebytes = 16 if (size_f == 0 and (opc & 2) != 0) else (1 << size_f)
                    if is_load:
                        a0 = reads[0][0]
                        if ebytes == 16:
                            vregs[rd] = (mem_load_val(a0, 8, st), mem_load_val(a0 + 8, 8, st))
                        else:
                            vregs[rd] = (mem_load_val(a0, ebytes, st), g.const(64, 0, st))
                    else:
                        a0 = writes[0][0]
                        if ebytes == 16:
                            mem_store_val(a0, vregs[rd][0], 8, st)
                            mem_store_val(a0 + 8, vregs[rd][1], 8, st)
                        else:
                            mem_store_val(a0, vregs[rd][0], ebytes, st)
                    handled = True
                else:
                    nbytes = 1 << size_f
                    is_store = opc == 0
                    if is_store:
                        a0 = writes[0][0]
                        v = read_reg(rd, nbytes * 8, st, sp_b)
                        mem_store_val(a0, v, nbytes, st)
                    else:
                        a0 = reads[0][0]
                        # Reconstruct effective address SSA node to detect address-mediated .rodata table loads
                        addr_ssa: int | None = None
                        if ((insn >> 24) & 1) == 1:
                            imm12 = ((insn >> 10) & 0xFFF) * nbytes
                            base_s = read_reg(rn, 64, st, sp_b, allow_sp=True)
                            addr_ssa = (
                                base_s
                                if imm12 == 0
                                else g.binop("add", base_s, g.const(64, imm12, st), st)
                            )
                        elif ((insn >> 21) & 1) == 1 and ((insn >> 10) & 3) == 2:
                            rm_ld = (insn >> 16) & 31
                            opt_ld = (insn >> 13) & 7
                            s_ld = (insn >> 12) & 1
                            sh_ld = size_f if s_ld else 0
                            base_s = read_reg(rn, 64, st, sp_b, allow_sp=True)
                            idx_s = extend_op(read_reg(rm_ld, 64, st, sp_b), opt_ld, sh_ld, 64, st)
                            addr_ssa = g.binop("add", base_s, idx_s, st)
                        elif ((insn >> 21) & 1) == 0:
                            sub_mode = (insn >> 10) & 3
                            imm9 = 0 if sub_mode == 1 else sxt((insn >> 12) & 0x1FF, 9)
                            base_s = read_reg(rn, 64, st, sp_b, allow_sp=True)
                            addr_ssa = (
                                base_s
                                if imm9 == 0
                                else g.binop("add", base_s, g.const(64, imm9 & MASK64, st), st)
                            )

                        is_untouched_ro = all(
                            (a0 + bi) not in mem_bytes and (a0 + bi) in elf.ro_bytes for bi in range(nbytes)
                        )
                        v: int | None = None
                        if is_untouched_ro and addr_ssa is not None:
                            addr_la = g.live_args_of(addr_ssa)
                            if addr_la:
                                ro_table_loads.append(
                                    {
                                        "step": st,
                                        "pc": pc,
                                        "addr": a0,
                                        "nbytes": nbytes,
                                        "addr_args": sorted(addr_la),
                                    }
                                )
                                if symbolic_rodata_tables:
                                    split = try_split_ro_table_addr(addr_ssa, a0, nbytes)
                                    if split is not None:
                                        tbl_base, idx_nid, tbl_len = split
                                        tbl_bytes = bytes(elf.ro_bytes[tbl_base + bi] for bi in range(tbl_len))
                                        cval = 0
                                        for bi in range(nbytes):
                                            cval |= elf.ro_bytes.get(a0 + bi, 0) << (bi * 8)
                                        v = g.tbl_load(tbl_base, idx_nid, tbl_bytes, nbytes, cval, st)
                                        symbolic_rodata_table_loads += 1
                        if v is None:
                            v = mem_load_val(a0, nbytes, st)
                        if opc == 2:  # LDRSB/LDRSH/LDRSW -> 64-bit sext
                            v = g.sext(v, 64, st)
                        elif opc == 3:  # LDRSB/LDRSH -> 32-bit sext then zext64
                            v = g.zext(g.sext(v, 32, st), 64, st)
                        write_reg(rd, v, st)
                        if rd != 31:
                            dst_check = rd
                    # Pre/post-indexed writeback on unscaled form (bit 24 == 0, bits 11..10 in {1, 3})
                    if ((insn >> 24) & 1) == 0 and ((insn >> 21) & 1) == 0 and ((insn >> 10) & 3) in (1, 3) and rn != 31:
                        imm9 = sxt((insn >> 12) & 0x1FF, 9)
                        base = read_reg(rn, 64, st, sp_b)
                        write_reg(rn, g.binop("add", base, g.const(64, imm9 & MASK64, st), st), st)
                    handled = True
            # Load register literal (LDR Xt/Wt/Qt, label)
            if not handled and ((insn >> 24) & 0x3B) == 0x18:
                opc = (insn >> 30) & 3
                is_vec = (insn >> 26) & 1
                a0 = reads[0][0]
                if is_vec:
                    ebytes = (4, 8, 16, 16)[opc]
                    if ebytes == 16:
                        vregs[rd] = (mem_load_val(a0, 8, st), mem_load_val(a0 + 8, 8, st))
                    else:
                        vregs[rd] = (mem_load_val(a0, ebytes, st), g.const(64, 0, st))
                else:
                    nbytes = 8 if opc == 1 else 4
                    v = mem_load_val(a0, nbytes, st)
                    if opc == 2:
                        v = g.sext(v, 64, st)
                    write_reg(rd, v, st)
                    dst_check = rd
                handled = True

        # --- 4. Data Processing - Register (op0 in x101 -> 5, 13) ---
        elif (op0 & 0x7) == 0x5:
            op28 = (insn >> 28) & 1
            op24 = (insn >> 24) & 1
            op21 = (insn >> 21) & 1
            if op28 == 0 and op24 == 0:  # Logical (shifted register)
                opc = (insn >> 29) & 3
                sh_type = (insn >> 22) & 3
                neg = (insn >> 21) & 1
                imm6 = (insn >> 10) & 0x3F
                a = read_reg(rn, w, st, sp_b)
                b = shift_op(read_reg(rm, w, st, sp_b), sh_type, imm6, st)
                if neg:
                    b = g.binop("xor", b, g.const(w, (1 << w) - 1, st), st)
                if opc == 0:
                    res = g.binop("and", a, b, st)
                elif opc == 1:
                    res = g.binop("or", a, b, st)
                elif opc == 2:
                    res = g.binop("xor", a, b, st)
                else:
                    res = g.binop("and", a, b, st)
                    set_logic_flags(res, st)
                write_reg(rd, res, st)
                if rd != 31:
                    dst_check = rd
                handled = True
            elif op28 == 0 and op24 == 1 and op21 == 0:  # Add/Sub (shifted register)
                op_sub = (insn >> 30) & 1
                set_f = (insn >> 29) & 1
                sh_type = (insn >> 22) & 3
                imm6 = (insn >> 10) & 0x3F
                a = read_reg(rn, w, st, sp_b)
                b = shift_op(read_reg(rm, w, st, sp_b), sh_type, imm6, st)
                res = g.binop("sub" if op_sub else "add", a, b, st)
                if set_f:
                    set_add_flags(a, b, res, bool(op_sub), st)
                write_reg(rd, res, st)
                if rd != 31:
                    dst_check = rd
                handled = True
            elif op28 == 0 and op24 == 1 and op21 == 1:  # Add/Sub (extended register)
                op_sub = (insn >> 30) & 1
                set_f = (insn >> 29) & 1
                opt = (insn >> 13) & 7
                imm3 = (insn >> 10) & 7
                a = read_reg(rn, w, st, sp_b, allow_sp=True)
                b = extend_op(read_reg(rm, w, st, sp_b), opt, imm3, w, st)
                res = g.binop("sub" if op_sub else "add", a, b, st)
                if set_f:
                    set_add_flags(a, b, res, bool(op_sub), st)
                    write_reg(rd, res, st, allow_sp=False)
                else:
                    write_reg(rd, res, st, allow_sp=True)
                if rd != 31:
                    dst_check = rd
                handled = True
            elif op28 == 1 and op24 == 0 and ((insn >> 21) & 0x7) == 0x0 and ((insn >> 10) & 0x3F) == 0:  # ADC/ADCS/SBC/SBCS
                op_sub = (insn >> 30) & 1
                set_f = (insn >> 29) & 1
                a = read_reg(rn, w, st, sp_b)
                b = read_reg(rm, w, st, sp_b)
                c_in = g.zext(flags["C"], w, st)
                if op_sub:
                    # a - b - (1 - C) = a + ~b + C
                    not_b = g.binop("xor", b, g.const(w, (1 << w) - 1, st), st)
                    res = g.binop("add", g.binop("add", a, not_b, st), c_in, st)
                    if set_f:
                        # Exact unsigned borrow/carry via (w+1)-bit sum
                        a_ext = g.zext(a, w + 1, st)
                        nb_ext = g.zext(not_b, w + 1, st)
                        c_ext = g.zext(flags["C"], w + 1, st)
                        full = g.binop("add", g.binop("add", a_ext, nb_ext, st), c_ext, st)
                        flags["N"] = g.trunc(g.binop("lshr", res, g.const(w, w - 1, st), st), 1, st)
                        flags["Z"] = g.icmp("eq", res, g.const(w, 0, st), st)
                        flags["C"] = g.trunc(g.binop("lshr", full, g.const(w + 1, w, st), st), 1, st)
                        ov = g.binop("and", g.binop("xor", a, b, st), g.binop("xor", a, res, st), st)
                        flags["V"] = g.trunc(g.binop("lshr", ov, g.const(w, w - 1, st), st), 1, st)
                else:
                    res = g.binop("add", g.binop("add", a, b, st), c_in, st)
                    if set_f:
                        a_ext = g.zext(a, w + 1, st)
                        b_ext = g.zext(b, w + 1, st)
                        c_ext = g.zext(flags["C"], w + 1, st)
                        full = g.binop("add", g.binop("add", a_ext, b_ext, st), c_ext, st)
                        flags["N"] = g.trunc(g.binop("lshr", res, g.const(w, w - 1, st), st), 1, st)
                        flags["Z"] = g.icmp("eq", res, g.const(w, 0, st), st)
                        flags["C"] = g.trunc(g.binop("lshr", full, g.const(w + 1, w, st), st), 1, st)
                        not_axb = g.binop("xor", g.binop("xor", a, b, st), g.const(w, (1 << w) - 1, st), st)
                        ov = g.binop("and", not_axb, g.binop("xor", a, res, st), st)
                        flags["V"] = g.trunc(g.binop("lshr", ov, g.const(w, w - 1, st), st), 1, st)
                write_reg(rd, res, st)
                if rd != 31:
                    dst_check = rd
                handled = True
            elif op28 == 1 and op24 == 0 and ((insn >> 21) & 0x7) == 0x2:  # CCMP / CCMN (reg or imm)
                op_sub = (insn >> 30) & 1
                is_imm = (insn >> 11) & 1
                cc = (insn >> 12) & 0xF
                nzcv_imm = insn & 0xF
                cond_ok = eval_cond_ssa(g, cc, flags, st)
                a = read_reg(rn, w, st, sp_b)
                b = g.const(w, rm, st) if is_imm else read_reg(rm, w, st, sp_b)
                res = g.binop("sub" if op_sub else "add", a, b, st)
                old_flags = dict(flags)
                set_add_flags(a, b, res, bool(op_sub), st)
                for bit_i, fk in ((3, "N"), (2, "Z"), (1, "C"), (0, "V")):
                    flags[fk] = g.select(cond_ok, flags[fk], g.const(1, (nzcv_imm >> bit_i) & 1, st), st)
                _ = old_flags
                handled = True
            elif op28 == 1 and op24 == 0 and ((insn >> 21) & 0x7) == 0x4:  # Conditional select (CSEL/CSINC/CSINV/CSNEG)
                op_inv = (insn >> 30) & 1
                op2 = (insn >> 10) & 3
                cc = (insn >> 12) & 0xF
                cond_ok = eval_cond_ssa(g, cc, flags, st)
                tval = read_reg(rn, w, st, sp_b)
                fval = read_reg(rm, w, st, sp_b)
                if op_inv:
                    fval = g.binop("xor", fval, g.const(w, (1 << w) - 1, st), st)
                if op2 == 1:
                    fval = g.binop("add", fval, g.const(w, 1, st), st)
                res = g.select(cond_ok, tval, fval, st)
                if rd != 31 and not g.is_const(cond_ok) and g.val(tval) != g.val(fval):
                    untaken_val = g.val(fval) if g.val(cond_ok) else g.val(tval)
                    tainted_cond_branches.append(
                        {
                            "step": st,
                            "pc": pc,
                            "kind": "csel",
                            "taken": bool(g.val(cond_ok)),
                            "flip_reg": rd,
                            "flip_reg_val": untaken_val,
                        }
                    )
                write_reg(rd, res, st)
                if rd != 31:
                    dst_check = rd
                handled = True
            elif op28 == 1 and op24 == 0 and ((insn >> 21) & 0x7) == 0x6:  # Data-processing (1 or 2 source)
                s_bit = (insn >> 29) & 1
                op_1src = (insn >> 30) & 1
                opcode = (insn >> 10) & 0x3F
                if op_1src == 0 and s_bit == 0:  # 2-source (UDIV/SDIV/LSLV/LSRV/ASRV/RORV)
                    a = read_reg(rn, w, st, sp_b)
                    b = read_reg(rm, w, st, sp_b)
                    if opcode == 2:
                        res = g.binop("udiv", a, b, st)
                    elif opcode == 3:
                        res = g.binop("sdiv", a, b, st)
                    elif opcode == 8:
                        res = g.binop("shl", a, b, st)
                    elif opcode == 9:
                        res = g.binop("lshr", a, b, st)
                    elif opcode == 10:
                        res = g.binop("ashr", a, b, st)
                    elif opcode == 11:
                        res = g.ror(a, b, st)
                    else:
                        raise RuntimeError(f"unhandled 2-src opcode={opcode} pc={pc:#x} insn={insn:#x}")
                    write_reg(rd, res, st)
                    dst_check = rd
                    handled = True
                elif op_1src == 1 and s_bit == 0:  # 1-source (RBIT/REV16/REV32/REV/CLZ)
                    a = read_reg(rn, w, st, sp_b)
                    if opcode == 0:
                        res = g.unary("rbit", a, st)
                    elif opcode == 2 or opcode == 3:
                        if opcode == 2 and w == 64:
                            lo = g.unary("bswap", g.trunc(a, 32, st), st)
                            hi = g.unary("bswap", g.trunc(g.binop("lshr", a, g.const(64, 32, st), st), 32, st), st)
                            res = g.binop("or", g.zext(lo, 64, st), g.binop("shl", g.zext(hi, 64, st), g.const(64, 32, st), st), st)
                        else:
                            res = g.unary("bswap", a, st)
                    elif opcode == 4:
                        res = g.unary("clz", a, st)
                    else:
                        raise RuntimeError(f"unhandled 1-src opcode={opcode} pc={pc:#x} insn={insn:#x}")
                    write_reg(rd, res, st)
                    dst_check = rd
                    handled = True
            elif op28 == 1 and op24 == 1:  # Data-processing (3 source: MADD/MSUB/SMADDL/UMADDL/SMULH/UMULH)
                op31 = (insn >> 21) & 7
                o0 = (insn >> 15) & 1
                ra = (insn >> 10) & 0x1F
                if op31 == 0:  # MADD / MSUB
                    a = read_reg(rn, w, st, sp_b)
                    b = read_reg(rm, w, st, sp_b)
                    c = read_reg(ra, w, st, sp_b)
                    prod = g.binop("mul", a, b, st)
                    res = g.binop("sub" if o0 else "add", c, prod, st)
                elif op31 in (1, 5):  # SMADDL / SMSUBL / UMADDL / UMSUBL
                    a = read_reg(rn, 32, st, sp_b)
                    b = read_reg(rm, 32, st, sp_b)
                    c = read_reg(ra, 64, st, sp_b)
                    ae = g.sext(a, 64, st) if op31 == 1 else g.zext(a, 64, st)
                    be = g.sext(b, 64, st) if op31 == 1 else g.zext(b, 64, st)
                    prod = g.binop("mul", ae, be, st)
                    res = g.binop("sub" if o0 else "add", c, prod, st)
                elif op31 == 2:  # SMULH
                    res = g.binop("smulh", read_reg(rn, 64, st, sp_b), read_reg(rm, 64, st, sp_b), st)
                elif op31 == 6:  # UMULH
                    res = g.binop("umulh", read_reg(rn, 64, st, sp_b), read_reg(rm, 64, st, sp_b), st)
                else:
                    raise RuntimeError(f"unhandled 3-src op31={op31} pc={pc:#x} insn={insn:#x}")
                write_reg(rd, res, st)
                dst_check = rd
                handled = True

        # --- 5. Minimal SIMD used by LLVM memset/zero-init (DUP Vd.16B/4S/2D, Rn / MOVI Vd, #0) ---
        elif (op0 & 0x7) == 0x7:
            # DUP Vd.<T>, Rn  (0x0e000c00 / 0x4e000c00)
            if (insn & 0xBFE0FC00) == 0x0E000C00:
                imm5 = (insn >> 16) & 0x1F
                q_bit = (insn >> 30) & 1
                if (imm5 & 1) == 1:  # DUP .8B / .16B
                    b = g.zext(read_reg(rn, 8, st, sp_b), 64, st)
                    rep = g.binop("mul", b, g.const(64, 0x0101_0101_0101_0101, st), st)
                elif (imm5 & 3) == 2:  # DUP .4H / .8H
                    h = g.zext(read_reg(rn, 16, st, sp_b), 64, st)
                    rep = g.binop("mul", h, g.const(64, 0x0001_0001_0001_0001, st), st)
                elif (imm5 & 7) == 4:  # DUP .2S / .4S
                    s = g.zext(read_reg(rn, 32, st, sp_b), 64, st)
                    rep = g.binop("mul", s, g.const(64, 0x0000_0001_0000_0001, st), st)
                else:  # DUP .2D
                    rep = read_reg(rn, 64, st, sp_b)
                vregs[rd] = (rep, rep if q_bit else g.const(64, 0, st))
                handled = True
            # MOVI Vd.2D, #0 (0x6f00e400, op=1) or MOVI Vd.4S/8B/16B, #0 (op=0)
            elif (insn & 0x9FF80400) == 0x0F000400 and ((insn >> 16) & 7) == 0 and ((insn >> 5) & 0x1F) == 0:
                vregs[rd] = (g.const(64, 0, st), g.const(64, 0, st))
                handled = True

        if not handled:
            raise RuntimeError(
                f"Unsupported AArch64 instruction at step={st} pc={pc:#x} word={insn:#010x} (op0={op0:#x})"
            )

        if verify_every_step and dst_check is not None and dst_check < 31:
            expected_v = entry["regs_after"][dst_check]
            actual_v = g.val(regs[dst_check])
            if actual_v != expected_v:
                raise AssertionError(
                    f"Lifter concrete mismatch at step={st} pc={pc:#x} word={insn:#010x} "
                    f"X{dst_check}: lifted={actual_v:#x} != unicorn={expected_v:#x}"
                )

    ret_root = regs[0]
    return {
        "graph": g,
        "ret_root": ret_root,
        "final_regs": list(regs[:29]),
        "br_sites": br_sites,
        "bl_targets": bl_targets,
        "tainted_cond_branches": tainted_cond_branches,
        "handler_segments": handler_segments,
        "ro_table_loads": ro_table_loads,
        "symbolic_rodata_table_loads": symbolic_rodata_table_loads,
    }


# ---------------------------------------------------------------------------
# Post-`opt -O3` LLVM IR Parsing, Verification, Secret Scan, and Z3 Solving
# ---------------------------------------------------------------------------

BINOP_RE = re.compile(
    r"^\s*(%[\w.$]+)\s*=\s*(add|sub|mul|and|or|xor|shl|lshr|ashr|udiv|sdiv|urem|srem)\s+(?:(?:nsw|nuw|exact|disjoint)\s+)*i(\d+)\s+([^,]+),\s*(.+)$"
)
CAST_RE = re.compile(
    r"^\s*(%[\w.$]+)\s*=\s*(zext|sext|trunc)\s+(?:(?:nuw|nsw|nneg)\s+)*i(\d+)\s+(\S+)\s+to\s+i(\d+)$"
)
ICMP_RE = re.compile(
    r"^\s*(%[\w.$]+)\s*=\s*icmp\s+(?:samesign\s+)?(\w+)\s+i(\d+)\s+([^,]+),\s*(.+)$"
)
SEL_RE = re.compile(r"^\s*(%[\w.$]+)\s*=\s*select\s+i1\s+([^,]+),\s*i(\d+)\s+([^,]+),\s*i\d+\s+(.+)$")
FSH_RE = re.compile(
    r"^\s*(%[\w.$]+)\s*=\s*(?:tail\s+)?call\s+(?:noundef\s+)?i(\d+)\s+@llvm\.(fshl|fshr)\.i\d+\(i\d+\s+([^,]+),\s*i\d+\s+([^,]+),\s*i\d+\s+([^)]+)\)"
)
UNARY_INTR_RE = re.compile(
    r"^\s*(%[\w.$]+)\s*=\s*(?:tail\s+)?call\s+(?:noundef\s+)?i(\d+)\s+@llvm\.(bswap|bitreverse|ctpop|ctlz|cttz|abs)\.i\d+\(i\d+\s+([^,)]+)"
)
MINMAX_RE = re.compile(
    r"^\s*(%[\w.$]+)\s*=\s*(?:tail\s+)?call\s+(?:noundef\s+)?i(\d+)\s+@llvm\.(umin|umax|smin|smax)\.i\d+\(i\d+\s+([^,]+),\s*i\d+\s+([^)]+)\)"
)
RO_TBL_RE = re.compile(
    r"^(@\.ro_tbl_[\w.$]+)\s*=.*constant\s+\[(\d+)\s+x\s+i8\]\s+(?:\[([^\]]+)\]|c\"([^\"]*)\")"
)
GEP_TBL_RE = re.compile(
    r"^\s*(%[\w.$]+)\s*=\s*getelementptr\s+(?:(?:inbounds|nuw|nusw)\s+)*(?:\[\d+\s+x\s+i8\]|i8),\s*ptr\s+(@\.ro_tbl_[\w.$]+),\s*(?:i64\s+0,\s*)?i64\s+(.+)$"
)
LOAD_TBL_RE = re.compile(
    r"^\s*(%[\w.$]+)\s*=\s*load\s+i(\d+),\s*ptr\s+(%[\w.$]+|@\.ro_tbl_[\w.$]+)(?:,\s*align\s+\d+)?$"
)
RET_RE = re.compile(r"^\s*ret\s+i(\d+)\s+(.+)$")


def _decode_llvm_c_string(escaped: str) -> bytes:
    out = bytearray()
    i = 0
    n = len(escaped)
    while i < n:
        if escaped[i] == "\\" and i + 1 < n:
            if escaped[i + 1] == "\\":
                out.append(0x5C)
                i += 2
                continue
            if i + 2 < n:
                hex_s = escaped[i + 1 : i + 3]
                if all(ch in "0123456789abcdefABCDEF" for ch in hex_s):
                    out.append(int(hex_s, 16))
                    i += 3
                    continue
        out.append(ord(escaped[i]))
        i += 1
    return bytes(out)


def simba_4pt_linear_probe(
    eval_fn: Any,
    n_vars: int,
    width: int = 64,
    verify_points: list[tuple[tuple[int, ...], int]] | None = None,
) -> str | None:
    """Section 15 4-point (0 / -1) SiMBA / MBA-Blast linear-MBA recovery probe.

    For any 1- or 2-variable linear MBA expression over `{1, x, y, x & y}` mod 2^w:
      - 1-var: f(x) = c0 + cx * x, recovered from {0, -1}
      - 2-var: f(x, y) = c0 + cx * x + cy * y + cxy * (x & y),
               recovered from {(0,0), (-1,0), (0,-1), (-1,-1)}
    Verifies against independent random inputs; nonlinear/gated MBA fails verification.
    """
    mask = (1 << width) - 1
    ones = mask
    if n_vars == 1:
        e0 = eval_fn((0,)) & mask
        e1 = eval_fn((ones,)) & mask
        c0 = e0
        cx = (e0 - e1) & mask
        if cx == 0:
            # Constant function (e.g. bounds-clamped trap decoder hitting slot 0
            # at both 0 and -1): not a recovered non-trivial linear MBA expression.
            return None
        pred = lambda pt: (c0 + cx * (pt[0] & mask)) & mask
        tag = f"simba_4pt_linear_1v_i{width}"
    elif n_vars == 2:
        e00 = eval_fn((0, 0)) & mask
        e10 = eval_fn((ones, 0)) & mask
        e01 = eval_fn((0, ones)) & mask
        e11 = eval_fn((ones, ones)) & mask
        c0 = e00
        cx = (e00 - e10) & mask
        cy = (e00 - e01) & mask
        cxy = (e10 + e01 - e00 - e11) & mask
        if cx == 0 and cy == 0 and cxy == 0:
            return None
        pred = lambda pt: (
            c0 + cx * (pt[0] & mask) + cy * (pt[1] & mask) + cxy * ((pt[0] & pt[1]) & mask)
        ) & mask
        tag = f"simba_4pt_linear_2v_i{width}"
    else:
        return None

    pts = verify_points
    if pts is None:
        rng = 0x51A8_A409_C3F1_7E2D
        pts = []
        for _ in range(8):
            tup = []
            for _j in range(n_vars):
                rng = (rng * 6364136223846793005 + 1442695040888963407) & MASK64
                tup.append(rng & mask)
            t = tuple(tup)
            pts.append((t, eval_fn(t) & mask))
    if all(pred(pt) == (exp & mask) for pt, exp in pts):
        return tag
    return None


_IR_NON_CONST_RE = re.compile(
    r"%[A-Za-z0-9_.$\\-]+|@[A-Za-z0-9_.$\\-]+|\bi\d+\b|\balign\s+\d+|!\d+|#\d+"
)
_MW_CAST_RE = re.compile(
    r"^(%[A-Za-z0-9_.$\\-]+)\s*=\s*(?:zext|sext|trunc)\b.*?i\d+\s+(%[A-Za-z0-9_.$\\-]+)\s+to\s+i\d+"
)
_MW_ARITH_RE = re.compile(
    r"^(%[A-Za-z0-9_.$\\-]+)\s*=\s*(?:add|sub|mul|xor|and|or|shl|lshr|ashr|tail\s+call\s+i\d+\s+@llvm\.fsh[lr]\.i\d+|call\s+i\d+\s+@llvm\.fsh[lr]\.i\d+)\b(.*)"
)


def analyze_mixed_width_subdags(body: list[str]) -> dict[str, int]:
    """Count mixed-width cast-to-arithmetic / arithmetic-to-cast sub-DAG roots in lifted IR."""
    cast_defs: dict[str, str] = {}
    arith_defs: dict[str, list[str]] = {}
    for ln in body:
        cm = _MW_CAST_RE.match(ln)
        if cm:
            cast_defs[cm.group(1)] = cm.group(2)
            continue
        am = _MW_ARITH_RE.match(ln)
        if am:
            arith_defs[am.group(1)] = re.findall(r"%[A-Za-z0-9_.$\\-]+", am.group(2))
    roots: set[str] = set()
    edges = 0
    for dst, src in cast_defs.items():
        if src in arith_defs:
            roots.add(dst)
            edges += 1
    for dst, uses in arith_defs.items():
        for u in uses:
            if u in cast_defs:
                roots.add(dst)
                edges += 1
    return {
        "mixed_width_subdag_roots": len(roots),
        "mixed_width_cast_chains": edges,
    }


def summarize_vmpredator_and_tracelift(
    *,
    unique_br_sites: int,
    br_total: int,
    top_br_share_pct: float,
    unique_handlers_traced: int,
    handlers_gt_depth6: int,
    value_only_frontier_blind: bool,
    lifted_generalizes: bool | None,
    tracelift_generalization_rate: float | None,
) -> dict[str, Any]:
    """Summarize Pushan/VMPredator handler-diversity landmarks and TraceLift causal-slice breaks."""
    return {
        "tracelift_causal_slice_break": bool(
            value_only_frontier_blind or (lifted_generalizes is False)
        ),
        "tracelift_generalization_rate": tracelift_generalization_rate,
        "pushan_static_dispatch_collapsed": bool(
            unique_br_sites <= 1 and br_total > 0 and top_br_share_pct >= 90.0
        ),
        "vmpredator_handler_diversity_ratio": round(
            unique_handlers_traced / max(1, br_total), 4
        )
        if br_total > 0
        else 0.0,
        "vmpredator_deep_handler_pct": round(
            100.0 * handlers_gt_depth6 / max(1, unique_handlers_traced), 1
        )
        if unique_handlers_traced > 0
        else 0.0,
    }


def parse_opt_ir_metrics_and_z3(
    ir_text: str,
    args_concrete: list[int],
    expected_ret: int,
    secrets: list[int],
    solve_timeout_ms: int = 3000,
    run_z3: bool = True,
    alt_eval_pairs: list[tuple[list[int], int]] | None = None,
) -> dict[str, Any]:
    """Parse straight-line post-`opt -O3` LLVM IR, verify concrete parity, scan secrets, and run Z3."""
    # Extract body lines inside define ... { ... }
    in_fn = False
    body: list[str] = []
    for ln in ir_text.splitlines():
        s = ln.strip()
        if s.startswith("define ") and "@vtil_lifted" in s:
            in_fn = True
            continue
        if in_fn:
            if s == "}":
                break
            if not s or s.endswith(":") or s.startswith(";"):
                continue
            body.append(s)

    post_opt_insns = len(body)
    mixed_width_cast_ops = 0

    # Parse any embedded immutable .rodata lookup tables emitted by Mode B lifting
    ro_tables: dict[str, bytes] = {}
    for ln in ir_text.splitlines():
        tm = RO_TBL_RE.match(ln.strip())
        if tm:
            tname, tlen_s, arr_s, cstr_s = tm.groups()
            if arr_s is not None:
                raw_b = bytes(int(x.strip().split()[-1]) & 0xFF for x in arr_s.split(",") if x.strip())
            else:
                raw_b = _decode_llvm_c_string(cstr_s or "")
            ro_tables[tname] = raw_b

    # Scan for exposed secret constants under 8-variant algebraic/XOR equivalences
    # (Section 12: raw, negation -v, bitwise-NOT ~v, top-bit-flip v^TOP, (-v)^TOP, (~v)^TOP
    # across both 64-bit and 32-bit widths). Strip SSA/global identifiers, integer type
    # tokens, alignment specifiers, and metadata/attribute tags first so register names
    # like `%v1250` never produce false-positive secret hits.
    TOP64 = 1 << 63
    TOP32 = 1 << 31
    M32 = 0xFFFF_FFFF
    all_nums_64: set[int] = set()
    all_nums_32: set[int] = set()
    for ln in body:
        cleaned = _IR_NON_CONST_RE.sub(" ", ln)
        for tok in re.findall(r"-?\d+", cleaned):
            v = int(tok)
            for cand in (
                v & MASK64,
                (-v) & MASK64,
                (~v) & MASK64,
                (v ^ TOP64) & MASK64,
                ((-v) ^ TOP64) & MASK64,
                ((~v) ^ TOP64) & MASK64,
            ):
                all_nums_64.add(cand)
            for cand32 in (
                v & M32,
                (-v) & M32,
                (~v) & M32,
                (v ^ TOP32) & M32,
                ((-v) ^ TOP32) & M32,
                ((~v) ^ TOP32) & M32,
            ):
                all_nums_32.add(cand32)
    exposed_secrets = [
        hex(s)
        for s in secrets
        if ((s & MASK64) in all_nums_64) or (0 < s <= M32 and (s & M32) in all_nums_32)
    ]

    # Translate straight-line LLVM IR to Z3 BitVecs + verify concrete evaluation!
    z3_args = [z3.BitVec(f"arg{i}", 64) for i in range(len(args_concrete))]
    env: dict[str, z3.BitVecRef | z3.BoolRef] = {f"%arg{i}": z3_args[i] for i in range(len(args_concrete))}
    c_env: dict[str, int] = {f"%arg{i}": a & MASK64 for i, a in enumerate(args_concrete)}
    gep_env: dict[str, tuple[str, z3.BitVecRef, int]] = {}
    def bv_table_lookup(raw: bytes, idx_bv: z3.BitVecRef) -> z3.BitVecRef:
        if z3.is_bv_value(idx_bv):
            iv = idx_bv.as_long()
            return z3.BitVecVal(raw[iv] if 0 <= iv < len(raw) else 0, 8)
        idx_bits = max(1, (len(raw) - 1).bit_length())
        size = 1 << idx_bits
        idx_s = z3.Extract(idx_bits - 1, 0, idx_bv)

        def rec(lo: int, hi: int, bit: int) -> z3.BitVecRef:
            if hi - lo == 1:
                return z3.BitVecVal(raw[lo] if lo < len(raw) else 0, 8)
            mid = (lo + hi) >> 1
            left = rec(lo, mid, bit - 1)
            right = rec(mid, hi, bit - 1)
            if left.eq(right):
                return left
            return z3.If(z3.Extract(bit, bit, idx_s) == 1, right, left)

        return rec(0, size, idx_bits - 1)

    def get_bv(tok: str, w: int) -> tuple[z3.BitVecRef, int]:
        tok = tok.strip()
        if tok in env:
            v = env[tok]
            if z3.is_bool(v):
                v = z3.If(v, z3.BitVecVal(1, 1), z3.BitVecVal(0, 1))
            return v, c_env[tok] & ((1 << w) - 1)
        if tok == "true":
            return z3.BitVecVal(1, 1), 1
        if tok == "false":
            return z3.BitVecVal(0, 1), 0
        if tok in ("undef", "poison"):
            return z3.BitVecVal(0, w), 0
        iv = int(tok) & ((1 << w) - 1)
        return z3.BitVecVal(iv, w), iv

    def get_bool(tok: str) -> tuple[z3.BoolRef, int]:
        tok = tok.strip()
        if tok in env:
            v = env[tok]
            if not z3.is_bool(v):
                v = v != 0
            return v, c_env[tok] & 1
        b = 1 if tok == "true" else 0
        return z3.BoolVal(bool(b)), b

    unparsed = 0
    ret_expr: z3.BitVecRef | None = None
    ret_c: int | None = None

    for ln in body:
        m = BINOP_RE.match(ln)
        if m:
            dst, op, ws, a_tok, b_tok = m.groups()
            w = int(ws)
            mask = (1 << w) - 1
            az, ac = get_bv(a_tok, w)
            bz, bc = get_bv(b_tok, w)
            if op == "add":
                ez, ec = az + bz, (ac + bc) & mask
            elif op == "sub":
                ez, ec = az - bz, (ac - bc) & mask
            elif op == "mul":
                ez, ec = az * bz, (ac * bc) & mask
            elif op == "and":
                ez, ec = az & bz, ac & bc
            elif op == "or":
                ez, ec = az | bz, ac | bc
            elif op == "xor":
                ez, ec = az ^ bz, ac ^ bc
            elif op == "shl":
                ez, ec = az << bz, (ac << (bc % w)) & mask
            elif op == "lshr":
                ez, ec = z3.LShR(az, bz), ac >> (bc % w)
            elif op == "ashr":
                ez, ec = az >> bz, (sxt(ac, w) >> (bc % w)) & mask
            elif op == "udiv":
                ez, ec = z3.UDiv(az, bz), (0 if bc == 0 else (ac // bc) & mask)
            elif op == "sdiv":
                sa, sb = sxt(ac, w), sxt(bc, w)
                ez = az / bz
                ec = 0 if sb == 0 else ((abs(sa) // abs(sb)) * (-1 if (sa < 0) ^ (sb < 0) else 1)) & mask
            elif op == "urem":
                ez, ec = z3.URem(az, bz), (0 if bc == 0 else (ac % bc) & mask)
            elif op == "srem":
                sa, sb = sxt(ac, w), sxt(bc, w)
                ez = z3.SRem(az, bz)
                ec = 0 if sb == 0 else (sa - int(sa / sb) * sb) & mask
            else:
                unparsed += 1
                continue
            env[dst] = ez
            c_env[dst] = ec
            continue

        m = CAST_RE.match(ln)
        if m:
            mixed_width_cast_ops += 1
            dst, op, sws, src_tok, dws = m.groups()
            sw, dw = int(sws), int(dws)
            sz, sc = get_bv(src_tok, sw)
            if op == "zext":
                env[dst] = z3.ZeroExt(dw - sw, sz)
                c_env[dst] = sc & ((1 << dw) - 1)
            elif op == "sext":
                env[dst] = z3.SignExt(dw - sw, sz)
                c_env[dst] = sxt(sc, sw) & ((1 << dw) - 1)
            else:
                env[dst] = z3.Extract(dw - 1, 0, sz)
                c_env[dst] = sc & ((1 << dw) - 1)
            continue

        m = ICMP_RE.match(ln)
        if m:
            dst, pred, ws, a_tok, b_tok = m.groups()
            w = int(ws)
            az, ac = get_bv(a_tok, w)
            bz, bc = get_bv(b_tok, w)
            sa, sb = sxt(ac, w), sxt(bc, w)
            if pred == "eq":
                ez, ec = az == bz, int(ac == bc)
            elif pred == "ne":
                ez, ec = az != bz, int(ac != bc)
            elif pred == "ult":
                ez, ec = z3.ULT(az, bz), int(ac < bc)
            elif pred == "ule":
                ez, ec = z3.ULE(az, bz), int(ac <= bc)
            elif pred == "ugt":
                ez, ec = z3.UGT(az, bz), int(ac > bc)
            elif pred == "uge":
                ez, ec = z3.UGE(az, bz), int(ac >= bc)
            elif pred == "slt":
                ez, ec = az < bz, int(sa < sb)
            elif pred == "sle":
                ez, ec = az <= bz, int(sa <= sb)
            elif pred == "sgt":
                ez, ec = az > bz, int(sa > sb)
            elif pred == "sge":
                ez, ec = az >= bz, int(sa >= sb)
            else:
                unparsed += 1
                continue
            env[dst] = ez
            c_env[dst] = ec
            continue

        m = SEL_RE.match(ln)
        if m:
            dst, c_tok, ws, t_tok, f_tok = m.groups()
            w = int(ws)
            cz, cc = get_bool(c_tok)
            tz, tc = get_bv(t_tok, w)
            fz, fc = get_bv(f_tok, w)
            env[dst] = z3.If(cz, tz, fz)
            c_env[dst] = tc if cc else fc
            continue

        m = FSH_RE.match(ln)
        if m:
            dst, ws, fn, a_tok, b_tok, s_tok = m.groups()
            w = int(ws)
            mask = (1 << w) - 1
            az, ac = get_bv(a_tok, w)
            bz, bc = get_bv(b_tok, w)
            sz, sc = get_bv(s_tok, w)
            sh = sc % w
            if fn == "fshl":
                if a_tok.strip() == b_tok.strip():
                    ez = z3.RotateLeft(az, sz % w) if z3.is_bv_value(sz) else ((az << (sz & (w - 1))) | z3.LShR(az, (w - (sz & (w - 1))) & (w - 1)))
                else:
                    cat = z3.Concat(az, bz)
                    ez = z3.Extract(2 * w - 1, w, cat << z3.ZeroExt(w, sz & (w - 1)))
                ec = ((((ac << w) | bc) << sh) >> w) & mask
            else:
                if a_tok.strip() == b_tok.strip():
                    ez = z3.RotateRight(az, sz % w) if z3.is_bv_value(sz) else (z3.LShR(az, sz & (w - 1)) | (az << ((w - (sz & (w - 1))) & (w - 1))))
                else:
                    cat = z3.Concat(az, bz)
                    ez = z3.Extract(w - 1, 0, z3.LShR(cat, z3.ZeroExt(w, sz & (w - 1))))
                ec = (((ac << w) | bc) >> sh) & mask
            env[dst] = ez
            c_env[dst] = ec
            continue

        m = MINMAX_RE.match(ln)
        if m:
            dst, ws, fn, a_tok, b_tok = m.groups()
            w = int(ws)
            az, ac = get_bv(a_tok, w)
            bz, bc = get_bv(b_tok, w)
            sa, sb = sxt(ac, w), sxt(bc, w)
            if fn == "umin":
                ez, ec = z3.If(z3.ULT(az, bz), az, bz), min(ac, bc)
            elif fn == "umax":
                ez, ec = z3.If(z3.UGT(az, bz), az, bz), max(ac, bc)
            elif fn == "smin":
                ez, ec = z3.If(az < bz, az, bz), (min(sa, sb) & ((1 << w) - 1))
            else:
                ez, ec = z3.If(az > bz, az, bz), (max(sa, sb) & ((1 << w) - 1))
            env[dst] = ez
            c_env[dst] = ec
            continue

        m = UNARY_INTR_RE.match(ln)
        if m:
            dst, ws, fn, a_tok = m.groups()
            w = int(ws)
            az, ac = get_bv(a_tok, w)
            if fn == "bswap":
                nb = w // 8
                bytes_z = [z3.Extract(i * 8 + 7, i * 8, az) for i in range(nb)]
                ez = z3.Concat(*bytes_z)
                ec = int.from_bytes(ac.to_bytes(nb, "little"), "big")
            elif fn == "bitreverse":
                bits_z = [z3.Extract(i, i, az) for i in range(w)]
                ez = z3.Concat(*bits_z)
                ec = int(f"{ac:0{w}b}"[::-1], 2)
            elif fn == "abs":
                sa = sxt(ac, w)
                ez = z3.If(az < 0, -az, az)
                ec = abs(sa) & ((1 << w) - 1)
            elif fn == "ctpop":
                ez = sum(z3.ZeroExt(w - 1, z3.Extract(i, i, az)) for i in range(w))
                ec = ac.bit_count()
            else:
                unparsed += 1
                continue
            env[dst] = ez
            c_env[dst] = ec
            continue

        m = GEP_TBL_RE.match(ln)
        if m:
            dst, tname, idx_tok = m.groups()
            if tname in ro_tables:
                iz, ic = get_bv(idx_tok, 64)
                gep_env[dst] = (tname, iz, ic)
                continue

        m = LOAD_TBL_RE.match(ln)
        if m:
            dst, ws, ptr_tok = m.groups()
            w = int(ws)
            nbytes = w // 8
            if ptr_tok in gep_env:
                tname, iz, ic = gep_env[ptr_tok]
            elif ptr_tok in ro_tables:
                tname, iz, ic = ptr_tok, z3.BitVecVal(0, 64), 0
            else:
                unparsed += 1
                continue
            raw = ro_tables[tname]
            if nbytes == 1:
                ez = bv_table_lookup(raw, iz)
                ec = raw[ic] if 0 <= ic < len(raw) else 0
            else:
                z_bytes = [
                    bv_table_lookup(raw, iz + z3.BitVecVal(bi, 64))
                    for bi in reversed(range(nbytes))
                ]
                ez = z3.Concat(*z_bytes)
                ec = 0
                for bi in range(nbytes):
                    if 0 <= ic + bi < len(raw):
                        ec |= raw[ic + bi] << (bi * 8)
            env[dst] = ez
            c_env[dst] = ec
            continue

        m = RET_RE.match(ln)
        if m:
            ws, tok = m.groups()
            ret_expr, ret_c = get_bv(tok, int(ws))
            continue

        unparsed += 1

    # Concrete semantic self-check of post-opt lifted IR!
    opt_parity_ok = unparsed == 0 and ret_c == (expected_ret & MASK64)

    z3_nodes = 0
    z3_status = "skipped"
    z3_ms = 0.0
    lifted_simba_4pt: str | None = None
    lifted_generalizes: bool | None = None
    tracelift_generalization_rate: float | None = None
    mw_subdag = analyze_mixed_width_subdags(body)
    if run_z3 and opt_parity_ok and ret_expr is not None:
        # Section 13 (Tier 94): Cross-input generalization test — evaluate the
        # single-trace lifted Z3 expression on alternate inputs and check
        # whether it agrees with the real binary's outputs. Implicit-flow
        # propagation breaks single-trace generalization even on branchless code.
        if alt_eval_pairs:
            gen_passed = 0
            for alt_a, expected_alt_r in alt_eval_pairs:
                try:
                    subs = [
                        (z3_args[i], z3.BitVecVal(alt_a[i] & MASK64, 64))
                        for i in range(min(len(z3_args), len(alt_a)))
                    ]
                    val = z3.simplify(z3.substitute(ret_expr, subs))
                    if isinstance(val, z3.BitVecNumRef) and (val.as_long() & MASK64) == (expected_alt_r & MASK64):
                        gen_passed += 1
                except Exception:
                    pass
            lifted_generalizes = gen_passed == len(alt_eval_pairs)
            tracelift_generalization_rate = round(gen_passed / len(alt_eval_pairs), 4)
        # Section 15: 4-point (0 / -1) SiMBA linear-MBA recovery probe on the lifted whole-function expression
        if len(z3_args) in (1, 2):
            try:
                def _eval_lifted_z3(pt: tuple[int, ...]) -> int:
                    subs = [(z3_args[i], z3.BitVecVal(pt[i] & MASK64, 64)) for i in range(len(z3_args))]
                    v = z3.simplify(z3.substitute(ret_expr, *subs))
                    return v.as_long() & MASK64 if z3.is_bv_value(v) else -1

                lifted_simba_4pt = simba_4pt_linear_probe(_eval_lifted_z3, len(z3_args), 64)
            except Exception:
                lifted_simba_4pt = None
        # Count unique AST nodes on simplified Z3 expression (bounded)
        try:
            simp = z3.simplify(ret_expr)
        except Exception:
            simp = ret_expr
        seen_ids: set[int] = set()
        stk = [simp]
        while stk and len(seen_ids) < 100_000:
            cur = stk.pop()
            cid = cur.get_id()
            if cid in seen_ids:
                continue
            seen_ids.add(cid)
            for ch in cur.children():
                stk.append(ch)
        z3_nodes = len(seen_ids)

        # Solve for arg0 with arg1 fixed to concrete value matching expected_ret
        # (measuring solver cost to invert the lifted path expression!)
        solver = z3.Solver()
        solver.set("timeout", solve_timeout_ms)
        if len(z3_args) > 1:
            solver.add(z3_args[1] == z3.BitVecVal(args_concrete[1] & MASK64, 64))
        solver.add(simp == z3.BitVecVal(expected_ret & MASK64, 64))
        t0 = time.perf_counter()
        res = solver.check()
        z3_ms = (time.perf_counter() - t0) * 1000.0
        z3_status = str(res)

    return {
        "post_vtil_opt_insns": post_opt_insns,
        "mixed_width_cast_ops": mixed_width_cast_ops,
        "mixed_width_subdag_roots": mw_subdag["mixed_width_subdag_roots"],
        "mixed_width_cast_chains": mw_subdag["mixed_width_cast_chains"],
        "mixed_width_z3_resistant": bool(
            mw_subdag["mixed_width_subdag_roots"] > 0 and z3_status == "unknown"
        ),
        "unparsed_opt_insns": unparsed,
        "opt_semantic_parity": opt_parity_ok,
        "exposed_secrets": exposed_secrets,
        "exposed_secret_count": len(exposed_secrets),
        "lifted_simba_4pt_recovered": lifted_simba_4pt is not None,
        "lifted_simba_4pt_kind": lifted_simba_4pt,
        "lifted_generalizes_to_alt_inputs": lifted_generalizes,
        "tracelift_generalization_rate": tracelift_generalization_rate,
        "z3_ast_nodes": z3_nodes,
        "z3_solve_status": z3_status,
        "z3_solve_ms": round(z3_ms, 2),
    }


# ---------------------------------------------------------------------------
# Syntia / QSynthesis-Style Handler I/O Synthesis Probe
# ---------------------------------------------------------------------------


def probe_handler_synthesis(
    elf: ElfImage,
    trace: list[dict[str, Any]],
    handler_segments: list[dict[str, Any]],
) -> dict[str, Any]:
    """Segment unique handlers between BRs and probe low-arity I/O synthesis."""
    # Deduplicate by handler entry_pc (sample up to 40 unique handlers)
    by_entry: dict[int, dict[str, Any]] = {}
    for seg in handler_segments:
        epc = seg["entry_pc"]
        if epc not in by_entry:
            by_entry[epc] = seg

    low_arity_pure = 0
    synthesized = 0
    simba_4pt_recovered = 0
    max_handler_ast_depth = 0
    handlers_gt_depth6 = 0
    synth_ops: collections.Counter[str] = collections.Counter()

    rng_state = 0x9E37_79B9_7F4A_7C15

    def next_u64() -> int:
        nonlocal rng_state
        rng_state = (rng_state + 0x9E37_79B9_7F4A_7C15) & MASK64
        z = rng_state
        z = ((z ^ (z >> 30)) * 0xBF58_476D_1CE4_E5B9) & MASK64
        z = ((z ^ (z >> 27)) * 0x94D0_49BB_1331_11EB) & MASK64
        return (z ^ (z >> 31)) & MASK64

    for epc, seg in list(by_entry.items())[:40]:
        sub = trace[seg["start_idx"] : seg["end_idx"] + 1]
        if len(sub) < 2 or len(sub) > 512:
            continue
        # Lift just this handler segment treating entry X0..X28 as symbolic inputs!
        # Find registers read before written and registers modified in this handler.
        init_regs = sub[0]["regs_before"]
        end_regs = sub[-1]["regs_after"]
        changed_regs = [r for r in range(29) if end_regs[r] != init_regs[r]]
        if not changed_regs:
            continue

        # Run exact concrete-seeded sub-trace lifting starting from symbolic X0..X28
        # with Unicorn's observed pre-segment stack reads (eliminating fake `mul *, 0`
        # artifacts caused by zero-filled stack slots).
        try:
            res = lift_trace_to_vtil_ssa(
                elf,
                sub,
                init_regs[:29],
                verify_every_step=False,
                seed_mem_from_reads=True,
            )
        except Exception:
            continue
        g: SSAGraph = res["graph"]
        # Only probe genuinely modified GP registers (skip unchanged X0 so an
        # untouched register never triggers a bogus `x ^ 0` identity hit).
        final_regs = res.get("final_regs", [res["ret_root"]])
        out_id: int | None = None
        nodes: set[int] = set()
        live_in: set[int] = set()
        for r in changed_regs:
            if r >= len(final_regs):
                continue
            cand_id = final_regs[r]
            c_nodes, _, c_live = g.backward_slice(cand_id)
            if c_live and len(c_live) <= 2 and 2 < len(c_nodes) <= 400:
                out_id = cand_id
                nodes = c_nodes
                live_in = c_live
                break
        if out_id is None:
            continue
        # VMPredator-style handler AST-depth metric (cutoff at depth > 6).
        depth_memo: dict[int, int] = {}
        for nid in sorted(nodes):
            op, _w, args, _cv, _st = g.nodes[nid]
            if op in ("arg", "const") or not args:
                depth_memo[nid] = 0
            else:
                depth_memo[nid] = 1 + max((depth_memo.get(a, 0) for a in args), default=0)
        h_depth = depth_memo.get(out_id, 0)
        if h_depth > max_handler_ast_depth:
            max_handler_ast_depth = h_depth
        if h_depth > 6:
            handlers_gt_depth6 += 1
        low_arity_pure += 1
        live_list = sorted(live_in)

        # Evaluate the handler's lifted SSA DAG on 8 random concrete inputs
        def eval_dag(input_map: dict[int, int]) -> int:
            memo: dict[int, int] = {}
            for nid in sorted(nodes):
                op, w, args, cv, _st = g.nodes[nid]
                mask = (1 << w) - 1
                if op == "arg":
                    memo[nid] = input_map[args[0]] & mask
                elif op == "const":
                    memo[nid] = cv & mask
                elif op == "zext":
                    memo[nid] = memo[args[0]] & mask
                elif op == "sext":
                    memo[nid] = sxt(memo[args[0]], g.width(args[0])) & mask
                elif op == "trunc":
                    memo[nid] = memo[args[0]] & mask
                elif op == "add":
                    memo[nid] = (memo[args[0]] + memo[args[1]]) & mask
                elif op == "sub":
                    memo[nid] = (memo[args[0]] - memo[args[1]]) & mask
                elif op == "mul":
                    memo[nid] = (memo[args[0]] * memo[args[1]]) & mask
                elif op == "and":
                    memo[nid] = memo[args[0]] & memo[args[1]]
                elif op == "or":
                    memo[nid] = memo[args[0]] | memo[args[1]]
                elif op == "xor":
                    memo[nid] = memo[args[0]] ^ memo[args[1]]
                elif op == "shl":
                    memo[nid] = (memo[args[0]] << (memo[args[1]] % w)) & mask
                elif op == "lshr":
                    memo[nid] = memo[args[0]] >> (memo[args[1]] % w)
                elif op == "ashr":
                    memo[nid] = (sxt(memo[args[0]], w) >> (memo[args[1]] % w)) & mask
                elif op == "select":
                    memo[nid] = memo[args[1]] if memo[args[0]] else memo[args[2]]
                elif op.startswith("icmp_"):
                    a0, b0 = memo[args[0]], memo[args[1]]
                    p = op[5:]
                    if p == "eq":
                        memo[nid] = int(a0 == b0)
                    elif p == "ne":
                        memo[nid] = int(a0 != b0)
                    elif p == "ult":
                        memo[nid] = int(a0 < b0)
                    elif p == "uge":
                        memo[nid] = int(a0 >= b0)
                    else:
                        memo[nid] = int(sxt(a0, g.width(args[0])) < sxt(b0, g.width(args[0])))
                else:
                    memo[nid] = cv
            return memo[out_id]

        samples = []
        for _ in range(8):
            imap = {r: next_u64() for r in live_list}
            samples.append((imap, eval_dag(imap)))

        matched_tpl: str | None = None
        if len(live_list) == 1:
            r0 = live_list[0]
            c_xor = samples[0][1] ^ samples[0][0][r0]
            c_add = (samples[0][1] - samples[0][0][r0]) & MASK64
            if all((s[0][r0] ^ c_xor) == s[1] for s in samples):
                matched_tpl = "x ^ C"
            elif all(((s[0][r0] + c_add) & MASK64) == s[1] for s in samples):
                matched_tpl = "x + C"
            else:
                for sh in range(1, 64):
                    if all((((s[0][r0] >> sh) | ((s[0][r0] << (64 - sh)) & MASK64)) & MASK64) == s[1] for s in samples):
                        matched_tpl = f"ror(x, {sh})"
                        break
        else:
            r0, r1 = live_list[0], live_list[1]
            cands = {
                "a + b": lambda a, b: (a + b) & MASK64,
                "a - b": lambda a, b: (a - b) & MASK64,
                "b - a": lambda a, b: (b - a) & MASK64,
                "a ^ b": lambda a, b: a ^ b,
                "a & b": lambda a, b: a & b,
                "a | b": lambda a, b: a | b,
                "a * b": lambda a, b: (a * b) & MASK64,
            }
            for name, fn in cands.items():
                if all(fn(s[0][r0], s[0][r1]) == s[1] for s in samples):
                    matched_tpl = name
                    break
        if matched_tpl is None:
            # Section 15: 4-point (0 / -1) SiMBA / MBA-Blast linear-MBA recovery on handler DAG!
            # Always include the actual observed concrete handler input/output point in
            # `verify_points` so bounded trap-clamped decoders (which map random OOB inputs
            # to 0/InvalidSlot, falsely matching `f(x) == 0` on random samples) are never
            # miscounted as recovered linear MBA!
            def _eval_h(pt: tuple[int, ...]) -> int:
                return eval_dag({live_list[i]: pt[i] for i in range(len(live_list))})

            obs_pt = tuple(init_regs[r] for r in live_list)
            obs_out = g.val(out_id)
            verify_pts = [(obs_pt, obs_out)] + [
                (tuple(s[0][r] for r in live_list), s[1]) for s in samples
            ]
            simba_hit = simba_4pt_linear_probe(_eval_h, len(live_list), 64, verify_points=verify_pts)
            if simba_hit is None:
                obs_pt32 = tuple(v & 0xFFFF_FFFF for v in obs_pt)
                verify_pts_32 = [(obs_pt32, obs_out & 0xFFFF_FFFF)] + [
                    (tuple(s[0][r] & 0xFFFF_FFFF for r in live_list), s[1] & 0xFFFF_FFFF)
                    for s in samples
                ]
                simba_hit = simba_4pt_linear_probe(
                    lambda pt: _eval_h(pt) & 0xFFFF_FFFF, len(live_list), 32, verify_points=verify_pts_32
                )
            if simba_hit is not None:
                matched_tpl = simba_hit
                simba_4pt_recovered += 1

        if matched_tpl:
            synthesized += 1
            synth_ops[matched_tpl] += 1

    rate = round(100.0 * synthesized / low_arity_pure, 1) if low_arity_pure else 0.0
    return {
        "unique_handlers_traced": len(by_entry),
        "low_arity_pure_handlers": low_arity_pure,
        "synthesized_handlers": synthesized,
        "simba_4pt_handlers": simba_4pt_recovered,
        "max_handler_ast_depth": max_handler_ast_depth,
        "handlers_gt_depth6": handlers_gt_depth6,
        "handler_synthesis_rate_pct": rate,
        "synthesized_templates": dict(synth_ops),
    }


# ---------------------------------------------------------------------------
# Concolic Branch-Flip Forgery Resilience Probe
# ---------------------------------------------------------------------------


def probe_branch_flip_resilience(
    elf: ElfImage,
    fn_addr: int,
    spec: dict[str, Any],
    base_res: dict[str, Any],
    tainted_branches: list[dict[str, Any]],
    max_flips: int = 12,
) -> dict[str, Any]:
    """Flip tainted conditional branches in Unicorn without solving predicates."""
    # Deduplicate by static PC so we test distinct branch sites
    seen_pcs: set[int] = set()
    sites: list[dict[str, Any]] = []
    for br in tainted_branches:
        if br["pc"] not in seen_pcs:
            seen_pcs.add(br["pc"])
            sites.append(br)
        if len(sites) >= max_flips:
            break

    corrupted = 0
    trapped_cnt = 0
    silent_corrupt_cnt = 0
    clean_alt = 0
    auth_forgery_succeeded = False
    base_ret = base_res["ret"]
    step_cap = max(10_000, base_res["steps"] * 3)
    def _rotl64(v: int, k: int) -> int:
        v &= MASK64
        return ((v << k) | (v >> (64 - k))) & MASK64

    # Exact valid alternative-arm outputs for each benchmark target so silent
    # non-crashing data-bound integrity corruption (`ret` scrambled) is
    # distinguished accurately from clean concolic alternate-path execution.
    forged_grant_val: int | None = None
    valid_alt_set: set[int] = set()
    check_kind = spec.get("valid_alt_check")
    if check_kind == "auth_gate" and len(spec["args"]) >= 2:
        tok_a, chal_a = spec["args"][0] & MASK64, spec["args"][1] & MASK64
        p_a = (tok_a ^ 0x61C8864680B583EB) & MASK64
        q_a = (chal_a * 0x94D049BB133111EB) & MASK64
        p_a = (_rotl64((p_a + q_a) & MASK64, 17) ^ 0x517CC1B727220A95) & MASK64
        q_a = (((p_a * 0xBF58476D1CE4E5B9) & MASK64) ^ (q_a >> 13)) & MASK64
        p_a = (p_a ^ ((_rotl64(q_a, 29) + 0x9E3779B97F4A7C15) & MASK64)) & MASK64
        forged_grant_val = 0x1000000000000000 | (p_a & 0x0FFFFFFFFFFFFFFF)
    elif check_kind == "dense_dispatch" and len(spec["args"]) >= 2:
        payload_a = spec["args"][1] & MASK64
        acc0 = (((payload_a ^ 0x3C6EF372FE94F82B) & MASK64) * 0x9E3779B97F4A7C15) & MASK64
        for arm in range(7):
            if arm == 0:
                a = _rotl64((acc0 + 0xA54FF53A5F1D36F1) & MASK64, 13)
            elif arm == 1:
                a = _rotl64(acc0 ^ 0x510E527FADE682D1, 17)
            elif arm == 2:
                a = (((acc0 * 0x9B05688C2B3E6C1F) & MASK64) ^ _rotl64(payload_a, 9)) & MASK64
            elif arm == 3:
                a = (_rotl64((acc0 + payload_a) & MASK64, 23) ^ 0xA54FF53A5F1D36F1) & MASK64
            elif arm == 4:
                a = (((acc0 ^ 0x510E527FADE682D1) + ((payload_a * 0x9B05688C2B3E6C1F) & MASK64)) & MASK64)
            elif arm == 5:
                a = ((_rotl64(acc0 ^ payload_a, 31) + 0x3C6EF372FE94F82B) & MASK64)
            else:
                a = ((acc0 ^ 0x510E527FADE682D1) ^ _rotl64(acc0, 7)) & MASK64
            valid_alt_set.add((a ^ (a >> 29)) & MASK64)
    elif check_kind == "state_crc" and len(spec["args"]) >= 2:
        seed_a = spec["args"][0] & MASK64
        acc0 = (seed_a ^ 0xD6E8FEB86659FD93) & MASK64
        lane0 = ((seed_a >> 17) | 1) & MASK64
        # Enumerate all clean branch-flip states for loop lengths 0..8 (1-flip on
        # inner parity branch or loop exit branch).
        states = [(acc0, lane0)]
        valid_alt_set.add((acc0 ^ lane0) & MASK64)
        for i in range(8):
            next_states = []
            for ac, ln in states:
                sk = (((i * 0x9E3779B97F4A7C15) & MASK64) ^ ln) & MASK64
                for take_odd in (True, False):
                    if take_odd:
                        nac = (_rotl64(ac ^ sk, 11) + 0x5851F42D4C957F2D) & MASK64
                    else:
                        nac = (((ac * 0x2545F4914F6CDD1D) & MASK64) ^ _rotl64(sk, 7)) & MASK64
                    nln = (_rotl64((ln + nac) & MASK64, 5) ^ 0x14057B7EF767814F) & MASK64
                    valid_alt_set.add((nac ^ nln) & MASK64)
                    if len(next_states) < 256:
                        next_states.append((nac, nln))
            states = next_states

    for br in sites:
        if br["kind"] == "csel":
            alt = execute_and_trace(
                elf,
                fn_addr,
                spec["args"],
                max_steps=step_cap,
                flip_step=br["step"] + 1,
                flip_reg=br["flip_reg"],
                flip_reg_val=br["flip_reg_val"],
            )
        else:
            alt = execute_and_trace(
                elf,
                fn_addr,
                spec["args"],
                max_steps=step_cap,
                flip_step=br["step"] + 1,
                flip_target_pc=br["untaken_pc"],
            )
        if alt["trapped"]:
            corrupted += 1
            trapped_cnt += 1
            continue
        ret = alt["ret"]
        check = spec.get("valid_alt_check")
        if check == "auth_gate":
            # A clean branch flip that executes the grant arm and produces the
            # exact forged proof (or valid deny tag) is a concolic forgery;
            # silent data-bound corruption returns scrambled non-proof data.
            if forged_grant_val is not None and ret == forged_grant_val:
                auth_forgery_succeeded = True
                clean_alt += 1
            elif ret == base_ret or (ret >> 48) == 0xBAD0:
                clean_alt += 1
            else:
                corrupted += 1
                silent_corrupt_cnt += 1
        elif check == "tier_policy":
            # Valid tier outputs for units=50 are 0, 50*1250, 50*1125, 50*1000,
            # 50*990 (optionally *85/100 or -500)
            valid_vals = {0}
            for p in (1250, 1125, 1000, 990):
                t = 50 * p
                valid_vals.update({t, (t * 85) // 100, t - 500})
            if ret in valid_vals:
                clean_alt += 1
            else:
                corrupted += 1
                silent_corrupt_cnt += 1
        elif check in ("dense_dispatch", "state_crc"):
            if ret in valid_alt_set and ret != base_ret:
                clean_alt += 1
            else:
                corrupted += 1
                silent_corrupt_cnt += 1
        else:
            if ret != base_ret:
                clean_alt += 1
            else:
                corrupted += 1
                silent_corrupt_cnt += 1

    tested = len(sites)
    resilience = round(100.0 * corrupted / tested, 1) if tested else 0.0
    out: dict[str, Any] = {
        "tainted_branches_tested": tested,
        "branch_flips_corrupted": corrupted,
        "branch_flips_trapped": trapped_cnt,
        "branch_flips_silent_corrupt": silent_corrupt_cnt,
        "branch_flips_clean_alt": clean_alt,
        "branch_flip_resilience_pct": resilience,
    }
    if spec.get("valid_alt_check") == "auth_gate":
        out["auth_forgery_blocked"] = not auth_forgery_succeeded
    return out


# ---------------------------------------------------------------------------
# Build + Full Evaluation Driver
# ---------------------------------------------------------------------------


def build_variant_elf(
    llvm_bin: Path,
    lyra_bin: Path,
    src: Path,
    profile_name: str,
    lyra_flags: list[str],
    out_dir: Path,
    *,
    use_annotations: bool = False,
) -> tuple[Path, float]:
    out_dir.mkdir(parents=True, exist_ok=True)
    obj = out_dir / f"{profile_name}.o"
    elf = out_dir / f"{profile_name}.elf"
    clangxx = llvm_bin / "clang++"
    lld = llvm_bin / "ld.lld"

    cxx_cmd = [
        str(clangxx),
        "--target=aarch64-unknown-linux-gnu",
        "-std=c++20",
        "-O2",
        "-ffreestanding",
        "-fno-exceptions",
        "-fno-rtti",
        "-fno-stack-protector",
        "-mno-outline-atomics",
        "-fno-builtin",
        "-I",
        str(ROOT / "include"),
        *(["-DTRACE_USE_ANNOTATIONS"] if use_annotations else []),
        "-c",
        str(src),
        "-o",
        str(obj),
    ]
    env = os.environ.copy()
    env["LYRA_LLVM_BIN"] = str(llvm_bin)
    env["LLVM_SYS_231_PREFIX"] = str(llvm_bin.parent)

    t0 = time.perf_counter()
    if lyra_flags:
        cmd = [str(lyra_bin), "cc", *lyra_flags, "--", *cxx_cmd]
    else:
        cmd = cxx_cmd
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
    build_ms = (time.perf_counter() - t0) * 1000.0
    if proc.returncode != 0:
        raise RuntimeError(f"build failed for {profile_name}:\n{proc.stderr}\n{proc.stdout}")

    link_cmd = [
        str(lld),
        "-static",
        "-e",
        "0",
        "--image-base=0x400000",
        "--no-undefined",
        "-u",
        "td_arx_mix",
        "-u",
        "td_tier_policy",
        "-u",
        "td_state_crc",
        "-u",
        "td_auth_gate",
        str(obj),
        "-o",
        str(elf),
    ]
    lproc = subprocess.run(link_cmd, env=env, capture_output=True, text=True)
    if lproc.returncode != 0:
        raise RuntimeError(f"link failed for {profile_name}:\n{lproc.stderr}")
    return elf, round(build_ms, 1)


def evaluate_profile(
    llvm_bin: Path,
    lyra_bin: Path,
    src: Path,
    profile_name: str,
    lyra_flags: list[str],
    work_dir: Path,
    plain_oracles: dict[str, dict[str, Any]] | None,
    solve_timeout_ms: int,
    *,
    use_annotations: bool = False,
) -> dict[str, Any]:
    elf_path, build_ms = build_variant_elf(
        llvm_bin,
        lyra_bin,
        src,
        profile_name,
        lyra_flags,
        work_dir / profile_name,
        use_annotations=use_annotations,
    )
    elf = ElfImage(elf_path)
    opt_bin = llvm_bin / "opt"
    targets_out: dict[str, Any] = {}

    for spec in TARGET_SPECS:
        tname = spec["name"]
        fn_addr, fn_size = elf.symbols[tname]
        fn_raw = bytes(elf.ro_bytes.get(fn_addr + off, 0) for off in range(fn_size))
        trap_landmarks = sum(
            1
            for off in range(0, len(fn_raw) - 3, 4)
            if (int.from_bytes(fn_raw[off : off + 4], "little") & 0xFFE0001F) == 0xD4200000
        )
        tr = execute_and_trace(elf, fn_addr, spec["args"])
        if tr["trapped"]:
            raise RuntimeError(f"{profile_name}/{tname} trapped in Unicorn: {tr['trap_reason']}")
        if plain_oracles is not None:
            exp = plain_oracles[tname]["ret"]
            if tr["ret"] != exp:
                raise RuntimeError(f"{profile_name}/{tname} oracle mismatch: got {tr['ret']:#x} != plain {exp:#x}")

        # Mode A (Sections 6-12): Classic value-only VTIL/backward slice (rodata reads = constants)
        lifted_vo = lift_trace_to_vtil_ssa(
            elf, tr["trace"], spec["args"], verify_every_step=True, symbolic_rodata_tables=False
        )
        vo_g: SSAGraph = lifted_vo["graph"]
        vo_root = lifted_vo["ret_root"]
        _vo_bwd_nodes, vo_bwd_steps, vo_live_args = vo_g.backward_slice(vo_root)

        # Empirical input-reachability check (Section 12/15 frontier oracle):
        # perturb each input argument in Unicorn to see which args genuinely affect the output.
        empirically_live_args: list[int] = []
        for ai in range(len(spec["args"])):
            for delta in (1, 0x0101_0101, 0x1000_0001):
                pargs = list(spec["args"])
                pargs[ai] = (pargs[ai] ^ delta) & MASK64
                ptr = execute_and_trace(elf, fn_addr, pargs, max_steps=max(200_000, tr["steps"] * 4))
                if not ptr["trapped"] and ptr["ret"] != tr["ret"]:
                    empirically_live_args.append(ai)
                    break
        # Mode B (Section 12 "Way out one: let addresses be data"):
        # If address-mediated .rodata table loads occur, re-lift keeping bounded .rodata table loads
        # symbolic so `opt -O3`, Z3, and fwd∩bwd slicing are evaluated against the upgraded attacker!
        if lifted_vo["ro_table_loads"]:
            lifted = lift_trace_to_vtil_ssa(
                elf, tr["trace"], spec["args"], verify_every_step=True, symbolic_rodata_tables=True
            )
        else:
            lifted = lifted_vo
        g: SSAGraph = lifted["graph"]
        ret_root = lifted["ret_root"]

        # Section 12 frontier alarm: inputs that are data-live through address-mediated .rodata
        # tables (Mode B) and empirically live, yet vanish from classic value-only slicing (Mode A).
        _sym_nodes_pre, _sym_steps_pre, sym_live_args_pre = g.backward_slice(ret_root)
        value_only_lost_args = sorted((set(sym_live_args_pre) & set(empirically_live_args)) - set(vo_live_args))
        value_only_frontier_blind = bool(value_only_lost_args)

        # Attack 1: VMHunt / VTIL Landmarks
        raw_insns = tr["steps"]
        unique_pcs = len({e["pc"] for e in tr["trace"]})
        br_sites: collections.Counter[int] = lifted["br_sites"]
        br_total = sum(br_sites.values())
        top_br = br_sites.most_common(1)[0][1] if br_sites else 0
        top_br_share = round(100.0 * top_br / br_total, 1) if br_total else 0.0

        bl_targets: collections.Counter[int] = lifted["bl_targets"]
        bl_total = sum(bl_targets.values())
        top_bl = bl_targets.most_common(1)[0][1] if bl_targets else 0
        top_bl_share = round(100.0 * top_bl / bl_total, 1) if bl_total else 0.0

        # Attack 2: VTIL Straight-Line SSA Lifting -> LLVM `opt -O3`
        ll_pre, pre_opt_insns = g.to_llvm_ir(ret_root)
        ll_pre_path = work_dir / profile_name / f"{tname}.pre.ll"
        ll_opt_path = work_dir / profile_name / f"{tname}.opt.ll"
        ll_pre_path.write_text(ll_pre, encoding="utf-8")
        oproc = subprocess.run(
            [str(opt_bin), "-passes=default<O3>", "-S", str(ll_pre_path), "-o", str(ll_opt_path)],
            capture_output=True,
            text=True,
        )
        if oproc.returncode != 0:
            raise RuntimeError(f"opt -O3 failed on {profile_name}/{tname}:\n{oproc.stderr}")
        ll_opt = ll_opt_path.read_text(encoding="utf-8")

        alt_eval_pairs: list[tuple[list[int], int]] = []
        for ai, a_args in enumerate(spec.get("alt_args", [])):
            if plain_oracles is not None and ai < len(plain_oracles[tname].get("alt_rets", [])):
                alt_eval_pairs.append((a_args, plain_oracles[tname]["alt_rets"][ai]))
            else:
                atr0 = execute_and_trace(elf, fn_addr, a_args)
                if not atr0["trapped"]:
                    alt_eval_pairs.append((a_args, atr0["ret"]))
        opt_z3 = parse_opt_ir_metrics_and_z3(
            ll_opt,
            spec["args"],
            tr["ret"],
            spec["secrets"],
            solve_timeout_ms=solve_timeout_ms,
            alt_eval_pairs=alt_eval_pairs,
        )

        # Attack 3: Backward Taint Slicing + Section 15 Forward∩Backward Input Slice
        slice_nodes, slice_steps, live_args = g.backward_slice(ret_root)
        fwd_bwd_nodes, fwd_bwd_steps, _ = g.forward_backward_slice(ret_root)
        taint_pct = round(100.0 * len(slice_steps) / raw_insns, 1) if raw_insns else 0.0
        fwd_bwd_pct = round(100.0 * len(fwd_bwd_steps) / raw_insns, 1) if raw_insns else 0.0
        vo_slice_pct = round(100.0 * len(vo_bwd_steps) / raw_insns, 1) if raw_insns else 0.0

        # Attack 4b: Concolic Branch-Flip Resilience
        flip_res = probe_branch_flip_resilience(elf, fn_addr, spec, tr, lifted["tainted_cond_branches"])

        # Attack 5: Syntia / QSynthesis Handler Synthesis
        synth_res = probe_handler_synthesis(elf, tr["trace"], lifted["handler_segments"])

        # Attack 6 (Mode C): Multi-Trace Differential Probe across alternate inputs
        diff_res: dict[str, Any] = {}
        alt_list = spec.get("alt_args", [])
        if alt_list:
            diff_parity_ok = True
            diff_secrets: set[str] = set(opt_z3["exposed_secrets"])
            diff_min_opt = opt_z3["post_vtil_opt_insns"]
            # Compare mid-trace GP register fingerprint across distinct inputs
            # to verify invocation-local masks actually vary with inputs.
            def _mid_fp(trace_rows: list[dict[str, Any]]) -> tuple[int, ...]:
                if not trace_rows:
                    return ()
                mid = trace_rows[len(trace_rows) // 2]["regs_after"]
                return tuple(mid[1:16])

            fps: set[tuple[int, ...]] = {_mid_fp(tr["trace"])}
            alt_rets: list[int] = []
            # Tier 80: differential trace-alignment divergence probe — across
            # matching PC prefix steps between base and alternate inputs, count
            # what fraction of live GP register values differ (measures whether
            # invocation-local masks/shares diverge immediately from entry).
            base_pcs = [e["pc"] for e in tr["trace"]]
            align_div_pcts: list[float] = []
            vpc_state_div_pcts: list[float] = []
            for ai, a_args in enumerate(alt_list):
                atr = execute_and_trace(elf, fn_addr, a_args)
                if atr["trapped"]:
                    diff_parity_ok = False
                    continue
                alt_rets.append(atr["ret"])
                if plain_oracles is not None:
                    p_alts = plain_oracles[tname].get("alt_rets", [])
                    if ai < len(p_alts) and atr["ret"] != p_alts[ai]:
                        diff_parity_ok = False
                fps.add(_mid_fp(atr["trace"]))
                alt_pcs = [e["pc"] for e in atr["trace"]]
                pfx_len = 0
                for bp, ap in zip(base_pcs, alt_pcs):
                    if bp != ap:
                        break
                    pfx_len += 1
                if pfx_len >= 8:
                    samp = max(1, pfx_len // 32)
                    diff_slots = 0
                    tot_slots = 0
                    for si in range(0, pfx_len, samp):
                        r_b = tr["trace"][si]["regs_after"]
                        r_a = atr["trace"][si]["regs_after"]
                        for ri in range(1, 20):
                            tot_slots += 1
                            if r_b[ri] != r_a[ri]:
                                diff_slots += 1
                    align_div_pcts.append(round(100.0 * diff_slots / max(1, tot_slots), 1))
                    # Tier 92 Pushan check: compare live GP register states at
                    # matching `br xN` indirect-branch transitions across inputs.
                    br_diff = 0
                    br_tot = 0
                    for si in range(pfx_len):
                        if (tr["trace"][si]["word"] & 0xFFFFFC1F) == 0xD61F0000:
                            r_b = tr["trace"][si]["regs_before"]
                            r_a = atr["trace"][si]["regs_before"]
                            for ri in range(0, 20):
                                br_tot += 1
                                if r_b[ri] != r_a[ri]:
                                    br_diff += 1
                    if br_tot > 0:
                        vpc_state_div_pcts.append(round(100.0 * br_diff / br_tot, 1))
                alifted = lift_trace_to_vtil_ssa(
                    elf, atr["trace"], a_args, verify_every_step=False, symbolic_rodata_tables=True
                )
                ag: SSAGraph = alifted["graph"]
                all_pre, _ = ag.to_llvm_ir(alifted["ret_root"])
                all_pre_p = work_dir / profile_name / f"{tname}.alt{ai}.pre.ll"
                all_opt_p = work_dir / profile_name / f"{tname}.alt{ai}.opt.ll"
                all_pre_p.write_text(all_pre, encoding="utf-8")
                aproc = subprocess.run(
                    [str(opt_bin), "-passes=default<O3>", "-S", str(all_pre_p), "-o", str(all_opt_p)],
                    capture_output=True,
                    text=True,
                )
                if aproc.returncode != 0:
                    diff_parity_ok = False
                    continue
                a_opt = parse_opt_ir_metrics_and_z3(
                    all_opt_p.read_text(encoding="utf-8"),
                    a_args,
                    atr["ret"],
                    spec["secrets"],
                    solve_timeout_ms=0,
                    run_z3=False,
                )
                if not a_opt["opt_semantic_parity"]:
                    diff_parity_ok = False
                diff_secrets.update(a_opt["exposed_secrets"])
                diff_min_opt = min(diff_min_opt, a_opt["post_vtil_opt_insns"])
            diff_res = {
                "alt_rets": alt_rets,
                "diff_parity_ok": diff_parity_ok,
                "diff_secret_leaks": len(diff_secrets),
                "diff_mask_varies": len(fps) > 1,
                "diff_align_reg_div_pct": round(
                    sum(align_div_pcts) / len(align_div_pcts), 1
                )
                if align_div_pcts
                else 0.0,
                "vpc_dynamic_across_inputs": bool(vpc_state_div_pcts and max(vpc_state_div_pcts) > 0.0),
                "vpc_state_div_pct": round(
                    sum(vpc_state_div_pcts) / len(vpc_state_div_pcts), 1
                )
                if vpc_state_div_pcts
                else 0.0,
                "diff_min_post_opt": diff_min_opt,
            }

        plain_opt = plain_oracles[tname]["post_vtil_opt_insns"] if plain_oracles else opt_z3["post_vtil_opt_insns"]
        vtil_vs_plain = round(opt_z3["post_vtil_opt_insns"] / max(1, plain_opt), 2)
        vtil_collapse = round(raw_insns / max(1, opt_z3["post_vtil_opt_insns"]), 1)
        vmp_tl = summarize_vmpredator_and_tracelift(
            unique_br_sites=len(br_sites),
            br_total=br_total,
            top_br_share_pct=top_br_share,
            unique_handlers_traced=synth_res.get("unique_handlers_traced", 0),
            handlers_gt_depth6=synth_res.get("handlers_gt_depth6", 0),
            value_only_frontier_blind=value_only_frontier_blind,
            lifted_generalizes=opt_z3["lifted_generalizes_to_alt_inputs"],
            tracelift_generalization_rate=opt_z3["tracelift_generalization_rate"],
        )

        targets_out[tname] = {
            "ret": tr["ret"],
            "fn_bytes": fn_size,
            "trap_landmarks": trap_landmarks,
            "raw_trace_insns": raw_insns,
            "unique_pcs": unique_pcs,
            "indirect_br_execs": br_total,
            "unique_br_sites": len(br_sites),
            "top_br_share_pct": top_br_share,
            "internal_bl_execs": bl_total,
            "unique_helper_targets": len(bl_targets),
            "top_helper_share_pct": top_bl_share,
            "lifted_pre_opt_insns": pre_opt_insns,
            "post_vtil_opt_insns": opt_z3["post_vtil_opt_insns"],
            "vtil_collapse_factor": vtil_collapse,
            "post_vtil_vs_plain": vtil_vs_plain,
            "opt_semantic_parity": opt_z3["opt_semantic_parity"],
            "exposed_secret_count": opt_z3["exposed_secret_count"],
            "exposed_secrets": opt_z3["exposed_secrets"],
            "mixed_width_cast_ops": opt_z3["mixed_width_cast_ops"],
            "mixed_width_subdag_roots": opt_z3["mixed_width_subdag_roots"],
            "mixed_width_cast_chains": opt_z3["mixed_width_cast_chains"],
            "mixed_width_z3_resistant": opt_z3["mixed_width_z3_resistant"],
            "lifted_simba_4pt_recovered": opt_z3["lifted_simba_4pt_recovered"],
            "lifted_simba_4pt_kind": opt_z3["lifted_simba_4pt_kind"],
            "lifted_generalizes_to_alt_inputs": opt_z3["lifted_generalizes_to_alt_inputs"],
            "taint_slice_trace_insns": len(slice_steps),
            "taint_slice_pct": taint_pct,
            "taint_slice_ssa_nodes": len(slice_nodes),
            "fwd_bwd_slice_trace_insns": len(fwd_bwd_steps),
            "fwd_bwd_slice_pct": fwd_bwd_pct,
            "fwd_bwd_slice_ssa_nodes": len(fwd_bwd_nodes),
            "live_input_args": sorted(live_args),
            "empirically_live_args": empirically_live_args,
            "value_only_live_args": sorted(vo_live_args),
            "value_only_lost_input_args": value_only_lost_args,
            "value_only_frontier_blind": value_only_frontier_blind,
            "value_only_slice_pct": vo_slice_pct,
            "address_mediated_rodata_loads": len(lifted_vo["ro_table_loads"]),
            "symbolic_rodata_table_loads": lifted["symbolic_rodata_table_loads"],
            "z3_ast_nodes": opt_z3["z3_ast_nodes"],
            "z3_solve_status": opt_z3["z3_solve_status"],
            "z3_solve_ms": opt_z3["z3_solve_ms"],
            **vmp_tl,
            **flip_res,
            **synth_res,
            **diff_res,
        }

    return {
        "profile": profile_name,
        "flags": lyra_flags,
        "build_ms": build_ms,
        "elf_bytes": elf_path.stat().st_size,
        "text_bytes": elf.text_size,
        "targets": targets_out,
    }


def default_profiles(seed: int, include_non_vm: bool = False) -> list[tuple[str, list[str], bool]]:
    profs: list[tuple[str, list[str], bool]] = [
        ("plain", [], False),
        (
            "vm-basic",
            ["--virtualize", "--vm-superinstructions", "--vm-max-functions", "5", "--seed", str(seed)],
            False,
        ),
        (
            "vm-hardened",
            ["--preset", "vm-hardened", "--strict-annotations", "--vm-max-functions", "5", "--seed", str(seed)],
            True,
        ),
    ]
    if include_non_vm:
        profs.extend([
            ("non-vm-mba-adv", ["--mba-advanced", "--constant-blind", "--seed", str(seed)], False),
            (
                "non-vm-mba-nl",
                ["--mba-nonlinear", "--constant-blind", "--constant-blind-icmp", "--seed", str(seed)],
                False,
            ),
            (
                "non-vm-full",
                [
                    "--mba-nonlinear",
                    "--constant-blind",
                    "--constant-blind-icmp",
                    "--array-encode",
                    "--array-encode-indexed",
                    "--indirect-branch",
                    "--opaque-predicates",
                    "--seed",
                    str(seed),
                ],
                False,
            ),
        ])
    return profs


def print_summary(report: dict[str, Any]) -> None:
    print(
        f"{'Profile':14s} {'Target':15s} {'Raw':>6s} {'PostO3':>6s} {'vsPln':>6s} "
        f"{'TopBR%':>6s} {'BLs':>5s} {'FwBw%':>5s} {'VOBl':>4s} {'TLBrk':>5s} {'MW':>3s} "
        f"{'Sec':>3s} {'Z3Nodes':>7s} {'Z3':>7s} {'Flip%':>5s} {'Syn':>5s} {'Smb':>3s} {'DSc':>3s}"
    )
    print("-" * 136)
    for prof_name, pdata in report["profiles"].items():
        for tname, t in pdata["targets"].items():
            syn = f"{t['synthesized_handlers']}/{t['low_arity_pure_handlers']}"
            vobl = "BLND" if t.get("value_only_frontier_blind") else "ok"
            tlbrk = "BRK" if t.get("tracelift_causal_slice_break") else "ok"
            mw = t.get("mixed_width_subdag_roots", 0)
            smb = t.get("simba_4pt_handlers", 0)
            dsc = t.get("diff_secret_leaks", t["exposed_secret_count"])
            print(
                f"{prof_name:14s} {tname:15s} {t['raw_trace_insns']:6d} {t['post_vtil_opt_insns']:6d} "
                f"{t['post_vtil_vs_plain']:5.1f}x {t['top_br_share_pct']:5.1f}% {t['internal_bl_execs']:5d} "
                f"{t.get('fwd_bwd_slice_pct', t['taint_slice_pct']):4.1f}% {vobl:>4s} {tlbrk:>5s} {mw:3d} "
                f"{t['exposed_secret_count']:3d} {t['z3_ast_nodes']:7d} "
                f"{t['z3_solve_status']:>7s} {t['branch_flip_resilience_pct']:4.1f}% "
                f"{syn:>5s} {smb:3d} {dsc:3d}"
            )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--lyra", default=str(DEFAULT_LYRA), help="Path to lyra binary")
    ap.add_argument("--llvm-bin", default=None, help="Path to prepared LLVM 23.1.6 bin directory")
    ap.add_argument("--src", default=str(DEFAULT_SRC), help="Path to trace_devirt_bench.cpp")
    ap.add_argument("--seed", type=int, default=42, help="Deterministic Lyra seed")
    ap.add_argument("--solve-timeout-ms", type=int, default=3000, help="Z3 solver timeout (ms)")
    ap.add_argument(
        "--extra-profile",
        action="append",
        default=[],
        help="Additional profile as NAME=FLAG1,FLAG2,... (repeatable)",
    )
    ap.add_argument("--output", default=None, help="Directory to retain report.json and lifted IR")
    ap.add_argument(
        "--include-non-vm",
        action="store_true",
        help="Also benchmark non-VM passes (linear --mba-advanced vs --mba-nonlinear + RSA-512) under Unicorn/SiMBA/Z3",
    )
    args = ap.parse_args(argv)

    llvm_bin = resolve_llvm_bin(args.llvm_bin)
    lyra_bin = Path(args.lyra).resolve()
    src = Path(args.src).resolve()
    profs = default_profiles(args.seed, include_non_vm=args.include_non_vm)
    for item in args.extra_profile:
        name, raw_flags = item.split("=", 1)
        flags = [f for f in raw_flags.split(",") if f]
        profs.append((name, flags, "--strict-annotations" in flags))

    tmp_ctx = None
    if args.output:
        work_dir = Path(args.output).resolve()
        work_dir.mkdir(parents=True, exist_ok=True)
    else:
        tmp_ctx = tempfile.TemporaryDirectory(prefix="lyra-trace-devirt-")
        work_dir = Path(tmp_ctx.name)

    try:
        report: dict[str, Any] = {
            "schema_version": 1,
            "seed": args.seed,
            "solve_timeout_ms": args.solve_timeout_ms,
            "profiles": {},
        }
        plain_oracles: dict[str, dict[str, Any]] | None = None
        for pname, flags, use_ann in profs:
            pdata = evaluate_profile(
                llvm_bin,
                lyra_bin,
                src,
                pname,
                flags,
                work_dir,
                plain_oracles,
                args.solve_timeout_ms,
                use_annotations=use_ann,
            )
            if pname == "plain":
                plain_oracles = pdata["targets"]
            report["profiles"][pname] = pdata

        (work_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print_summary(report)
        return 0
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
