#!/usr/bin/env python3
# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Reproducible offline-safe live demo script for BHack 2026.

Demonstrates four concrete, verifiable beats using the prepared LLVM 23.1.6 SDK:
  1. Zero-config CMake build (`lyra cmake --preset balanced --seed 42`) on an
     unmodified C/C++ project (`tests/clang_project`) with exact native output parity.
  2. Side-by-side plain vs `--preset max-nonlinear` on `tests/heldout_analysis/heldout.c`:
     canary strings, S-box bytes, instruction/indirect-branch counts, and exact oracle parity.
  3. Reproducible seed diversity (`--seed 1` vs `--seed 42`) with identical behavior.
  4. Honest runtime cost and `opt -O3` MBA retention comparison (legacy vs advanced vs nonlinear).
"""

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import eval_analysis_impact as eai  # noqa: E402

EXE = ".exe" if os.name == "nt" else ""


def run_step(cmd, *, cwd=None, env=None):
    proc = subprocess.run(
        [str(c) for c in cmd],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(str(c) for c in cmd)}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc.stdout, proc.stderr


def banner(title: str) -> None:
    bar = "=" * 72
    print(f"\n{bar}\n  {title}\n{bar}")


def beat_cmake(lyra: Path, env: dict, out_dir: Path) -> None:
    banner("Beat 1: Zero-config CMake build (`lyra cmake --preset balanced --seed 42`)")
    if shutil.which("cmake") is None:
        print("Skipping Beat 1: `cmake` not found on PATH.")
        return
    src_copy = out_dir / "cmake-src"
    shutil.copytree(ROOT / "tests" / "clang_project", src_copy)
    plain_build = out_dir / "cmake-plain"
    obf_build = out_dir / "cmake-balanced"
    extra = []
    if os.name == "nt":
        extra = [
            "-DCMAKE_C_FLAGS_RELEASE=/O1 /Z7",
            "-DCMAKE_CXX_FLAGS_RELEASE=/O1 /Z7",
            "-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreadedDLL",
        ]
    elif env.get("SDKROOT"):
        extra = [f"-DCMAKE_OSX_SYSROOT={env['SDKROOT']}"]

    run_step(
        [lyra, "cmake", "--source", src_copy, "--build", plain_build,
         "--seed", "42", "--jobs", "2", "--", *extra],
        env=env,
    )
    run_step(
        [lyra, "cmake", "--source", src_copy, "--build", obf_build,
         "--preset", "balanced", "--seed", "42", "--jobs", "2", "--", *extra],
        env=env,
    )
    for kind in ("direct", "static", "shared"):
        p_out, _ = run_step([plain_build / "bin" / f"consumer_{kind}{EXE}"], env=env)
        o_out, _ = run_step([obf_build / "bin" / f"consumer_{kind}{EXE}"], env=env)
        if p_out != o_out:
            raise RuntimeError(f"consumer_{kind} mismatch: {o_out!r} != {p_out!r}")
        print(f"  consumer_{kind}: {o_out.strip()}  [parity OK]")
    print(f"  Generated profile: {obf_build / '.lyra-cmake-profile.json'}")


def beat_heldout(lyra: Path, llvm_bin: Path, out_dir: Path, runs: int) -> None:
    banner("Beat 2 & 4: Held-out comparison (`plain` vs `preset-balanced` vs `max-nonlinear`)")
    eval_dir = out_dir / "eval"
    profiles = ["plain", "no-passes", "preset-balanced", "preset-vm-hardened", "max-nonlinear"]
    report = eai.evaluate_profiles(
        lyra, llvm_bin, eval_dir, profiles, seed=42, runs=runs, export_tasks=False
    )
    print(eai.format_markdown_summary(report))


def beat_seed_diversity(lyra: Path, llvm_bin: Path, env: dict, out_dir: Path) -> None:
    banner("Beat 3: Reproducible seed diversity (`--seed 1` vs `--seed 42`)")
    clang_bin = llvm_bin / f"clang{EXE}"
    objdump_bin = llvm_bin / f"llvm-objdump{EXE}"
    src = ROOT / "tests" / "heldout_analysis" / "heldout.c"
    pic = ["-fPIC"] if os.name != "nt" else []
    hashes = {}
    for seed in (1, 42):
        obj = out_dir / f"heldout_seed_{seed}.o"
        run_step(
            [lyra, "cc", "--preset", "balanced", "--seed", str(seed), "--",
             clang_bin, "-O2", "-std=c11", *pic, "-c", src, "-o", obj],
            env=env,
        )
        disasm, _ = run_step([objdump_bin, "--disassemble", obj], env=env)
        norm = "\n".join(ln for ln in disasm.splitlines() if "file format" not in ln)
        hashes[seed] = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]
        print(f"  seed={seed:2d}  disasm_sha256={hashes[seed]}")
    if hashes[1] == hashes[42]:
        raise RuntimeError("expected distinct disassembly hashes for seed 1 vs seed 42")
    print("  Distinct seeded builds verified.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lyra", type=Path, required=True, help="Path to lyra executable")
    parser.add_argument("--llvm-bin", help="Path to prepared LLVM 23.1.6 SDK bin directory")
    parser.add_argument("--output", type=Path, required=True, help="New output directory outside repo")
    parser.add_argument("--runs", type=int, default=3, help="Benchmark runs per profile")
    args = parser.parse_args()

    out_dir = args.output.resolve()
    if out_dir.exists():
        raise RuntimeError(f"Output directory must not already exist: {out_dir}")
    out_dir.mkdir(parents=True)

    lyra = args.lyra.resolve()
    llvm_bin = eai.resolve_llvm_bin(args.llvm_bin)
    env = dict(os.environ)
    env["LYRA_LLVM_BIN"] = str(llvm_bin)

    beat_cmake(lyra, env, out_dir)
    beat_heldout(lyra, llvm_bin, out_dir, args.runs)
    beat_seed_diversity(lyra, llvm_bin, env, out_dir)
    print(f"\nDemo artifacts saved under: {out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
