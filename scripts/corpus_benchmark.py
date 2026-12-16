#!/usr/bin/env python3
# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Reproducible real-world workload & open-source corpus qualification harness.

Builds and semantically qualifies realistic multi-workload Rust projects,
multi-crate Rust workspaces, C++17 CMake projects (exceptions/RTTI/libraries),
and optionally unmodified upstream open-source C libraries (`zlib 1.3.1`)
across `plain`, `no-passes`, `preset-balanced`, `preset-balanced-vm`, and
`preset-vm-hardened`.

Measures build time, binary/.text size, peak RSS (when supported by host),
workload runtime/throughput, and `LYRA_COVERAGE` transformation/skip counts
(including `--vm-skip-loops` loop exclusions).

Scientific limit:
  Cost, size, and correctness measurements on these workloads establish
  deployability and overhead bounds; they do NOT measure LLM or human analysis
  resistance. Use `scripts/eval_analysis_impact.py` for blinded resistance tasks.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tarfile
import time
import urllib.request
import zlib as py_zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import benchmark_workloads as bw


ROOT = Path(__file__).resolve().parent.parent
EXE = ".exe" if os.name == "nt" else ""

ZLIB_VERSION = "1.3.1"
ZLIB_URL = f"https://github.com/madler/zlib/releases/download/v{ZLIB_VERSION}/zlib-{ZLIB_VERSION}.tar.gz"
ZLIB_SHA256 = "9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23"

CORPUS_PROFILES = {
    "plain": None,
    "no-passes": [],
    "preset-balanced": ["--preset", "balanced"],
    "preset-balanced-vm": ["--preset", "balanced-vm"],
    "preset-vm-hardened": ["--preset", "vm-hardened"],
}

ZLIB_BENCH_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "zlib.h"

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

int main(void) {
    const size_t N = 2u * 1024u * 1024u;
    uint8_t *src = (uint8_t *)malloc(N);
    uLongf comp_cap = compressBound((uLong)N);
    uint8_t *comp = (uint8_t *)malloc(comp_cap);
    uint8_t *dst = (uint8_t *)malloc(N);
    if (!src || !comp || !dst) return 2;

    /* Deterministic mixed semi-compressible payload (text-like runs + LCG bytes). */
    uint32_t st = 0x12345678u;
    for (size_t i = 0; i < N; ++i) {
        st = st * 1664525u + 1013904223u;
        src[i] = (i & 3u) ? (uint8_t)('A' + ((i / 7u + (st >> 28)) % 26u))
                          : (uint8_t)(st >> 24);
    }
    uLong crc_in = crc32(0L, src, (uInt)N);

    /* Warmup */
    uLongf comp_len = comp_cap;
    if (compress2(comp, &comp_len, src, (uLong)N, 6) != Z_OK) return 3;
    uLongf dst_len = (uLongf)N;
    if (uncompress(dst, &dst_len, comp, comp_len) != Z_OK) return 4;
    if (dst_len != (uLongf)N || memcmp(src, dst, N) != 0) return 5;

    uint64_t t0 = now_ns();
    comp_len = comp_cap;
    if (compress2(comp, &comp_len, src, (uLong)N, 6) != Z_OK) return 6;
    uint64_t t1 = now_ns();
    dst_len = (uLongf)N;
    if (uncompress(dst, &dst_len, comp, comp_len) != Z_OK) return 7;
    uint64_t t2 = now_ns();
    uLong crc_out = crc32(0L, dst, (uInt)dst_len);
    if (dst_len != (uLongf)N || crc_out != crc_in || memcmp(src, dst, N) != 0) return 8;

    printf("bytes=%zu comp_bytes=%lu crc=%08lx comp_ns=%llu uncomp_ns=%llu\n",
           N, (unsigned long)comp_len, (unsigned long)(crc_out & 0xffffffffUL),
           (unsigned long long)(t1 - t0), (unsigned long long)(t2 - t1));
    free(src);
    free(comp);
    free(dst);
    return 0;
}
"""


def _is_overlapping_path(a: Path, b: Path) -> bool:
    ra = a.resolve()
    rb = b.resolve()
    return ra == rb or ra in rb.parents or rb in ra.parents


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_coverage_summary(text: str) -> dict:
    """Aggregate LYRA_COVERAGE JSON rows across all compiled modules/TUs."""
    passes: dict[str, dict] = {}
    for line in text.splitlines():
        if not line.startswith("LYRA_COVERAGE "):
            continue
        try:
            row = json.loads(line.removeprefix("LYRA_COVERAGE "))
        except json.JSONDecodeError:
            continue
        name = row.get("pass")
        if not name:
            continue
        agg = passes.setdefault(name, {
            "modules": 0,
            "considered": 0,
            "transformed": 0,
            "skipped": 0,
            "skipped_loop_functions": 0,
        })
        agg["modules"] += 1
        agg["considered"] += int(row.get("considered", 0))
        agg["transformed"] += int(row.get("transformed", 0))
        agg["skipped"] += int(row.get("skipped", 0))
        agg["skipped_loop_functions"] += int(row.get("skipped_loop_functions", 0))
    return passes


def _run_cmd(cmd, cwd=None, env=None, timeout=600, measure_rss=False):
    """Run command, returning (stdout, stderr, elapsed_s, max_rss_bytes_or_None)."""
    wrapped = [str(c) for c in cmd]
    time_mode = None
    if measure_rss and Path("/usr/bin/time").is_file():
        if sys.platform == "darwin":
            wrapped = ["/usr/bin/time", "-l", *wrapped]
            time_mode = "bsd"
        elif sys.platform.startswith("linux"):
            wrapped = ["/usr/bin/time", "-v", *wrapped]
            time_mode = "gnu"
    t0 = time.perf_counter()
    proc = subprocess.run(
        wrapped,
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    elapsed = time.perf_counter() - t0
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={proc.returncode}): {cmd}\n"
            f"STDOUT:\n{proc.stdout[-1500:]}\nSTDERR:\n{proc.stderr[-1500:]}"
        )
    max_rss = None
    if time_mode == "bsd":
        m = re.search(r"(\d+)\s+maximum resident set size", proc.stderr)
        if m:
            max_rss = int(m.group(1))
    elif time_mode == "gnu":
        m = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", proc.stderr)
        if m:
            max_rss = int(m.group(1)) * 1024
    return proc.stdout, proc.stderr, elapsed, max_rss


def expected_zlib_crc() -> str:
    """Independent Python CRC-32 oracle for the deterministic 2 MiB zlib payload."""
    n = 2 * 1024 * 1024
    buf = bytearray(n)
    st = 0x12345678
    for i in range(n):
        st = (st * 1664525 + 1013904223) & 0xFFFFFFFF
        if i & 3:
            buf[i] = ord("A") + (((i // 7) + (st >> 28)) % 26)
        else:
            buf[i] = (st >> 24) & 0xFF
    return f"{py_zlib.crc32(buf) & 0xFFFFFFFF:08x}"


def run_rust_workloads(lyra_bin: Path, out_dir: Path, profiles: list[str],
                       seed: int, runs: int, env: dict) -> dict:
    """Benchmark `test_project` (startup, integer, text, fft) with mathematical oracles."""
    src = ROOT / "test_project"
    wdir = out_dir / "rust-workloads"
    wdir.mkdir(parents=True)
    results = {}

    for prof in profiles:
        flags = CORPUS_PROFILES[prof]
        pdir = wdir / prof
        proj = pdir / "proj"
        shutil.copytree(src, proj, ignore=shutil.ignore_patterns("target"))
        exe = pdir / ("test_project" + EXE)
        build_env = dict(env, LYRA_COVERAGE="1")
        if flags is None:
            out_s, err_s, build_s, _ = _run_cmd(
                ["cargo", "build", "--release", "--offline"],
                cwd=proj, env=build_env,
            )
            shutil.copy2(proj / "target" / "release" / ("test_project" + EXE), exe)
            cov = {}
        else:
            out_s, err_s, build_s, _ = _run_cmd(
                [lyra_bin, "--project", proj, "--output", exe, *flags, "--seed", str(seed)],
                env=build_env,
            )
            cov = parse_coverage_summary(out_s + "\n" + err_s)
        shutil.rmtree(proj, ignore_errors=True)

        workloads = {}
        peak_rss = None
        for w in bw.WORKLOADS:
            wname, iters, wseed = w["name"], w["iterations"], w["seed"]
            exp = bw.expected_checksum(wname, iters, wseed)
            samples = []
            for _ in range(runs):
                wo, _, wall_s, rss = _run_cmd(
                    [exe, "--bench", wname, str(iters), str(wseed)],
                    env=env, measure_rss=(wname == "fft"),
                )
                if rss is not None:
                    peak_rss = max(peak_rss or 0, rss)
                parsed = json.loads(wo.strip())
                if parsed.get("checksum") != exp:
                    raise RuntimeError(
                        f"rust-workloads/{prof}/{wname}: checksum {parsed.get('checksum')} != {exp}"
                    )
                samples.append(int(parsed.get("work_ns", int(wall_s * 1e9))))
            workloads[wname] = {
                "median_ms": round(statistics.median(samples) / 1e6, 3),
                "samples_ns": samples,
            }

        results[prof] = {
            "build_seconds": round(build_s, 3),
            "binary_bytes": exe.stat().st_size,
            "peak_rss_bytes": peak_rss,
            "workloads": workloads,
            "coverage": cov,
        }

    base = results.get("no-passes") or results.get("plain")
    if base:
        for prof, d in results.items():
            d["binary_ratio"] = round(d["binary_bytes"] / base["binary_bytes"], 3)
            d["ratios"] = {
                w: round(d["workloads"][w]["median_ms"] / base["workloads"][w]["median_ms"], 3)
                for w in d["workloads"]
                if base["workloads"][w]["median_ms"] > 0
            }
    return results


def run_rust_workspace(lyra_bin: Path, out_dir: Path, profiles: list[str],
                       seed: int, runs: int, env: dict) -> dict:
    """Qualify & measure multi-crate `test_workspace_project`."""
    src = ROOT / "test_workspace_project"
    wdir = out_dir / "rust-workspace"
    wdir.mkdir(parents=True)
    results = {}
    ref_stdout = None

    for prof in profiles:
        flags = CORPUS_PROFILES[prof]
        pdir = wdir / prof
        proj = pdir / "proj"
        shutil.copytree(src, proj, ignore=shutil.ignore_patterns("target"))
        exe = pdir / ("hyphen-app" + EXE)
        build_env = dict(env, LYRA_COVERAGE="1")
        if flags is None:
            out_s, err_s, build_s, _ = _run_cmd(
                ["cargo", "build", "--release", "--offline", "--package", "hyphen-app", "--bin", "hyphen-app"],
                cwd=proj, env=build_env,
            )
            shutil.copy2(proj / "target" / "release" / ("hyphen-app" + EXE), exe)
            cov = {}
        else:
            out_s, err_s, build_s, _ = _run_cmd(
                [lyra_bin, "--project", proj, "--bin", "hyphen-app",
                 "--obfuscate-crate", "hyphen-app", "--obfuscate-crate", "hyphen-lib",
                 "--output", exe, *flags, "--seed", str(seed)],
                env=build_env,
            )
            cov = parse_coverage_summary(out_s + "\n" + err_s)
        shutil.rmtree(proj, ignore_errors=True)

        samples_ms = []
        peak_rss = None
        for _ in range(runs):
            wo, _, wall_s, rss = _run_cmd([exe], env=env, measure_rss=True)
            if rss is not None:
                peak_rss = max(peak_rss or 0, rss)
            norm = wo.replace("\r\n", "\n")
            if ref_stdout is None:
                ref_stdout = norm
            elif norm != ref_stdout:
                raise RuntimeError(f"rust-workspace/{prof}: output mismatch: {norm!r} != {ref_stdout!r}")
            samples_ms.append(wall_s * 1000.0)

        results[prof] = {
            "build_seconds": round(build_s, 3),
            "binary_bytes": exe.stat().st_size,
            "peak_rss_bytes": peak_rss,
            "median_ms": round(statistics.median(samples_ms), 3),
            "coverage": cov,
        }

    base = results.get("no-passes") or results.get("plain")
    if base:
        for d in results.values():
            d["binary_ratio"] = round(d["binary_bytes"] / base["binary_bytes"], 3)
            if base["median_ms"] > 0:
                d["runtime_ratio"] = round(d["median_ms"] / base["median_ms"], 3)
    return results


def run_cpp_cmake(lyra_bin: Path, llvm_bin: Path, out_dir: Path, profiles: list[str],
                  seed: int, runs: int, env: dict) -> dict:
    """Qualify & measure C++17 CMake project (`tests/clang_project`) via `lyra cmake`."""
    src = ROOT / "tests" / "clang_project"
    wdir = out_dir / "cpp-cmake"
    wdir.mkdir(parents=True)
    extra_cmake = []
    if env.get("SDKROOT"):
        extra_cmake.append(f"-DCMAKE_OSX_SYSROOT={env['SDKROOT']}")
    results = {}
    ref_outputs = {}

    for prof in profiles:
        flags = CORPUS_PROFILES[prof]
        pdir = wdir / prof
        src_copy = pdir / "src"
        build_dir = pdir / "build"
        shutil.copytree(src, src_copy)
        build_env = dict(env, LYRA_COVERAGE="1")
        if flags is None:
            t0 = time.perf_counter()
            _run_cmd(
                ["cmake", "-S", src_copy, "-B", build_dir, "-G", "Ninja",
                 "-DCMAKE_BUILD_TYPE=Release",
                 f"-DCMAKE_C_COMPILER={llvm_bin / ('clang' + EXE)}",
                 f"-DCMAKE_CXX_COMPILER={llvm_bin / ('clang++' + EXE)}",
                 *extra_cmake],
                env=build_env,
            )
            _run_cmd(["cmake", "--build", build_dir, "--parallel", "4"], env=build_env)
            build_s = time.perf_counter() - t0
            cov = {}
        else:
            out_s, err_s, build_s, _ = _run_cmd(
                [lyra_bin, "cmake", "--source", src_copy, "--build", build_dir,
                 *flags, "--seed", str(seed), "--jobs", "4", "--", *extra_cmake],
                env=build_env,
            )
            cov = parse_coverage_summary(out_s + "\n" + err_s)

        bin_sizes = {}
        samples_ms = []
        for kind in ("direct", "static", "shared"):
            exe = build_dir / "bin" / ("consumer_" + kind + EXE)
            bin_sizes[kind] = exe.stat().st_size
            for r_idx in range(runs):
                wo, _, wall_s, _ = _run_cmd([exe], env=env)
                norm = wo.replace("\r\n", "\n")
                if kind not in ref_outputs:
                    ref_outputs[kind] = norm
                elif norm != ref_outputs[kind]:
                    raise RuntimeError(f"cpp-cmake/{prof}/{kind}: mismatch {norm!r} != {ref_outputs[kind]!r}")
                if kind == "direct":
                    samples_ms.append(wall_s * 1000.0)

        results[prof] = {
            "build_seconds": round(build_s, 3),
            "binary_bytes": bin_sizes["direct"],
            "all_binary_bytes": bin_sizes,
            "median_ms": round(statistics.median(samples_ms), 3),
            "coverage": cov,
        }
        shutil.rmtree(src_copy, ignore_errors=True)
        shutil.rmtree(build_dir, ignore_errors=True)

    base = results.get("no-passes") or results.get("plain")
    if base:
        for d in results.values():
            d["binary_ratio"] = round(d["binary_bytes"] / base["binary_bytes"], 3)
    return results


def _obtain_zlib_tarball(out_dir: Path, explicit: Path | None) -> Path:
    if explicit is not None:
        tb = explicit.expanduser().resolve()
        if not tb.is_file():
            raise RuntimeError(f"zlib tarball does not exist: {tb}")
        if _sha256_file(tb) != ZLIB_SHA256:
            raise RuntimeError(f"zlib tarball SHA-256 mismatch: {tb}")
        return tb
    cache_tb = out_dir / f"zlib-{ZLIB_VERSION}.tar.gz"
    tmp_tb = cache_tb.with_suffix(".download")
    with urllib.request.urlopen(ZLIB_URL, timeout=120) as resp, tmp_tb.open("wb") as fh:
        shutil.copyfileobj(resp, fh)
    if _sha256_file(tmp_tb) != ZLIB_SHA256:
        raise RuntimeError(f"Downloaded zlib SHA-256 mismatch: {tmp_tb}")
    tmp_tb.replace(cache_tb)
    return cache_tb


def run_zlib_corpus(lyra_bin: Path, llvm_bin: Path, out_dir: Path, profiles: list[str],
                    seed: int, runs: int, env: dict, tarball: Path | None) -> dict:
    """Build unmodified upstream zlib 1.3.1 via `lyra cmake`, run upstream tests + 2 MiB throughput oracle."""
    tb = _obtain_zlib_tarball(out_dir, tarball)
    wdir = out_dir / "zlib-1.3.1"
    wdir.mkdir(parents=True)
    bench_c = wdir / "zlib_bench.c"
    bench_c.write_text(ZLIB_BENCH_C, encoding="utf-8")
    expected_crc = expected_zlib_crc()
    clang_bin = llvm_bin / ("clang" + EXE)
    extra_cmake = ["-DZLIB_BUILD_TESTING=ON", "-DZLIB_BUILD_SHARED=OFF"]
    if env.get("SDKROOT"):
        extra_cmake.append(f"-DCMAKE_OSX_SYSROOT={env['SDKROOT']}")

    results = {}
    for prof in profiles:
        flags = CORPUS_PROFILES[prof]
        pdir = wdir / prof
        pdir.mkdir(parents=True)
        with tarfile.open(tb, "r:gz") as tf:
            tf.extractall(pdir, filter="data")
        src_dir = pdir / f"zlib-{ZLIB_VERSION}"
        build_dir = pdir / "build"
        build_env = dict(env, LYRA_COVERAGE="1")

        if flags is None:
            t0 = time.perf_counter()
            _run_cmd(
                ["cmake", "-S", src_dir, "-B", build_dir, "-G", "Ninja",
                 "-DCMAKE_BUILD_TYPE=Release",
                 f"-DCMAKE_C_COMPILER={clang_bin}",
                 *extra_cmake],
                env=build_env,
            )
            _run_cmd(["cmake", "--build", build_dir, "--parallel", "4"], env=build_env)
            build_s = time.perf_counter() - t0
            cov = {}
        else:
            out_s, err_s, build_s, _ = _run_cmd(
                [lyra_bin, "cmake", "--source", src_dir, "--build", build_dir,
                 *flags, "--seed", str(seed), "--jobs", "4", "--", *extra_cmake],
                env=build_env,
            )
            cov = parse_coverage_summary(out_s + "\n" + err_s)

        # Run upstream zlib test suite via ctest!
        _run_cmd(["ctest", "--output-on-failure"], cwd=build_dir, env=env, timeout=180)

        libz = build_dir / ("zlibstatic.lib" if os.name == "nt" else "libz.a")
        if not libz.is_file():
            candidates = list(build_dir.glob("libz*.a")) + list(build_dir.glob("zlib*.lib"))
            if not candidates:
                raise RuntimeError(f"Could not locate built static zlib archive in {build_dir}")
            libz = candidates[0]

        bench_exe = pdir / ("zlib_bench" + EXE)
        _run_cmd(
            [clang_bin, "-O2", f"-I{src_dir}", f"-I{build_dir}",
             bench_c, libz, "-o", bench_exe],
            env=env,
        )

        comp_ms = []
        uncomp_ms = []
        peak_rss = None
        comp_bytes = None
        for _ in range(runs):
            wo, _, _, rss = _run_cmd([bench_exe], env=env, measure_rss=True)
            if rss is not None:
                peak_rss = max(peak_rss or 0, rss)
            m = re.search(
                r"bytes=(\d+)\s+comp_bytes=(\d+)\s+crc=([0-9a-f]{8})\s+"
                r"comp_ns=(\d+)\s+uncomp_ns=(\d+)",
                wo,
            )
            if not m:
                raise RuntimeError(f"zlib/{prof}: unexpected bench output: {wo!r}")
            if m.group(3) != expected_crc:
                raise RuntimeError(
                    f"zlib/{prof}: CRC-32 mismatch {m.group(3)} != {expected_crc}"
                )
            comp_bytes = int(m.group(2))
            comp_ms.append(int(m.group(4)) / 1e6)
            uncomp_ms.append(int(m.group(5)) / 1e6)

        results[prof] = {
            "build_seconds": round(build_s, 3),
            "libz_bytes": libz.stat().st_size,
            "comp_bytes": comp_bytes,
            "comp_median_ms": round(statistics.median(comp_ms), 3),
            "uncomp_median_ms": round(statistics.median(uncomp_ms), 3),
            "total_median_ms": round(statistics.median(comp_ms) + statistics.median(uncomp_ms), 3),
            "peak_rss_bytes": peak_rss,
            "upstream_ctest_passed": True,
            "coverage": cov,
        }
        shutil.rmtree(src_dir, ignore_errors=True)
        shutil.rmtree(build_dir, ignore_errors=True)

    base = results.get("no-passes") or results.get("plain")
    if base:
        for d in results.values():
            d["libz_ratio"] = round(d["libz_bytes"] / base["libz_bytes"], 3)
            if base["comp_median_ms"] > 0:
                d["comp_ratio"] = round(d["comp_median_ms"] / base["comp_median_ms"], 3)
            if base["uncomp_median_ms"] > 0:
                d["uncomp_ratio"] = round(d["uncomp_median_ms"] / base["uncomp_median_ms"], 3)
    return results


def format_markdown_summary(report: dict) -> str:
    lines = [
        "# Lyra Real-World Corpus & Multi-Workload Qualification Summary",
        "",
        f"- Host: `{report['host']['system']} {report['host']['machine']}`",
        f"- Seed: `{report['seed']}` | Runs/workload: `{report['runs']}`",
        "",
    ]
    if "rust-workloads" in report["workloads"]:
        lines.extend([
            "## 1. Rust Multi-Workload (`test_project`: startup / integer / text / fft)",
            "",
            "| Profile | Build (s) | Binary (B) | Peak RSS (MB) | integer (ms) | text (ms) | fft (ms) | VM (xf / skip_loop) |",
            "|---|---:|---:|---:|---:|---:|---:|---|",
        ])
        for prof, d in report["workloads"]["rust-workloads"].items():
            w = d["workloads"]
            r = d.get("ratios", {})
            rss = f"{d['peak_rss_bytes'] / (1024 * 1024):.1f}" if d.get("peak_rss_bytes") else "-"
            vm = d["coverage"].get("virtualize")
            vm_s = f"{vm['transformed']} / {vm['skipped_loop_functions']}" if vm else "-"
            lines.append(
                f"| `{prof}` | {d['build_seconds']:.2f} | {d['binary_bytes']} ({d.get('binary_ratio', 1.0):.2f}x) "
                f"| {rss} | {w['integer']['median_ms']:.2f} ({r.get('integer', 1.0):.2f}x) "
                f"| {w['text']['median_ms']:.2f} ({r.get('text', 1.0):.2f}x) "
                f"| {w['fft']['median_ms']:.2f} ({r.get('fft', 1.0):.2f}x) | {vm_s} |"
            )
        lines.append("")

    if "rust-workspace" in report["workloads"]:
        lines.extend([
            "## 2. Multi-Crate Rust Workspace (`test_workspace_project`)",
            "",
            "| Profile | Build (s) | Binary (B) | Peak RSS (MB) | Wall (ms) | VM (xf / skip_loop) |",
            "|---|---:|---:|---:|---:|---|",
        ])
        for prof, d in report["workloads"]["rust-workspace"].items():
            rss = f"{d['peak_rss_bytes'] / (1024 * 1024):.1f}" if d.get("peak_rss_bytes") else "-"
            vm = d["coverage"].get("virtualize")
            vm_s = f"{vm['transformed']} / {vm['skipped_loop_functions']}" if vm else "-"
            lines.append(
                f"| `{prof}` | {d['build_seconds']:.2f} | {d['binary_bytes']} ({d.get('binary_ratio', 1.0):.2f}x) "
                f"| {rss} | {d['median_ms']:.2f} | {vm_s} |"
            )
        lines.append("")

    if "cpp-cmake" in report["workloads"]:
        lines.extend([
            "## 3. C++17 CMake Project (`tests/clang_project`, direct/static/shared)",
            "",
            "| Profile | Build (s) | Direct Bin (B) | Direct Wall (ms) | VM (xf / skip_loop) |",
            "|---|---:|---:|---:|---|",
        ])
        for prof, d in report["workloads"]["cpp-cmake"].items():
            vm = d["coverage"].get("virtualize")
            vm_s = f"{vm['transformed']} / {vm['skipped_loop_functions']}" if vm else "-"
            lines.append(
                f"| `{prof}` | {d['build_seconds']:.2f} | {d['binary_bytes']} ({d.get('binary_ratio', 1.0):.2f}x) "
                f"| {d['median_ms']:.2f} | {vm_s} |"
            )
        lines.append("")

    if "zlib-1.3.1" in report["workloads"]:
        lines.extend([
            "## 4. Unmodified Upstream Open-Source `zlib 1.3.1` (`lyra cmake` + `ctest` + 2 MiB round-trip)",
            "",
            "| Profile | Build (s) | `libz.a` (B) | Peak RSS (MB) | Deflate 2 MiB (ms) | Inflate 2 MiB (ms) | `ctest` | VM (xf / skip_loop) |",
            "|---|---:|---:|---:|---:|---:|---|---|",
        ])
        for prof, d in report["workloads"]["zlib-1.3.1"].items():
            rss = f"{d['peak_rss_bytes'] / (1024 * 1024):.1f}" if d.get("peak_rss_bytes") else "-"
            vm = d["coverage"].get("virtualize")
            vm_s = f"{vm['transformed']} / {vm['skipped_loop_functions']}" if vm else "-"
            lines.append(
                f"| `{prof}` | {d['build_seconds']:.2f} | {d['libz_bytes']} ({d.get('libz_ratio', 1.0):.2f}x) "
                f"| {rss} | {d['comp_median_ms']:.2f} ({d.get('comp_ratio', 1.0):.2f}x) "
                f"| {d['uncomp_median_ms']:.2f} ({d.get('uncomp_ratio', 1.0):.2f}x) "
                f"| PASS | {vm_s} |"
            )
        lines.append("")

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lyra", type=Path, required=True, help="Path to lyra executable")
    parser.add_argument("--llvm-bin", help="Path to prepared LLVM 23 SDK bin directory")
    parser.add_argument("--output", type=Path, required=True, help="New output directory outside repo")
    parser.add_argument("--profiles", nargs="+", choices=list(CORPUS_PROFILES.keys()),
                        default=list(CORPUS_PROFILES.keys()))
    parser.add_argument("--workloads", nargs="+",
                        choices=["rust-workloads", "rust-workspace", "cpp-cmake", "zlib"],
                        default=["rust-workloads", "rust-workspace", "cpp-cmake"])
    parser.add_argument("--zlib-tarball", type=Path,
                        help="Optional local path to verified zlib-1.3.1.tar.gz")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()

    out_dir = args.output.resolve()
    if _is_overlapping_path(out_dir, ROOT):
        raise RuntimeError(f"Output directory must stay outside repository: {out_dir}")
    if out_dir.exists():
        raise RuntimeError(f"Output directory must not already exist: {out_dir}")
    out_dir.mkdir(parents=True)

    llvm_bin_raw = args.llvm_bin or os.environ.get("LYRA_LLVM_BIN") or (
        str(Path(os.environ["LLVM_SYS_231_PREFIX"]) / "bin")
        if os.environ.get("LLVM_SYS_231_PREFIX") else None
    )
    if not llvm_bin_raw:
        raise RuntimeError("Set --llvm-bin, LYRA_LLVM_BIN, or LLVM_SYS_231_PREFIX")
    llvm_bin = Path(llvm_bin_raw).resolve()
    lyra_bin = args.lyra.resolve()

    env = dict(os.environ)
    env["LYRA_LLVM_BIN"] = str(llvm_bin)

    workloads = {}
    if "rust-workloads" in args.workloads:
        workloads["rust-workloads"] = run_rust_workloads(
            lyra_bin, out_dir, args.profiles, args.seed, args.runs, env
        )
    if "rust-workspace" in args.workloads:
        workloads["rust-workspace"] = run_rust_workspace(
            lyra_bin, out_dir, args.profiles, args.seed, args.runs, env
        )
    if "cpp-cmake" in args.workloads:
        workloads["cpp-cmake"] = run_cpp_cmake(
            lyra_bin, llvm_bin, out_dir, args.profiles, args.seed, args.runs, env
        )
    if "zlib" in args.workloads:
        workloads["zlib-1.3.1"] = run_zlib_corpus(
            lyra_bin, llvm_bin, out_dir, args.profiles, args.seed, args.runs, env,
            args.zlib_tarball,
        )

    report = {
        "schema": 1,
        "host": {
            "system": platform.system(),
            "machine": platform.machine(),
        },
        "seed": args.seed,
        "runs": args.runs,
        "profiles": args.profiles,
        "workloads": workloads,
    }
    (out_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    summary = format_markdown_summary(report)
    (out_dir / "summary.md").write_text(summary, encoding="utf-8")
    print(summary)
    return 0


if __name__ == "__main__":
    sys.exit(main())
