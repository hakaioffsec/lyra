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
import zipfile
import zlib as py_zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import benchmark_workloads as bw


ROOT = Path(__file__).resolve().parent.parent
EXE = ".exe" if os.name == "nt" else ""

ZLIB_VERSION = "1.3.1"
ZLIB_URL = f"https://github.com/madler/zlib/releases/download/v{ZLIB_VERSION}/zlib-{ZLIB_VERSION}.tar.gz"
ZLIB_SHA256 = "9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23"

FMT_VERSION = "12.2.1"
FMT_URL = f"https://github.com/fmtlib/fmt/releases/download/{FMT_VERSION}/fmt-{FMT_VERSION}.zip"
FMT_SHA256 = "870a49acec5bcdab236aeea834ebd7f0b8548a7d8cea33c996b6873a37f2d50c"

LZ4_FLEX_VERSION = "0.11.5"
LZ4_FLEX_URL = f"https://static.crates.io/crates/lz4_flex/lz4_flex-{LZ4_FLEX_VERSION}.crate"
LZ4_FLEX_SHA256 = "08ab2867e3eeeca90e844d1940eab391c9dc5228783db2ed999acbc0a9ed375a"

SQLITE_VERSION = "3.49.2"
SQLITE_ARCHIVE_ID = "3490200"
SQLITE_URL = f"https://www.sqlite.org/2025/sqlite-amalgamation-{SQLITE_ARCHIVE_ID}.zip"
SQLITE_SHA256 = "921fc725517a694df7df38a2a3dfede6684024b5788d9de464187c612afb5918"

SHA2_VERSION = "0.10.9"
SERDE_VERSION = "1.0.230"
SERDE_JSON_VERSION = "1.0.157"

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

FMT_BENCH_CPP = r"""
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <string>
#include <fmt/core.h>
#include <fmt/format.h>

static uint32_t crc32_update(uint32_t crc, const char *data, size_t len) {
    crc = ~crc;
    for (size_t i = 0; i < len; ++i) {
        crc ^= static_cast<uint8_t>(data[i]);
        for (int b = 0; b < 8; ++b) {
            crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
        }
    }
    return ~crc;
}

static uint32_t run_fmt_workload(size_t records, size_t &total_bytes, int &caught_errors) {
    uint32_t crc = 0;
    total_bytes = 0;
    uint32_t st = 0x51a7c389u;
    std::string out;
    out.reserve(96);
    for (size_t i = 0; i < records; ++i) {
        st = st * 1664525u + 1013904223u;
        int32_t signed_v = static_cast<int32_t>((st >> 8) % 20001u) - 10000;
        double exact_fp = static_cast<double>(i & 63u) * 0.125;
        out.clear();
        fmt::format_to(std::back_inserter(out),
                       "rec={:05d}|hex={:08x}|s={:+6d}|fp={:.3f}\n",
                       static_cast<int>(i), st, signed_v, exact_fp);
        crc = crc32_update(crc, out.data(), out.size());
        total_bytes += out.size();
    }
    /* Verify C++17 fmt::format_error exception unwinding across obfuscated libfmt. */
    caught_errors = 0;
    std::string bad_arg("not-an-int");
    for (int k = 0; k < 4; ++k) {
        try {
            volatile auto s = fmt::vformat("{:d}", fmt::make_format_args(bad_arg));
            (void)s;
        } catch (const fmt::format_error &) {
            ++caught_errors;
        }
    }
    return crc;
}

int main() {
    const size_t RECORDS = 20000;
    size_t wbytes = 0;
    int wcaught = 0;
    uint32_t warm_crc = run_fmt_workload(2000, wbytes, wcaught);
    if (wcaught != 4) return 2;

    size_t total_bytes = 0;
    int caught = 0;
    auto t0 = std::chrono::steady_clock::now();
    uint32_t crc = run_fmt_workload(RECORDS, total_bytes, caught);
    auto t1 = std::chrono::steady_clock::now();
    if (caught != 4 || warm_crc == 0u) return 3;
    uint64_t ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count());
    std::printf("records=%zu bytes=%zu caught=%d crc=%08x fmt_ns=%llu\n",
                RECORDS, total_bytes, caught, crc, static_cast<unsigned long long>(ns));
    return 0;
}
"""

LZ4_BENCH_CARGO_TOML = r"""[package]
name = "lyra_lz4_bench"
version = "0.1.0"
edition = "2021"

[dependencies]
lz4_flex = { path = "lz4_flex", default-features = false, features = ["std", "safe-encode", "safe-decode", "checked-decode"] }
"""

LZ4_BENCH_MAIN_RS = r"""use std::time::Instant;

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320u32 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

fn main() {
    const N: usize = 2 * 1024 * 1024;
    let mut src = vec![0u8; N];
    let mut st = 0x1234_5678u32;
    for (i, slot) in src.iter_mut().enumerate() {
        st = st.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *slot = if (i & 3) != 0 {
            b'A' + (((i / 7) + ((st >> 28) as usize)) % 26) as u8
        } else {
            (st >> 24) as u8
        };
    }
    let crc_in = crc32(&src);

    // Warmup + checked-decode negative error path.
    let warm_comp = lz4_flex::compress_prepend_size(&src);
    let warm_dst = lz4_flex::decompress_size_prepended(&warm_comp).expect("warmup decompress");
    assert_eq!(warm_dst.len(), N);
    assert_eq!(warm_dst, src);
    assert!(lz4_flex::decompress_size_prepended(&[16, 0, 0, 0, 0xf0, 0x01]).is_err());

    const ITERS: usize = 50;
    let t0 = Instant::now();
    let mut comp = Vec::new();
    for _ in 0..ITERS {
        comp = lz4_flex::compress_prepend_size(&src);
    }
    let t1 = Instant::now();
    let mut dst = Vec::new();
    for _ in 0..ITERS {
        dst = lz4_flex::decompress_size_prepended(&comp).expect("decompress");
    }
    let t2 = Instant::now();

    let crc_out = crc32(&dst);
    assert_eq!(dst.len(), N);
    assert_eq!(crc_out, crc_in);
    assert_eq!(dst, src);

    println!(
        "bytes={} comp_bytes={} crc={:08x} comp_ns={} uncomp_ns={}",
        N * ITERS,
        comp.len(),
        crc_out,
        (t1 - t0).as_nanos(),
        (t2 - t1).as_nanos()
    );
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
    """Independent Python CRC-32 oracle for the deterministic 2 MiB zlib/lz4 payload."""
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


def expected_fmt_crc(records: int = 20000) -> str:
    """Independent Python CRC-32 oracle for the deterministic fmt 12.2.1 workload."""
    crc = 0
    st = 0x51A7C389
    for i in range(records):
        st = (st * 1664525 + 1013904223) & 0xFFFFFFFF
        signed_v = ((st >> 8) % 20001) - 10000
        exact_fp = (i & 63) * 0.125
        line = f"rec={i:05d}|hex={st:08x}|s={signed_v:+6d}|fp={exact_fp:.3f}\n"
        crc = py_zlib.crc32(line.encode("ascii"), crc)
    return f"{crc & 0xFFFFFFFF:08x}"


def run_rust_workloads(lyra_bin: Path, out_dir: Path, profiles: list[str],
                       seed: int, runs: int, env: dict) -> dict:
    """Benchmark `test_project` (startup, integer, text, fft) with mathematical oracles."""
    src = ROOT / "tests" / "test_project"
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
    src = ROOT / "tests" / "test_workspace_project"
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


def _obtain_verified_archive(out_dir: Path, explicit: Path | None,
                             filename: str, url: str, expected_sha256: str,
                             label: str) -> Path:
    if explicit is not None:
        arch = explicit.expanduser().resolve()
        if not arch.is_file():
            raise RuntimeError(f"{label} archive does not exist: {arch}")
        if _sha256_file(arch) != expected_sha256:
            raise RuntimeError(f"{label} archive SHA-256 mismatch: {arch}")
        return arch
    cache_arch = out_dir / filename
    tmp_arch = cache_arch.with_suffix(".download")
    req = urllib.request.Request(url, headers={"User-Agent": "lyra-corpus-benchmark"})
    with urllib.request.urlopen(req, timeout=120) as resp, tmp_arch.open("wb") as fh:
        shutil.copyfileobj(resp, fh)
    if _sha256_file(tmp_arch) != expected_sha256:
        raise RuntimeError(f"Downloaded {label} SHA-256 mismatch: {tmp_arch}")
    tmp_arch.replace(cache_arch)
    return cache_arch


def _obtain_zlib_tarball(out_dir: Path, explicit: Path | None) -> Path:
    return _obtain_verified_archive(
        out_dir, explicit, f"zlib-{ZLIB_VERSION}.tar.gz",
        ZLIB_URL, ZLIB_SHA256, "zlib",
    )


def run_cpp_fmt_corpus(lyra_bin: Path, llvm_bin: Path, out_dir: Path, profiles: list[str],
                       seed: int, runs: int, env: dict, archive: Path | None) -> dict:
    """Build unmodified upstream C++17 fmt 12.2.1 via `lyra cmake` + formatting/EH oracle."""
    arch = _obtain_verified_archive(
        out_dir, archive, f"fmt-{FMT_VERSION}.zip", FMT_URL, FMT_SHA256, "fmt",
    )
    wdir = out_dir / f"fmt-{FMT_VERSION}"
    wdir.mkdir(parents=True)
    bench_cpp = wdir / "fmt_bench.cpp"
    bench_cpp.write_text(FMT_BENCH_CPP, encoding="utf-8")
    expected_crc = expected_fmt_crc()
    clangxx_bin = llvm_bin / ("clang++" + EXE)
    clang_bin = llvm_bin / ("clang" + EXE)
    extra_cmake = [
        "-DFMT_TEST=OFF", "-DFMT_DOC=OFF", "-DFMT_INSTALL=OFF",
        "-DBUILD_SHARED_LIBS=OFF",
    ]
    if env.get("SDKROOT"):
        extra_cmake.append(f"-DCMAKE_OSX_SYSROOT={env['SDKROOT']}")

    results = {}
    for prof in profiles:
        flags = CORPUS_PROFILES[prof]
        pdir = wdir / prof
        pdir.mkdir(parents=True)
        with zipfile.ZipFile(arch, "r") as zf:
            zf.extractall(pdir)
        src_dir = pdir / f"fmt-{FMT_VERSION}"
        build_dir = pdir / "build"
        build_env = dict(env, LYRA_COVERAGE="1")

        if flags is None:
            t0 = time.perf_counter()
            _run_cmd(
                ["cmake", "-S", src_dir, "-B", build_dir, "-G", "Ninja",
                 "-DCMAKE_BUILD_TYPE=Release",
                 f"-DCMAKE_C_COMPILER={clang_bin}",
                 f"-DCMAKE_CXX_COMPILER={clangxx_bin}",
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

        libfmt = build_dir / ("fmt.lib" if os.name == "nt" else "libfmt.a")
        if not libfmt.is_file():
            candidates = list(build_dir.glob("libfmt*.a")) + list(build_dir.glob("fmt*.lib"))
            if not candidates:
                raise RuntimeError(f"Could not locate built static fmt archive in {build_dir}")
            libfmt = candidates[0]

        bench_exe = pdir / ("fmt_bench" + EXE)
        _run_cmd(
            [clangxx_bin, "-O2", "-std=c++17", f"-I{src_dir / 'include'}",
             bench_cpp, libfmt, "-o", bench_exe],
            env=env,
        )

        fmt_ms = []
        peak_rss = None
        for _ in range(runs):
            wo, _, _, rss = _run_cmd([bench_exe], env=env, measure_rss=True)
            if rss is not None:
                peak_rss = max(peak_rss or 0, rss)
            m = re.search(
                r"records=(\d+)\s+bytes=(\d+)\s+caught=(\d+)\s+crc=([0-9a-f]{8})\s+fmt_ns=(\d+)",
                wo,
            )
            if not m:
                raise RuntimeError(f"cpp-fmt/{prof}: unexpected bench output: {wo!r}")
            if int(m.group(3)) != 4:
                raise RuntimeError(f"cpp-fmt/{prof}: expected 4 caught format_error exceptions, got {m.group(3)}")
            if m.group(4) != expected_crc:
                raise RuntimeError(f"cpp-fmt/{prof}: CRC-32 mismatch {m.group(4)} != {expected_crc}")
            fmt_ms.append(int(m.group(5)) / 1e6)

        results[prof] = {
            "build_seconds": round(build_s, 3),
            "libfmt_bytes": libfmt.stat().st_size,
            "fmt_median_ms": round(statistics.median(fmt_ms), 3),
            "peak_rss_bytes": peak_rss,
            "exceptions_verified": 4,
            "coverage": cov,
        }
        shutil.rmtree(src_dir, ignore_errors=True)
        shutil.rmtree(build_dir, ignore_errors=True)

    base = results.get("no-passes") or results.get("plain")
    if base:
        for d in results.values():
            d["libfmt_ratio"] = round(d["libfmt_bytes"] / base["libfmt_bytes"], 3)
            if base["fmt_median_ms"] > 0:
                d["fmt_ratio"] = round(d["fmt_median_ms"] / base["fmt_median_ms"], 3)
    return results


def run_rust_lz4_corpus(lyra_bin: Path, out_dir: Path, profiles: list[str],
                        seed: int, runs: int, env: dict, crate_archive: Path | None) -> dict:
    """Build unmodified upstream pure-Rust lz4_flex 0.11.5 via `lyra` + 2 MiB round-trip oracle."""
    arch = _obtain_verified_archive(
        out_dir, crate_archive, f"lz4_flex-{LZ4_FLEX_VERSION}.crate",
        LZ4_FLEX_URL, LZ4_FLEX_SHA256, "lz4_flex",
    )
    wdir = out_dir / f"lz4_flex-{LZ4_FLEX_VERSION}"
    wdir.mkdir(parents=True)
    expected_crc = expected_zlib_crc()

    results = {}
    for prof in profiles:
        flags = CORPUS_PROFILES[prof]
        pdir = wdir / prof
        proj = pdir / "proj"
        (proj / "src").mkdir(parents=True)
        (proj / "Cargo.toml").write_text(LZ4_BENCH_CARGO_TOML, encoding="utf-8")
        (proj / "src" / "main.rs").write_text(LZ4_BENCH_MAIN_RS, encoding="utf-8")
        with tarfile.open(arch, "r:gz") as tf:
            tf.extractall(proj, filter="data")
        (proj / f"lz4_flex-{LZ4_FLEX_VERSION}").rename(proj / "lz4_flex")

        exe = pdir / ("lyra_lz4_bench" + EXE)
        build_env = dict(env, LYRA_COVERAGE="1")
        if flags is None:
            out_s, err_s, build_s, _ = _run_cmd(
                ["cargo", "build", "--release", "--offline"],
                cwd=proj, env=build_env,
            )
            shutil.copy2(proj / "target" / "release" / ("lyra_lz4_bench" + EXE), exe)
            cov = {}
        else:
            out_s, err_s, build_s, _ = _run_cmd(
                [lyra_bin, "--project", proj, "--bin", "lyra_lz4_bench",
                 "--obfuscate-crate", "lz4_flex", "--obfuscate-crate", "lyra_lz4_bench",
                 "--output", exe, *flags, "--seed", str(seed)],
                env=build_env,
            )
            cov = parse_coverage_summary(out_s + "\n" + err_s)
        shutil.rmtree(proj, ignore_errors=True)

        comp_ms = []
        uncomp_ms = []
        peak_rss = None
        comp_bytes = None
        for _ in range(runs):
            wo, _, _, rss = _run_cmd([exe], env=env, measure_rss=True)
            if rss is not None:
                peak_rss = max(peak_rss or 0, rss)
            m = re.search(
                r"bytes=(\d+)\s+comp_bytes=(\d+)\s+crc=([0-9a-f]{8})\s+"
                r"comp_ns=(\d+)\s+uncomp_ns=(\d+)",
                wo,
            )
            if not m:
                raise RuntimeError(f"rust-lz4/{prof}: unexpected bench output: {wo!r}")
            if m.group(3) != expected_crc:
                raise RuntimeError(f"rust-lz4/{prof}: CRC-32 mismatch {m.group(3)} != {expected_crc}")
            comp_bytes = int(m.group(2))
            comp_ms.append(int(m.group(4)) / 1e6)
            uncomp_ms.append(int(m.group(5)) / 1e6)

        results[prof] = {
            "build_seconds": round(build_s, 3),
            "binary_bytes": exe.stat().st_size,
            "comp_bytes": comp_bytes,
            "comp_median_ms": round(statistics.median(comp_ms), 3),
            "uncomp_median_ms": round(statistics.median(uncomp_ms), 3),
            "peak_rss_bytes": peak_rss,
            "coverage": cov,
        }

    base = results.get("no-passes") or results.get("plain")
    if base:
        for d in results.values():
            d["binary_ratio"] = round(d["binary_bytes"] / base["binary_bytes"], 3)
            if base["comp_median_ms"] > 0:
                d["comp_ratio"] = round(d["comp_median_ms"] / base["comp_median_ms"], 3)
            if base["uncomp_median_ms"] > 0:
                d["uncomp_ratio"] = round(d["uncomp_median_ms"] / base["uncomp_median_ms"], 3)
    return results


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


SQLITE_BENCH_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "sqlite3.h"

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int exec_ok(sqlite3 *db, const char *sql) {
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "sqlite3_exec failed (%d): %s\n", rc, err ? err : "");
        sqlite3_free(err);
        return 0;
    }
    return 1;
}

int main(void) {
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) return 2;
    if (!exec_ok(db,
        "CREATE TABLE items (id INTEGER PRIMARY KEY, cat INTEGER NOT NULL, val INTEGER NOT NULL, tag TEXT NOT NULL);"
        "CREATE INDEX idx_items_cat ON items(cat);")) return 3;

    uint64_t t0 = now_ns();
    if (!exec_ok(db, "BEGIN TRANSACTION;")) return 4;
    sqlite3_stmt *ins = NULL;
    if (sqlite3_prepare_v2(db, "INSERT INTO items(id, cat, val, tag) VALUES (?1, ?2, ?3, ?4);", -1, &ins, NULL) != SQLITE_OK) return 5;
    uint32_t st = 0x51a7c329u;
    for (int i = 1; i <= 4000; ++i) {
        st = st * 1664525u + 1013904223u;
        int cat = (int)((st >> 16) % 32u);
        int val = (int)((st >> 8) & 0xfffu);
        char tag[24];
        snprintf(tag, sizeof(tag), "item_%04d_%02d", i, cat);
        sqlite3_bind_int(ins, 1, i);
        sqlite3_bind_int(ins, 2, cat);
        sqlite3_bind_int(ins, 3, val);
        sqlite3_bind_text(ins, 4, tag, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(ins) != SQLITE_DONE) return 6;
        sqlite3_reset(ins);
    }
    sqlite3_finalize(ins);
    if (!exec_ok(db, "COMMIT;")) return 7;

    if (!exec_ok(db, "BEGIN TRANSACTION; INSERT INTO items VALUES (999999, 0, 123456, 'rolled_back'); ROLLBACK;")) return 8;

    sqlite3_stmt *q = NULL;
    if (sqlite3_prepare_v2(db,
        "SELECT cat, COUNT(*), SUM(val), MIN(val), MAX(val) FROM items GROUP BY cat ORDER BY cat;",
        -1, &q, NULL) != SQLITE_OK) return 9;
    uint64_t digest = 0xcbf29ce484222325ULL;
    int rows = 0;
    while (sqlite3_step(q) == SQLITE_ROW) {
        for (int c = 0; c < 5; ++c) {
            uint64_t v = (uint64_t)sqlite3_column_int64(q, c);
            digest ^= v;
            digest *= 0x100000001b3ULL;
        }
        ++rows;
    }
    sqlite3_finalize(q);
    uint64_t dt = now_ns() - t0;
    sqlite3_close(db);

    if (rows != 32) return 10;
    printf("rows=%d digest=%016llx elapsed_ns=%llu\n",
           rows, (unsigned long long)digest, (unsigned long long)dt);
    return 0;
}
"""

SHA2_BENCH_CARGO_TOML = f"""\
[package]
name = "lyra_sha2_bench"
version = "0.1.0"
edition = "2021"

[dependencies]
sha2 = "={SHA2_VERSION}"
"""

SHA2_BENCH_MAIN_RS = r"""
use sha2::{Digest, Sha256, Sha512};
use std::hint::black_box;
use std::time::Instant;

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn main() {
    assert_eq!(
        hex(&Sha256::digest(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex(&Sha512::digest(b"abc")),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );

    const TOTAL_BYTES: usize = 10 * 1024 * 1024;
    let mut buf = vec![0u8; 64 * 1024];
    let mut st: u32 = 0x243f_6a88;
    for b in &mut buf {
        st = st.wrapping_mul(1664525).wrapping_add(1013904223);
        *b = (st >> 24) as u8;
    }

    let t0 = Instant::now();
    let mut h256 = Sha256::new();
    let mut h512 = Sha512::new();
    for round in 0..(TOTAL_BYTES / buf.len()) {
        buf[0] ^= (round as u8).wrapping_mul(13);
        h256.update(black_box(&buf));
        h512.update(black_box(&buf));
        buf[0] ^= (round as u8).wrapping_mul(13);
    }
    let d256 = hex(&h256.finalize());
    let d512 = hex(&h512.finalize());
    let ns = t0.elapsed().as_nanos() as u64;
    println!("bytes={TOTAL_BYTES} sha256={d256} sha512={} elapsed_ns={ns}", &d512[..32]);
}
"""

SERDE_JSON_BENCH_CARGO_TOML = f"""\
[package]
name = "lyra_serde_json_bench"
version = "0.1.0"
edition = "2021"

[dependencies]
serde = {{ version = "={SERDE_VERSION}", features = ["derive"] }}
serde_json = "={SERDE_JSON_VERSION}"
"""

SERDE_JSON_BENCH_MAIN_RS = r"""
use serde::{Deserialize, Serialize};
use std::hint::black_box;
use std::time::Instant;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
enum Mode {
    Alpha(u32),
    Beta { tag: String, active: bool },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Record {
    id: u64,
    name: String,
    scores: Vec<i64>,
    mode: Mode,
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn main() {
    assert!(serde_json::from_str::<Record>("{invalid").is_err());

    let mut records = Vec::with_capacity(2000);
    let mut st: u32 = 0x9e37_79b9;
    for i in 0..2000u64 {
        st = st.wrapping_mul(1664525).wrapping_add(1013904223);
        let mode = if (i & 1) == 0 {
            Mode::Alpha(st)
        } else {
            Mode::Beta {
                tag: format!("rec_{i}_{:04x}", st & 0xffff),
                active: (st & 4) != 0,
            }
        };
        records.push(Record {
            id: i,
            name: format!("node-{i:04}"),
            scores: vec![i64::from(st & 0xff), -i64::from((st >> 8) & 0xff), i as i64],
            mode,
        });
    }

    let t0 = Instant::now();
    let encoded = serde_json::to_string(black_box(&records)).expect("serialize");
    let decoded: Vec<Record> = serde_json::from_str(black_box(&encoded)).expect("deserialize");
    let ns = t0.elapsed().as_nanos() as u64;
    assert_eq!(decoded, records);
    let digest = fnv1a(encoded.as_bytes());
    println!("records={} json_bytes={} digest={digest:016x} elapsed_ns={ns}", decoded.len(), encoded.len());
}
"""


def run_sqlite3_corpus(lyra_bin: Path, llvm_bin: Path, out_dir: Path, profiles: list[str],
                       seed: int, runs: int, env: dict, archive: Path | None) -> dict:
    """Build unmodified upstream SQLite 3.49.2 amalgamation via `lyra cc` + SQL/transaction oracle."""
    arch = _obtain_verified_archive(
        out_dir, archive, f"sqlite-amalgamation-{SQLITE_ARCHIVE_ID}.zip",
        SQLITE_URL, SQLITE_SHA256, "sqlite3",
    )
    wdir = out_dir / f"sqlite-{SQLITE_VERSION}"
    wdir.mkdir(parents=True)
    bench_c = wdir / "sqlite_bench.c"
    bench_c.write_text(SQLITE_BENCH_C, encoding="utf-8")
    clang_bin = llvm_bin / ("clang" + EXE)
    common_cflags = [
        "-O2",
        "-DSQLITE_THREADSAFE=0",
        "-DSQLITE_OMIT_LOAD_EXTENSION=1",
        "-DSQLITE_OMIT_DEPRECATED=1",
    ]
    if env.get("SDKROOT"):
        common_cflags.extend(["-isysroot", env["SDKROOT"]])

    results = {}
    baseline_digest = None
    for prof in profiles:
        flags = CORPUS_PROFILES[prof]
        pdir = wdir / prof
        pdir.mkdir(parents=True)
        with zipfile.ZipFile(arch, "r") as zf:
            zf.extractall(pdir)
        src_dir = pdir / f"sqlite-amalgamation-{SQLITE_ARCHIVE_ID}"
        sqlite_c = src_dir / "sqlite3.c"
        sqlite_obj = pdir / "sqlite3.o"
        bench_exe = pdir / ("sqlite_bench" + EXE)
        build_env = dict(env, LYRA_COVERAGE="1")

        if flags is None:
            out_s, err_s, build_s, _ = _run_cmd(
                [clang_bin, *common_cflags, "-c", sqlite_c, "-o", sqlite_obj],
                env=build_env, timeout=300,
            )
            cov = {}
        else:
            out_s, err_s, build_s, _ = _run_cmd(
                [lyra_bin, "cc", *flags, "--seed", str(seed), "--",
                 clang_bin, *common_cflags, "-c", sqlite_c, "-o", sqlite_obj],
                env=build_env, timeout=300,
            )
            cov = parse_coverage_summary(out_s + "\n" + err_s)

        _run_cmd(
            [clang_bin, *common_cflags, f"-I{src_dir}", bench_c, sqlite_obj, "-o", bench_exe],
            env=env, timeout=120,
        )
        obj_bytes = sqlite_obj.stat().st_size
        shutil.rmtree(src_dir, ignore_errors=True)

        times_ms = []
        peak_rss = None
        for _ in range(runs):
            wo, _, _, rss = _run_cmd([bench_exe], env=env, measure_rss=True)
            if rss is not None:
                peak_rss = max(peak_rss or 0, rss)
            m = re.search(r"rows=(\d+)\s+digest=([0-9a-f]{16})\s+elapsed_ns=(\d+)", wo)
            if not m or int(m.group(1)) != 32:
                raise RuntimeError(f"c-sqlite3/{prof}: unexpected bench output: {wo!r}")
            if baseline_digest is None:
                baseline_digest = m.group(2)
            elif m.group(2) != baseline_digest:
                raise RuntimeError(f"c-sqlite3/{prof}: digest mismatch {m.group(2)} != {baseline_digest}")
            times_ms.append(int(m.group(3)) / 1e6)

        results[prof] = {
            "build_seconds": round(build_s, 3),
            "obj_bytes": obj_bytes,
            "median_ms": round(statistics.median(times_ms), 3),
            "peak_rss_bytes": peak_rss,
            "digest": baseline_digest,
            "coverage": cov,
        }

    base = results.get("no-passes") or results.get("plain")
    if base:
        for d in results.values():
            d["obj_ratio"] = round(d["obj_bytes"] / base["obj_bytes"], 3)
            if base["median_ms"] > 0:
                d["time_ratio"] = round(d["median_ms"] / base["median_ms"], 3)
    return results


def _run_rust_crate_corpus(
    lyra_bin: Path, out_dir: Path, profiles: list[str], seed: int, runs: int, env: dict,
    *, label: str, bin_name: str, crate_name: str, cargo_toml: str, main_rs: str, output_re: str,
) -> dict:
    wdir = out_dir / label
    wdir.mkdir(parents=True)
    results = {}
    baseline_sig = None

    for prof in profiles:
        flags = CORPUS_PROFILES[prof]
        pdir = wdir / prof
        proj = pdir / "proj"
        (proj / "src").mkdir(parents=True)
        (proj / "Cargo.toml").write_text(cargo_toml, encoding="utf-8")
        (proj / "src" / "main.rs").write_text(main_rs, encoding="utf-8")

        exe = pdir / (bin_name + EXE)
        build_env = dict(env, LYRA_COVERAGE="1")
        if flags is None:
            out_s, err_s, build_s, _ = _run_cmd(
                ["cargo", "build", "--release"],
                cwd=proj, env=build_env, timeout=300,
            )
            shutil.copy2(proj / "target" / "release" / (bin_name + EXE), exe)
            cov = {}
        else:
            out_s, err_s, build_s, _ = _run_cmd(
                [lyra_bin, "--project", proj, "--bin", bin_name,
                 "--obfuscate-crate", crate_name, "--obfuscate-crate", bin_name,
                 "--output", exe, *flags, "--seed", str(seed)],
                env=build_env, timeout=300,
            )
            cov = parse_coverage_summary(out_s + "\n" + err_s)
        shutil.rmtree(proj, ignore_errors=True)

        times_ms = []
        peak_rss = None
        for _ in range(runs):
            wo, _, _, rss = _run_cmd([exe], env=env, measure_rss=True)
            if rss is not None:
                peak_rss = max(peak_rss or 0, rss)
            m = re.search(output_re, wo)
            if not m:
                raise RuntimeError(f"{label}/{prof}: unexpected bench output: {wo!r}")
            sig = m.groups()[:-1]
            if baseline_sig is None:
                baseline_sig = sig
            elif sig != baseline_sig:
                raise RuntimeError(f"{label}/{prof}: oracle mismatch {sig} != {baseline_sig}")
            times_ms.append(int(m.groups()[-1]) / 1e6)

        results[prof] = {
            "build_seconds": round(build_s, 3),
            "binary_bytes": exe.stat().st_size,
            "median_ms": round(statistics.median(times_ms), 3),
            "peak_rss_bytes": peak_rss,
            "coverage": cov,
        }

    base = results.get("no-passes") or results.get("plain")
    if base:
        for d in results.values():
            d["binary_ratio"] = round(d["binary_bytes"] / base["binary_bytes"], 3)
            if base["median_ms"] > 0:
                d["time_ratio"] = round(d["median_ms"] / base["median_ms"], 3)
    return results


def run_rust_sha2_corpus(lyra_bin: Path, out_dir: Path, profiles: list[str],
                         seed: int, runs: int, env: dict) -> dict:
    return _run_rust_crate_corpus(
        lyra_bin, out_dir, profiles, seed, runs, env,
        label=f"sha2-{SHA2_VERSION}",
        bin_name="lyra_sha2_bench",
        crate_name="sha2",
        cargo_toml=SHA2_BENCH_CARGO_TOML,
        main_rs=SHA2_BENCH_MAIN_RS,
        output_re=r"bytes=(\d+)\s+sha256=([0-9a-f]{64})\s+sha512=([0-9a-f]{32})\s+elapsed_ns=(\d+)",
    )


def run_rust_serde_json_corpus(lyra_bin: Path, out_dir: Path, profiles: list[str],
                               seed: int, runs: int, env: dict) -> dict:
    return _run_rust_crate_corpus(
        lyra_bin, out_dir, profiles, seed, runs, env,
        label=f"serde_json-{SERDE_JSON_VERSION}",
        bin_name="lyra_serde_json_bench",
        crate_name="serde_json",
        cargo_toml=SERDE_JSON_BENCH_CARGO_TOML,
        main_rs=SERDE_JSON_BENCH_MAIN_RS,
        output_re=r"records=(\d+)\s+json_bytes=(\d+)\s+digest=([0-9a-f]{16})\s+elapsed_ns=(\d+)",
    )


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

    if f"fmt-{FMT_VERSION}" in report["workloads"]:
        lines.extend([
            f"## 5. Unmodified Upstream C++17 `fmt {FMT_VERSION}` (`lyra cmake` + 20k records + EH oracle)",
            "",
            "| Profile | Build (s) | `libfmt.a` (B) | Peak RSS (MB) | Format 20k (ms) | EH | VM (xf / skip_loop) |",
            "|---|---:|---:|---:|---:|---|---|",
        ])
        for prof, d in report["workloads"][f"fmt-{FMT_VERSION}"].items():
            rss = f"{d['peak_rss_bytes'] / (1024 * 1024):.1f}" if d.get("peak_rss_bytes") else "-"
            vm = d["coverage"].get("virtualize")
            vm_s = f"{vm['transformed']} / {vm['skipped_loop_functions']}" if vm else "-"
            lines.append(
                f"| `{prof}` | {d['build_seconds']:.2f} | {d['libfmt_bytes']} ({d.get('libfmt_ratio', 1.0):.2f}x) "
                f"| {rss} | {d['fmt_median_ms']:.2f} ({d.get('fmt_ratio', 1.0):.2f}x) "
                f"| PASS ({d.get('exceptions_verified', 0)}) | {vm_s} |"
            )
        lines.append("")

    if f"lz4_flex-{LZ4_FLEX_VERSION}" in report["workloads"]:
        lines.extend([
            f"## 6. Unmodified Upstream Pure-Rust `lz4_flex {LZ4_FLEX_VERSION}` (`lyra` + 50x 2 MiB = 100 MiB round-trip)",
            "",
            "| Profile | Build (s) | Binary (B) | Peak RSS (MB) | Compress 100 MiB (ms) | Decompress 100 MiB (ms) | VM (xf / skip_loop) |",
            "|---|---:|---:|---:|---:|---:|---|",
        ])
        for prof, d in report["workloads"][f"lz4_flex-{LZ4_FLEX_VERSION}"].items():
            rss = f"{d['peak_rss_bytes'] / (1024 * 1024):.1f}" if d.get("peak_rss_bytes") else "-"
            vm = d["coverage"].get("virtualize")
            vm_s = f"{vm['transformed']} / {vm['skipped_loop_functions']}" if vm else "-"
            lines.append(
                f"| `{prof}` | {d['build_seconds']:.2f} | {d['binary_bytes']} ({d.get('binary_ratio', 1.0):.2f}x) "
                f"| {rss} | {d['comp_median_ms']:.2f} ({d.get('comp_ratio', 1.0):.2f}x) "
                f"| {d['uncomp_median_ms']:.2f} ({d.get('uncomp_ratio', 1.0):.2f}x) | {vm_s} |"
            )
        lines.append("")

    if f"sqlite-{SQLITE_VERSION}" in report["workloads"]:
        lines.extend([
            f"## 7. Unmodified Upstream C `sqlite3 {SQLITE_VERSION}` (`lyra cc` + 4k-row indexed SQL/rollback oracle)",
            "",
            "| Profile | Build (s) | `sqlite3.o` (B) | Peak RSS (MB) | SQL Workload (ms) | VM (xf / skip_loop) |",
            "|---|---:|---:|---:|---:|---|",
        ])
        for prof, d in report["workloads"][f"sqlite-{SQLITE_VERSION}"].items():
            rss = f"{d['peak_rss_bytes'] / (1024 * 1024):.1f}" if d.get("peak_rss_bytes") else "-"
            vm = d["coverage"].get("virtualize")
            vm_s = f"{vm['transformed']} / {vm['skipped_loop_functions']}" if vm else "-"
            lines.append(
                f"| `{prof}` | {d['build_seconds']:.2f} | {d['obj_bytes']} ({d.get('obj_ratio', 1.0):.2f}x) "
                f"| {rss} | {d['median_ms']:.2f} ({d.get('time_ratio', 1.0):.2f}x) | {vm_s} |"
            )
        lines.append("")

    if f"sha2-{SHA2_VERSION}" in report["workloads"]:
        lines.extend([
            f"## 8. Unmodified Upstream Pure-Rust `sha2 {SHA2_VERSION}` (`lyra` + NIST KAT + 10 MiB SHA-256/512)",
            "",
            "| Profile | Build (s) | Binary (B) | Peak RSS (MB) | Hash 10 MiB (ms) | VM (xf / skip_loop) |",
            "|---|---:|---:|---:|---:|---|",
        ])
        for prof, d in report["workloads"][f"sha2-{SHA2_VERSION}"].items():
            rss = f"{d['peak_rss_bytes'] / (1024 * 1024):.1f}" if d.get("peak_rss_bytes") else "-"
            vm = d["coverage"].get("virtualize")
            vm_s = f"{vm['transformed']} / {vm['skipped_loop_functions']}" if vm else "-"
            lines.append(
                f"| `{prof}` | {d['build_seconds']:.2f} | {d['binary_bytes']} ({d.get('binary_ratio', 1.0):.2f}x) "
                f"| {rss} | {d['median_ms']:.2f} ({d.get('time_ratio', 1.0):.2f}x) | {vm_s} |"
            )
        lines.append("")

    if f"serde_json-{SERDE_JSON_VERSION}" in report["workloads"]:
        lines.extend([
            f"## 9. Unmodified Upstream Pure-Rust `serde_json {SERDE_JSON_VERSION}` (`lyra` + 2k-record JSON round-trip)",
            "",
            "| Profile | Build (s) | Binary (B) | Peak RSS (MB) | Round-Trip 2k (ms) | VM (xf / skip_loop) |",
            "|---|---:|---:|---:|---:|---|",
        ])
        for prof, d in report["workloads"][f"serde_json-{SERDE_JSON_VERSION}"].items():
            rss = f"{d['peak_rss_bytes'] / (1024 * 1024):.1f}" if d.get("peak_rss_bytes") else "-"
            vm = d["coverage"].get("virtualize")
            vm_s = f"{vm['transformed']} / {vm['skipped_loop_functions']}" if vm else "-"
            lines.append(
                f"| `{prof}` | {d['build_seconds']:.2f} | {d['binary_bytes']} ({d.get('binary_ratio', 1.0):.2f}x) "
                f"| {rss} | {d['median_ms']:.2f} ({d.get('time_ratio', 1.0):.2f}x) | {vm_s} |"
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
                        choices=[
                            "rust-workloads", "rust-workspace", "cpp-cmake",
                            "zlib", "cpp-fmt", "rust-lz4",
                            "c-sqlite3", "rust-sha2", "rust-serde-json",
                        ],
                        default=["rust-workloads", "rust-workspace", "cpp-cmake"])
    parser.add_argument("--zlib-tarball", type=Path,
                        help="Optional local path to verified zlib-1.3.1.tar.gz")
    parser.add_argument("--fmt-archive", type=Path,
                        help=f"Optional local path to verified fmt-{FMT_VERSION}.zip")
    parser.add_argument("--lz4-crate", type=Path,
                        help=f"Optional local path to verified lz4_flex-{LZ4_FLEX_VERSION}.crate")
    parser.add_argument("--sqlite-archive", type=Path,
                        help=f"Optional local path to verified sqlite-amalgamation-{SQLITE_ARCHIVE_ID}.zip")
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
    if "cpp-fmt" in args.workloads:
        workloads[f"fmt-{FMT_VERSION}"] = run_cpp_fmt_corpus(
            lyra_bin, llvm_bin, out_dir, args.profiles, args.seed, args.runs, env,
            args.fmt_archive,
        )
    if "rust-lz4" in args.workloads:
        workloads[f"lz4_flex-{LZ4_FLEX_VERSION}"] = run_rust_lz4_corpus(
            lyra_bin, out_dir, args.profiles, args.seed, args.runs, env,
            args.lz4_crate,
        )
    if "c-sqlite3" in args.workloads:
        workloads[f"sqlite-{SQLITE_VERSION}"] = run_sqlite3_corpus(
            lyra_bin, llvm_bin, out_dir, args.profiles, args.seed, args.runs, env,
            args.sqlite_archive,
        )
    if "rust-sha2" in args.workloads:
        workloads[f"sha2-{SHA2_VERSION}"] = run_rust_sha2_corpus(
            lyra_bin, out_dir, args.profiles, args.seed, args.runs, env,
        )
    if "rust-serde-json" in args.workloads:
        workloads[f"serde_json-{SERDE_JSON_VERSION}"] = run_rust_serde_json_corpus(
            lyra_bin, out_dir, args.profiles, args.seed, args.runs, env,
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
