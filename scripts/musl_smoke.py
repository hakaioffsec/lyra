#!/usr/bin/env python3
# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Native static Linux musl (x86_64 and aarch64) Rust and C smoke qualification."""

import argparse
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]

TARGET_SPECS: dict[str, dict] = {
    "x86_64-unknown-linux-musl": {
        "format": "elf64-x86-64",
        "machine": "EM_X86_64",
        "host_machines": ("x86_64", "amd64"),
        "inc_triple": "x86_64-linux-musl",
    },
    "aarch64-unknown-linux-musl": {
        "format": "elf64-littleaarch64",
        "machine": "EM_AARCH64",
        "host_machines": ("aarch64", "arm64"),
        "inc_triple": "aarch64-linux-musl",
    },
}

TARGET = "x86_64-unknown-linux-musl"

PROFILES: dict[str, list[str]] = {
    "no-passes": [],
    "preset-balanced": ["--preset", "balanced"],
    "preset-balanced-vm": ["--preset", "balanced-vm"],
    "preset-vm-hardened": ["--preset", "vm-hardened"],
}


def default_host_musl_target(machine: str | None = None) -> str:
    m = (machine if machine is not None else platform.machine()).lower()
    for triple, spec in TARGET_SPECS.items():
        if m in spec["host_machines"]:
            return triple
    raise RuntimeError(
        f"Unsupported host architecture for static Linux musl smoke: {m!r} "
        f"(supported: {', '.join(TARGET_SPECS)})"
    )


def verify_static_musl_elf_readobj(text: str, target: str = TARGET) -> dict:
    """Validate llvm-readobj output proves a static ELF binary for `target`."""
    spec = TARGET_SPECS.get(target)
    if spec is None:
        raise RuntimeError(f"Unsupported musl target: {target!r}")
    fmt = spec["format"]
    mach = spec["machine"]
    if not re.search(rf"Format:\s+{re.escape(fmt)}\b", text):
        raise RuntimeError(f"ELF output is not {fmt}")
    if not re.search(rf"Machine:\s+{re.escape(mach)}\b", text):
        raise RuntimeError(f"ELF output is not {mach}")
    if re.search(r"Type:\s+PT_INTERP\b", text):
        raise RuntimeError("ELF output has PT_INTERP (dynamically linked, not static musl)")
    needed = re.findall(r"\bNEEDED\b\s+Shared library:\s+\[([^\]]+)\]", text)
    if needed:
        raise RuntimeError(f"ELF output has dynamic DT_NEEDED dependencies: {needed}")
    return {"format": fmt, "machine": mach, "static": True, "needed": []}


def parse_coverage_rows(output: str) -> list[dict]:
    rows: list[dict] = []
    for line in output.splitlines():
        if line.startswith("LYRA_COVERAGE "):
            rows.append(json.loads(line.removeprefix("LYRA_COVERAGE ")))
    return rows


def run_cmd(
    cmd: list[str | Path],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 300,
    expected_codes: tuple[int, ...] = (0,),
) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        [str(c) for c in cmd],
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if proc.returncode not in expected_codes:
        raise RuntimeError(
            f"Command failed (rc={proc.returncode}): {' '.join(str(c) for c in cmd)}\n"
            f"--- stdout ---\n{proc.stdout}\n--- stderr ---\n{proc.stderr}"
        )
    return proc


def inspect_static_elf(
    llvm_readobj: Path, binary: Path, env: dict[str, str], target: str = TARGET
) -> dict:
    proc = run_cmd(
        [llvm_readobj, "--file-headers", "--program-headers", "--dynamic-table", binary],
        env=env,
        timeout=30,
    )
    return verify_static_musl_elf_readobj(proc.stdout, target=target)


def detect_musl_c_dirs(
    musl_gcc: Path, clang: Path, env: dict[str, str], target: str = TARGET
) -> tuple[Path, Path]:
    """Locate musl system headers and Clang resource headers without hardcoded distro paths."""
    spec = TARGET_SPECS[target]
    inc_triple = spec["inc_triple"]
    libc_out = run_cmd([musl_gcc, "-print-file-name=libc.a"], env=env, timeout=30).stdout.strip()
    libc_path = Path(libc_out)
    if not libc_path.is_file():
        raise RuntimeError(f"musl-gcc did not report a valid libc.a path: {libc_out!r}")
    # Standard Debian/Ubuntu/Alpine layouts: /usr/include/<arch>-linux-musl or <prefix>/include.
    candidates = [
        Path(f"/usr/include/{inc_triple}"),
        libc_path.parent.parent / "include",
        libc_path.parent.parent / "include" / inc_triple,
    ]
    musl_inc = next((c for c in candidates if (c / "stdlib.h").is_file()), None)
    if musl_inc is None:
        raise RuntimeError(f"Could not locate musl stdlib.h near {libc_path} (checked {candidates})")
    res_dir = Path(
        run_cmd([clang, "-print-resource-dir"], env=env, timeout=30).stdout.strip()
    )
    res_inc = res_dir / "include"
    if not (res_inc / "stddef.h").is_file():
        raise RuntimeError(f"Clang resource headers missing stddef.h: {res_inc}")
    return musl_inc, res_inc


def run_suite(
    lyra: Path,
    llvm_bin: Path,
    output: Path,
    profiles: list[str],
    seed: int,
    musl_gcc: Path | None,
    require_c_musl: bool,
    target: str = TARGET,
) -> dict:
    spec = TARGET_SPECS.get(target)
    if spec is None:
        raise RuntimeError(f"Unsupported musl target: {target!r}")
    if platform.system() != "Linux" or platform.machine().lower() not in spec["host_machines"]:
        raise RuntimeError(
            f"musl_smoke.py ({target}) requires native Linux {spec['host_machines']} execution "
            f"(got {platform.system()} {platform.machine()})"
        )
    llvm_readobj = llvm_bin / "llvm-readobj"
    clang = llvm_bin / "clang"
    for tool in (lyra, llvm_readobj, clang):
        if not tool.is_file():
            raise RuntimeError(f"Required executable not found: {tool}")

    env = os.environ.copy()
    env["LYRA_LLVM_BIN"] = str(llvm_bin)
    env["LYRA_COVERAGE"] = "1"

    report: dict = {
        "target": target,
        "seed": seed,
        "host": {"system": platform.system(), "machine": platform.machine()},
        "results": [],
    }

    def record(name: str, fn):
        t0 = time.monotonic()
        try:
            detail = fn()
            dt = round(time.monotonic() - t0, 3)
            report["results"].append(
                {"name": name, "status": "passed", "elapsed_s": dt, "detail": detail}
            )
            print(f"PASSED: {name}", flush=True)
            return True
        except Exception as exc:
            dt = round(time.monotonic() - t0, 3)
            report["results"].append(
                {"name": name, "status": "failed", "elapsed_s": dt, "error": str(exc)}
            )
            print(f"FAILED: {name}: {exc}", flush=True)
            return False

    # 1. Verify Rust musl target std is installed.
    def check_rust_target():
        sysroot = Path(run_cmd(["rustc", "--print", "sysroot"], env=env, timeout=30).stdout.strip())
        target_lib = sysroot / "lib" / "rustlib" / target / "lib"
        if not target_lib.is_dir():
            raise RuntimeError(
                f"Rust std for {target} not installed at {target_lib}; run "
                f"`rustup target add {target}`"
            )
        return {"sysroot": str(sysroot), "target_lib": str(target_lib)}

    if not record("musl/preflight", check_rust_target):
        return report

    # 2. Rust static musl qualification across selected profiles.
    project_src = ROOT / "tests" / "test_project"
    baseline_stdout: str | None = None
    for profile_name in profiles:
        flags = PROFILES[profile_name]

        def run_rust_profile(pname=profile_name, pflags=flags):
            nonlocal baseline_stdout
            pdir = output / f"rust-{pname}"
            proj = pdir / "project"
            shutil.copytree(
                project_src, proj, ignore=shutil.ignore_patterns("target", ".git")
            )
            artifact = pdir / f"test_project-{pname}"
            cmd: list[str | Path] = [
                lyra,
                "--project",
                proj,
                "--target",
                target,
                "--output",
                artifact,
                "--seed",
                str(seed),
                *pflags,
            ]
            proc = run_cmd(cmd, cwd=proj, env=env, timeout=300)
            if not artifact.is_file():
                raise RuntimeError(f"Expected output binary missing: {artifact}")
            elf_info = inspect_static_elf(llvm_readobj, artifact, env, target=target)
            cov = parse_coverage_rows(proc.stdout + "\n" + proc.stderr)
            total_xf = sum(int(r.get("transformed", 0)) for r in cov)
            if pname != "no-passes" and total_xf == 0:
                raise RuntimeError(f"{pname}: expected transformed > 0 in coverage: {cov}")
            if pname in ("preset-balanced-vm", "preset-vm-hardened"):
                vm_xf = sum(
                    int(r.get("transformed", 0))
                    for r in cov
                    if r.get("pass") == "virtualize"
                )
                if vm_xf == 0:
                    raise RuntimeError(f"{pname}: expected virtualize transformed > 0: {cov}")
            run_proc = run_cmd([artifact], cwd=pdir, env=env, timeout=60)
            if baseline_stdout is None:
                baseline_stdout = run_proc.stdout
            elif run_proc.stdout != baseline_stdout:
                raise RuntimeError(
                    f"{pname}: stdout diverged from baseline\n"
                    f"expected:\n{baseline_stdout}\ngot:\n{run_proc.stdout}"
                )
            shutil.rmtree(proj / "target", ignore_errors=True)
            return {
                "elf": elf_info,
                "size_bytes": artifact.stat().st_size,
                "coverage_transformed_total": total_xf,
            }

        record(f"musl/rust/{profile_name}", run_rust_profile)

    # 3. C static musl qualification via `lyra cc` + `musl-gcc` when available.
    resolved_musl_gcc = musl_gcc or (
        Path(shutil.which("musl-gcc")) if shutil.which("musl-gcc") else None
    )
    if resolved_musl_gcc is None:
        if require_c_musl:
            record(
                "musl/c/balanced-vm",
                lambda: (_ for _ in ()).throw(
                    RuntimeError("musl-gcc not found (install musl-tools or pass --musl-gcc)")
                ),
            )
    else:
        def run_c_musl():
            cdir = output / "c-balanced-vm"
            cdir.mkdir(parents=True, exist_ok=True)
            musl_inc, res_inc = detect_musl_c_dirs(resolved_musl_gcc, clang, env, target=target)
            obj = cdir / "oracle.o"
            exe = cdir / "oracle"
            proc = run_cmd(
                [
                    lyra,
                    "cc",
                    "--preset",
                    "balanced-vm",
                    "--seed",
                    str(seed),
                    "--",
                    clang,
                    f"--target={target}",
                    "-nostdinc",
                    "-isystem",
                    musl_inc,
                    "-isystem",
                    res_inc,
                    "-O2",
                    "-Werror",
                    "-c",
                    ROOT / "tests" / "clang_toolchain.c",
                    "-o",
                    obj,
                ],
                cwd=cdir,
                env=env,
                timeout=120,
            )
            cov = parse_coverage_rows(proc.stdout + "\n" + proc.stderr)
            total_xf = sum(int(r.get("transformed", 0)) for r in cov)
            if total_xf == 0:
                raise RuntimeError(f"musl/c: expected transformed > 0, got {cov}")
            run_cmd([resolved_musl_gcc, "-static", obj, "-o", exe], cwd=cdir, env=env, timeout=60)
            elf_info = inspect_static_elf(llvm_readobj, exe, env, target=target)
            ok = run_cmd([exe, "9", "-2", "17"], cwd=cdir, env=env, timeout=30)
            if ok.stdout != "-2,9,17\n" or ok.stderr:
                raise RuntimeError(f"musl C oracle wrong output: {ok.stdout!r} {ok.stderr!r}")
            bad = run_cmd(
                [exe, "9x", "-2", "17"],
                cwd=cdir,
                env=env,
                timeout=30,
                expected_codes=(2,),
            )
            if bad.stdout or bad.stderr:
                raise RuntimeError("musl C invalid-input oracle produced unexpected output")
            return {
                "elf": elf_info,
                "size_bytes": exe.stat().st_size,
                "coverage_transformed_total": total_xf,
            }

        record("musl/c/balanced-vm", run_c_musl)

    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lyra", type=Path, required=True)
    parser.add_argument("--llvm-bin", type=Path, default=None)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--target",
        choices=tuple(TARGET_SPECS.keys()),
        default=None,
        help="Static Linux musl target triple (defaults to host-matched musl triple).",
    )
    parser.add_argument(
        "--profiles",
        nargs="+",
        choices=tuple(PROFILES.keys()),
        default=list(PROFILES.keys()),
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--musl-gcc", type=Path, default=None)
    parser.add_argument("--require-c-musl", action="store_true")
    args = parser.parse_args()

    out = args.output.resolve()
    if not args.output.is_absolute() or out.exists():
        parser.error("--output must be a new absolute directory")
    out.mkdir(parents=True)

    llvm_bin = args.llvm_bin
    if llvm_bin is None:
        env_bin = os.environ.get("LYRA_LLVM_BIN")
        if env_bin:
            llvm_bin = Path(env_bin)
        elif os.environ.get("LLVM_SYS_231_PREFIX"):
            llvm_bin = Path(os.environ["LLVM_SYS_231_PREFIX"]) / "bin"
        else:
            parser.error("provide --llvm-bin or set LYRA_LLVM_BIN / LLVM_SYS_231_PREFIX")

    target = args.target or default_host_musl_target()
    report = run_suite(
        args.lyra.resolve(),
        llvm_bin.resolve(),
        out,
        args.profiles,
        args.seed,
        args.musl_gcc.resolve() if args.musl_gcc else None,
        args.require_c_musl,
        target=target,
    )
    (out / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    failed = sum(1 for r in report["results"] if r["status"] != "passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
