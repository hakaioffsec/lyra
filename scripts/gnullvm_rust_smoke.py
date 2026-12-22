#!/usr/bin/env python3
# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Native Windows x86_64-pc-windows-gnullvm (UCRT) Rust executable & cdylib smoke qualification."""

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
TARGET = "x86_64-pc-windows-gnullvm"
TARGETS = {
    "x86_64-pc-windows-gnullvm": {
        "format": "COFF-x86-64",
        "machine": "IMAGE_FILE_MACHINE_AMD64",
        "host_machines": ("amd64", "x86_64"),
        "linker": "x86_64-w64-mingw32-clang.exe",
    },
    "aarch64-pc-windows-gnullvm": {
        "format": "COFF-ARM64",
        "machine": "IMAGE_FILE_MACHINE_ARM64",
        "host_machines": ("arm64", "aarch64"),
        "linker": "aarch64-w64-mingw32-clang.exe",
    },
}

PROFILES: dict[str, list[str]] = {
    "no-passes": [],
    "preset-balanced": ["--preset", "balanced"],
    "preset-balanced-vm": ["--preset", "balanced-vm"],
    "preset-vm-hardened": ["--preset", "vm-hardened"],
}


def verify_gnullvm_ucrt_pe_readobj(
    text: str, *, expect_dll: bool = False, target: str = TARGET
) -> dict:
    """Validate llvm-readobj output proves a matching x86-64 or ARM64 PE importing Windows UCRT."""
    spec = TARGETS.get(target)
    if spec is None:
        raise ValueError(f"Unsupported gnullvm target: {target!r}")
    expected_format = spec["format"]
    expected_machine = spec["machine"]
    if not re.search(rf"Format:\s+{re.escape(expected_format)}\b", text):
        raise RuntimeError(f"PE output is not {expected_format}")
    if not re.search(rf"Machine:\s+{re.escape(expected_machine)}\b", text):
        raise RuntimeError(f"PE output is not {expected_machine}")
    is_dll = bool(re.search(r"IMAGE_FILE_DLL\b", text))
    if expect_dll and not is_dll:
        raise RuntimeError("Expected IMAGE_FILE_DLL characteristic on cdylib PE output")
    imports = sorted(set(re.findall(r"^\s*Name:\s+([^\s]+)$", text, re.MULTILINE)))
    lower = [dll.lower() for dll in imports]
    if not any(d == "kernel32.dll" for d in lower):
        raise RuntimeError(f"PE output does not import KERNEL32.dll: {imports}")
    has_ucrt = any(
        d == "ucrtbase.dll" or d.startswith("api-ms-win-crt-") for d in lower
    )
    if not has_ucrt:
        raise RuntimeError(f"PE output does not import Windows UCRT: {imports}")
    forbidden = [d for d in lower if d == "msvcrt.dll" or d.startswith("vcruntime")]
    if forbidden:
        raise RuntimeError(
            f"{target} binary unexpectedly imports MSVCRT/VCRUNTIME: {forbidden}"
        )
    return {
        "format": expected_format,
        "machine": expected_machine,
        "is_dll": is_dll,
        "imports": imports,
    }


DLL_GREETING_CANARY = b"lyra-dll: secret message that must be decrypted at DLL_PROCESS_ATTACH time"


def probe_gnullvm_cdylib(dll_path: Path, *, cwd: Path, env: dict[str, str]) -> dict:
    """Load and exercise tests/test_dll_project exports in an isolated subprocess."""
    probe_code = (
        "import ctypes, json, sys\n"
        "dll = ctypes.CDLL(sys.argv[1])\n"
        "dll.add.argtypes = [ctypes.c_int32, ctypes.c_int32]\n"
        "dll.add.restype = ctypes.c_int32\n"
        "dll.magic.restype = ctypes.c_uint32\n"
        "dll.greeting.restype = ctypes.c_char_p\n"
        "dll.greeting_len.restype = ctypes.c_size_t\n"
        "dll.global_store.argtypes = [ctypes.c_uint64]\n"
        "dll.global_load.restype = ctypes.c_uint64\n"
        "dll.float_add_f64.argtypes = [ctypes.c_double, ctypes.c_double]\n"
        "dll.float_add_f64.restype = ctypes.c_double\n"
        "dll.global_store(0x1122334455667788)\n"
        "res = {\n"
        "  'add_mid': dll.add(40, 2),\n"
        "  'add_hi': dll.add(90, 50),\n"
        "  'add_lo': dll.add(-90, -50),\n"
        "  'magic': dll.magic(),\n"
        "  'greeting': dll.greeting().decode('utf-8'),\n"
        "  'greeting_len': dll.greeting_len(),\n"
        "  'global': dll.global_load(),\n"
        "  'fadd': dll.float_add_f64(1.25, 2.5),\n"
        "}\n"
        "print(json.dumps(res))\n"
    )
    proc = run_cmd([sys.executable, "-c", probe_code, str(dll_path)], cwd=cwd, env=env, timeout=60)
    data = json.loads(proc.stdout.strip())
    if (
        data["add_mid"] != 42
        or data["add_hi"] != 40
        or data["add_lo"] != -40
        or data["magic"] != 0xDEADBEEF
        or data["greeting"] != DLL_GREETING_CANARY.decode("ascii")
        or data["greeting_len"] != 75
        or data["global"] != 0x1122334455667788
        or data["fadd"] != 3.75
    ):
        raise RuntimeError(f"gnullvm cdylib oracle mismatch: {data}")
    return data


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
) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        [str(c) for c in cmd],
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={proc.returncode}): {' '.join(str(c) for c in cmd)}\n"
            f"--- stdout ---\n{proc.stdout}\n--- stderr ---\n{proc.stderr}"
        )
    return proc


def run_suite(
    lyra: Path,
    llvm_bin: Path,
    mingw_prefix: Path,
    output: Path,
    profiles: list[str],
    seed: int,
    target: str = TARGET,
) -> dict:
    spec = TARGETS.get(target)
    if spec is None:
        raise RuntimeError(f"Unsupported gnullvm target: {target!r}")
    if platform.system() != "Windows" or platform.machine().lower() not in spec["host_machines"]:
        raise RuntimeError(
            f"gnullvm_rust_smoke.py ({target}) requires native Windows {spec['host_machines']} execution "
            f"(got {platform.system()} {platform.machine()})"
        )
    llvm_readobj = llvm_bin / "llvm-readobj.exe"
    mingw_bin = mingw_prefix / "bin"
    mingw_linker = mingw_bin / spec["linker"]
    if not mingw_linker.is_file():
        mingw_linker = mingw_bin / "clang.exe"
    for tool in (lyra, llvm_readobj, mingw_linker):
        if not tool.is_file():
            raise RuntimeError(f"Required executable not found: {tool}")

    # Isolate child Rust build from MSVC host RUSTFLAGS/CARGO_ENCODED_RUSTFLAGS.
    env = os.environ.copy()
    env.pop("RUSTFLAGS", None)
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    env["LYRA_LLVM_BIN"] = str(llvm_bin)
    env["LYRA_REAL_LINKER"] = str(mingw_linker)
    env["LYRA_COVERAGE"] = "1"
    env["PATH"] = f"{mingw_bin}{os.pathsep}{env.get('PATH', '')}"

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

    def check_rust_target():
        sysroot = Path(run_cmd(["rustc", "--print", "sysroot"], env=env, timeout=30).stdout.strip())
        target_lib = sysroot / "lib" / "rustlib" / target / "lib"
        if not target_lib.is_dir():
            raise RuntimeError(
                f"Rust std for {target} not installed at {target_lib}; run "
                f"`rustup target add {target}`"
            )
        return {"sysroot": str(sysroot), "target_lib": str(target_lib), "linker": str(mingw_linker)}

    if not record("gnullvm-rust/preflight", check_rust_target):
        return report

    project_src = ROOT / "tests" / "test_project"
    baseline_stdout: str | None = None
    for profile_name in profiles:
        flags = PROFILES[profile_name]

        def run_profile(pname=profile_name, pflags=flags):
            nonlocal baseline_stdout
            pdir = output / f"rust-{pname}"
            proj = pdir / "project"
            shutil.copytree(
                project_src, proj, ignore=shutil.ignore_patterns("target", ".git")
            )
            artifact = pdir / f"test_project-{pname}.exe"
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
            ro = run_cmd(
                [llvm_readobj, "--file-headers", "--coff-imports", artifact],
                env=env,
                timeout=30,
            )
            pe_info = verify_gnullvm_ucrt_pe_readobj(ro.stdout, target=target)
            cov = parse_coverage_rows((proc.stdout or "") + "\n" + (proc.stderr or ""))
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
                "pe": pe_info,
                "size_bytes": artifact.stat().st_size,
                "coverage_transformed_total": total_xf,
            }

        record(f"gnullvm-rust/{profile_name}", run_profile)

    dll_src = ROOT / "tests" / "test_dll_project"
    for profile_name in profiles:
        flags = PROFILES[profile_name]

        def run_cdylib_profile(pname=profile_name, pflags=flags):
            pdir = output / f"rust-cdylib-{pname}"
            proj = pdir / "project"
            shutil.copytree(
                dll_src, proj, ignore=shutil.ignore_patterns("target", ".git")
            )
            artifact = pdir / f"test_dll_project-{pname}.dll"
            cmd: list[str | Path] = [
                lyra,
                "--project",
                proj,
                "--crate-type",
                "cdylib",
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
                raise RuntimeError(f"Expected cdylib output missing: {artifact}")
            ro = run_cmd(
                [llvm_readobj, "--file-headers", "--coff-imports", artifact],
                env=env,
                timeout=30,
            )
            pe_info = verify_gnullvm_ucrt_pe_readobj(ro.stdout, expect_dll=True, target=target)
            cov = parse_coverage_rows((proc.stdout or "") + "\n" + (proc.stderr or ""))
            total_xf = sum(int(r.get("transformed", 0)) for r in cov)
            if pname != "no-passes" and total_xf == 0:
                raise RuntimeError(f"cdylib/{pname}: expected transformed > 0: {cov}")
            if pname != "no-passes" and DLL_GREETING_CANARY in artifact.read_bytes():
                raise RuntimeError(f"cdylib/{pname}: greeting canary remained plaintext in DLL bytes")
            oracle = probe_gnullvm_cdylib(artifact, cwd=pdir, env=env)
            shutil.rmtree(proj / "target", ignore_errors=True)
            return {
                "pe": pe_info,
                "size_bytes": artifact.stat().st_size,
                "coverage_transformed_total": total_xf,
                "oracle": oracle,
            }

        record(f"gnullvm-rust-cdylib/{profile_name}", run_cdylib_profile)

    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lyra", type=Path, required=True)
    parser.add_argument("--llvm-bin", type=Path, default=None)
    parser.add_argument("--mingw-prefix", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--profiles",
        nargs="+",
        choices=tuple(PROFILES.keys()),
        default=list(PROFILES.keys()),
    )
    parser.add_argument(
        "--target",
        choices=tuple(TARGETS.keys()),
        default=TARGET,
        help="Windows gnullvm Rust target triple to qualify",
    )
    parser.add_argument("--seed", type=int, default=42)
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

    report = run_suite(
        args.lyra.resolve(),
        llvm_bin.resolve(),
        args.mingw_prefix.resolve(),
        out,
        args.profiles,
        args.seed,
        target=args.target,
    )
    (out / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    failed = sum(1 for r in report["results"] if r["status"] != "passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
