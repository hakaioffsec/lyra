#!/usr/bin/env python3
# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Download, verify, and safely extract pinned LLVM-MinGW 23.1.6 UCRT/MSVCRT SDKs."""

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import sys
import tempfile
import urllib.request
import zipfile

RELEASE = "20261117"
LLVM_VERSION = "23.1.6"
MARKER = ".lyra-mingw-ready.json"
COMMON_REQUIRED_FILES = (
    "bin/clang.exe",
    "bin/ld.lld.exe",
    "bin/mingw32-common.cfg",
    "include/windows.h",
    "include/c++/v1/__config",
    "lib/clang/23/include/stddef.h",
)
REQUIRED_FILES = COMMON_REQUIRED_FILES + ("x86_64-w64-mingw32/lib/libc++.a",)


def required_files_for_arch(arch: str) -> tuple[str, ...]:
    if arch == "x86_64":
        return COMMON_REQUIRED_FILES + ("x86_64-w64-mingw32/lib/libc++.a",)
    if arch == "aarch64":
        return COMMON_REQUIRED_FILES + ("aarch64-w64-mingw32/lib/libc++.a",)
    raise ValueError(f"Unsupported MinGW architecture: {arch!r}")


PROVIDERS = {
    "ucrt": {
        "target": "x86_64-pc-windows-gnullvm",
        "env_var": "LYRA_MINGW_UCRT_PREFIX",
        "filename": f"llvm-mingw-{RELEASE}-ucrt-x86_64.zip",
        "url": f"https://github.com/mstorsjo/llvm-mingw/releases/download/{RELEASE}/llvm-mingw-{RELEASE}-ucrt-x86_64.zip",
        "sha256": "4d002e330a0f703625aa5ccbc37e96f8f824413e163bfc7336774aabd2c3a412",
    },
    "msvcrt": {
        "target": "x86_64-pc-windows-gnu",
        "env_var": "LYRA_MINGW_MSVCRT_PREFIX",
        "filename": f"llvm-mingw-{RELEASE}-msvcrt-x86_64.zip",
        "url": f"https://github.com/mstorsjo/llvm-mingw/releases/download/{RELEASE}/llvm-mingw-{RELEASE}-msvcrt-x86_64.zip",
        "sha256": "17db10bd2c0bcbf55e5e4382475190165d0fc90dfe52ca165a51f1dfb1ca19c8",
    },
}

PROVIDERS_BY_ARCH = {
    "x86_64": PROVIDERS,
    "aarch64": {
        "ucrt": {
            "target": "aarch64-pc-windows-gnullvm",
            "env_var": "LYRA_MINGW_UCRT_PREFIX",
            "filename": f"llvm-mingw-{RELEASE}-ucrt-aarch64.zip",
            "url": f"https://github.com/mstorsjo/llvm-mingw/releases/download/{RELEASE}/llvm-mingw-{RELEASE}-ucrt-aarch64.zip",
            "sha256": "c7f56de1d7aca15196c19083a799205390397b8b87a825aec3485e1e4f3c2cdd",
        },
    },
}


def sha256_file(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_sha256(path: Path, expected: str, label: str) -> None:
    actual = sha256_file(path)
    if actual.lower() != expected.lower():
        raise RuntimeError(
            f"SHA-256 mismatch for {label} ({path.name}): expected {expected}, got {actual}"
        )


def validate_zip_members(archive: zipfile.ZipFile) -> str | None:
    """Reject traversal, absolute paths, drive prefixes, and symlinks.

    Returns the shared single top-level directory name if every non-empty
    member lives under one directory, else None.
    """
    top_dirs: set[str] = set()
    for info in archive.infolist():
        name = info.filename.replace("\\", "/")
        if not name or name.startswith("/") or name.startswith("\\"):
            raise RuntimeError(f"Unsafe zip member path (absolute/empty): {info.filename!r}")
        if ":" in name.split("/", 1)[0]:
            raise RuntimeError(f"Unsafe zip member path (drive prefix): {info.filename!r}")
        parts = PurePosixPath(name).parts
        if any(part in ("", ".", "..") for part in parts):
            raise RuntimeError(f"Unsafe zip member path (traversal): {info.filename!r}")
        mode = info.external_attr >> 16
        if stat.S_ISLNK(mode):
            raise RuntimeError(f"Unsupported symlink entry in zip archive: {info.filename!r}")
        if parts:
            top_dirs.add(parts[0])
    return next(iter(top_dirs)) if len(top_dirs) == 1 else None


def safe_extract_zip(archive_path: Path, dest_dir: Path) -> None:
    """Extract archive_path safely into dest_dir, stripping a single root directory."""
    if dest_dir.exists():
        raise RuntimeError(f"Staging directory already exists: {dest_dir}")
    dest_dir.mkdir(parents=True, exist_ok=False)
    resolved_root = dest_dir.resolve()

    with zipfile.ZipFile(archive_path, "r") as zf:
        strip_prefix = validate_zip_members(zf)
        for info in zf.infolist():
            rel = PurePosixPath(info.filename.replace("\\", "/"))
            parts = rel.parts
            if strip_prefix is not None and parts and parts[0] == strip_prefix:
                parts = parts[1:]
            if not parts:
                continue
            target = (resolved_root / Path(*parts)).resolve()
            if not target.is_relative_to(resolved_root):
                raise RuntimeError(f"Zip extraction escaped destination: {info.filename!r}")
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src, target.open("wb") as dst:
                    shutil.copyfileobj(src, dst)


def prefix_is_ready(prefix: Path, crt: str, expected_sha256: str, arch: str = "x86_64") -> bool:
    marker_path = prefix / MARKER
    if not marker_path.is_file():
        return False
    try:
        receipt = json.loads(marker_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    if (
        receipt.get("schema_version") != 1
        or receipt.get("release") != RELEASE
        or receipt.get("llvm_version") != LLVM_VERSION
        or receipt.get("crt") != crt
        or receipt.get("arch", "x86_64") != arch
        or receipt.get("sha256", "").lower() != expected_sha256.lower()
    ):
        return False
    return all((prefix / rel).is_file() for rel in required_files_for_arch(arch))


def download_verified(url: str, dest: Path, expected_sha256: str, label: str) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_file():
        if sha256_file(dest).lower() == expected_sha256.lower():
            print(f"Using verified cached {label}: {dest}", flush=True)
            return dest
        dest.unlink()
    tmp_path = dest.with_suffix(dest.suffix + ".download")
    if tmp_path.exists():
        tmp_path.unlink()
    print(f"Downloading {label} from {url}", flush=True)
    req = urllib.request.Request(url, headers={"User-Agent": "lyra-ci-setup/1.0"})
    with urllib.request.urlopen(req, timeout=600) as resp, tmp_path.open("wb") as out:
        shutil.copyfileobj(resp, out)
    verify_sha256(tmp_path, expected_sha256, label)
    tmp_path.replace(dest)
    return dest


def install_provider(
    crt: str,
    root: Path,
    cache_dir: Path,
    explicit_archive: Path | None = None,
    expected_sha256: str | None = None,
    verify_files: bool = True,
    arch: str = "x86_64",
) -> Path:
    if arch not in PROVIDERS_BY_ARCH:
        raise ValueError(f"Unsupported MinGW architecture: {arch!r}")
    arch_providers = PROVIDERS_BY_ARCH[arch]
    if crt not in arch_providers:
        raise ValueError(f"Unsupported CRT provider {crt!r} for architecture {arch!r}")
    spec = arch_providers[crt]
    digest = expected_sha256 or spec["sha256"]
    prefix = (root / f"llvm-mingw-{RELEASE}-{crt}-{arch}").resolve()
    required = required_files_for_arch(arch)

    if verify_files and prefix_is_ready(prefix, crt, digest, arch=arch):
        print(f"Reusing verified LLVM-MinGW ({crt}/{arch}) prefix: {prefix}", flush=True)
        return prefix

    if explicit_archive is not None:
        archive = explicit_archive.resolve()
        if not archive.is_file():
            raise RuntimeError(f"Archive not found: {archive}")
        verify_sha256(archive, digest, f"llvm-mingw-{crt}-{arch}")
    else:
        archive = download_verified(
            spec["url"], cache_dir / spec["filename"], digest, f"llvm-mingw-{crt}-{arch}"
        )

    root.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f"mingw-{crt}-{arch}-stage-", dir=root))
    shutil.rmtree(staging)
    try:
        safe_extract_zip(archive, staging)
        if verify_files:
            missing = [rel for rel in required if not (staging / rel).is_file()]
            if missing:
                raise RuntimeError(
                    f"Extracted LLVM-MinGW ({crt}/{arch}) prefix is missing required files: {missing}"
                )
        receipt = {
            "schema_version": 1,
            "release": RELEASE,
            "llvm_version": LLVM_VERSION,
            "crt": crt,
            "arch": arch,
            "target": spec["target"],
            "sha256": digest.lower(),
        }
        (staging / MARKER).write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        if prefix.exists():
            shutil.rmtree(prefix)
        staging.rename(prefix)
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    print(f"Installed verified LLVM-MinGW ({crt}/{arch}) prefix: {prefix}", flush=True)
    return prefix


def export_github_env(env_var: str, prefix: Path) -> None:
    value = str(prefix)
    if "\n" in value or "\r" in value:
        raise RuntimeError(f"Unexpected multiline path for {env_var}")
    gh_env = os.environ.get("GITHUB_ENV")
    if not gh_env:
        raise RuntimeError("--github-env requested but GITHUB_ENV is unset")
    with Path(gh_env).open("a", encoding="utf-8") as stream:
        stream.write(f"{env_var}={value}\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=("x86_64", "aarch64"), default="x86_64")
    parser.add_argument("--crt", choices=("ucrt", "msvcrt", "both"), default="both")
    parser.add_argument("--root", type=Path, required=True, help="Installation root directory")
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=None,
        help="Archive cache directory (defaults to <root>/downloads)",
    )
    parser.add_argument(
        "--archive",
        type=Path,
        default=None,
        help="Optional local verified archive path (single --crt only)",
    )
    parser.add_argument(
        "--github-env",
        action="store_true",
        help="Export LYRA_MINGW_{UCRT,MSVCRT}_PREFIX to GITHUB_ENV",
    )
    args = parser.parse_args()

    if args.arch == "aarch64":
        if args.crt == "msvcrt":
            parser.error("Windows ARM64 LLVM-MinGW only provides UCRT (not MSVCRT)")
        crts = ("ucrt",)
    else:
        crts = ("ucrt", "msvcrt") if args.crt == "both" else (args.crt,)
    if args.archive is not None and len(crts) != 1:
        parser.error("--archive requires a single --crt (ucrt or msvcrt)")

    root = args.root.resolve()
    cache_dir = (args.cache_dir or (root / "downloads")).resolve()
    for crt in crts:
        prefix = install_provider(
            crt, root, cache_dir, explicit_archive=args.archive, arch=args.arch
        )
        if args.github_env:
            export_github_env(PROVIDERS_BY_ARCH[args.arch][crt]["env_var"], prefix)
    return 0


if __name__ == "__main__":
    sys.exit(main())
