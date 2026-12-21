#!/usr/bin/env python3
# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Package verified native Lyra release archives, checksums, and release notes."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tarfile
import tomllib
import urllib.error
import urllib.request
import zipfile


ROOT = Path(__file__).resolve().parent.parent
BINARIES = ("lyra", "lyra_linker", "lyra_wrapper")
SUPPORT_FILES = (
    "README.md",
    "CHANGELOG.md",
    "LICENSE",
    "LICENSE-EXCEPTION.md",
    "include/lyra.h",
    "scripts/build_llvm.py",
    "scripts/clang_sdk.py",
    "scripts/clang_driver_regress.py",
    "scripts/windows_llvm_sdk.py",
    "patches/llvm23-static-alloca-unmerge.patch",
    "patches/clang23-dry-run-database.patch",
    "tests/llvm23_static_alloca.ir",
    "tests/llvm23_nonstatic_control.ir",
)
TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.]+)?$")
ALLOWED_TARGETS = {
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "aarch64-apple-darwin",
    "x86_64-pc-windows-msvc",
    "aarch64-pc-windows-msvc",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def read_cargo_metadata(root: Path = ROOT) -> dict:
    cargo = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    toolchain = tomllib.loads((root / "rust-toolchain.toml").read_text(encoding="utf-8"))
    sys.path.insert(0, str(root / "scripts"))
    import build_llvm  # noqa: E402

    return {
        "package_name": cargo["package"]["name"],
        "version": cargo["package"]["version"],
        "rust_toolchain": toolchain["toolchain"]["channel"],
        "llvm_version": build_llvm.VERSION,
    }


def read_macros_metadata(root: Path = ROOT) -> dict:
    cargo = tomllib.loads(
        (root / "crates" / "lyra-macros" / "Cargo.toml").read_text(encoding="utf-8")
    )
    pkg = cargo["package"]
    return {
        "package_name": pkg["name"],
        "version": pkg["version"],
        "license": pkg.get("license", ""),
    }


def validate_version_parity(root: Path = ROOT) -> tuple[dict, dict]:
    root_meta = read_cargo_metadata(root)
    macros_meta = read_macros_metadata(root)
    if root_meta["version"] != macros_meta["version"]:
        raise ValueError(
            f"Version mismatch between {root_meta['package_name']} ({root_meta['version']}) "
            f"and {macros_meta['package_name']} ({macros_meta['version']})"
        )
    return root_meta, macros_meta


def is_crate_version_published(
    crate_name: str,
    version: str,
    *,
    opener=urllib.request.urlopen,
    timeout: int = 30,
) -> bool:
    """Return True if crates.io already hosts `crate_name` at `version`."""
    url = f"https://crates.io/api/v1/crates/{crate_name}/{version}"
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"lyra-release-publisher/{version} (https://github.com/hakaioffsec/lyra)",
            "Accept": "application/json",
        },
    )
    try:
        with opener(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            if status == 200:
                payload = json.loads(resp.read().decode("utf-8"))
                return payload.get("version", {}).get("num") == version
            return False
    except urllib.error.HTTPError as exc:
        code = exc.code
        exc.close()
        if code == 404:
            return False
        raise


def validate_tag(tag: str, version: str, *, allow_mismatch: bool = False) -> None:
    if not TAG_RE.fullmatch(tag):
        raise ValueError(f"Release tag must look like vX.Y.Z (got {tag!r})")
    expected = f"v{version}"
    if not allow_mismatch and tag != expected:
        raise ValueError(
            f"Release tag {tag!r} does not match Cargo.toml version {version!r} "
            f"(expected {expected!r})"
        )


def archive_name(tag: str, target: str) -> str:
    ext = ".zip" if "windows" in target else ".tar.gz"
    return f"lyra-{tag}-{target}{ext}"


def package_release(
    *,
    tag: str,
    target: str,
    bin_dir: Path,
    output_dir: Path,
    root: Path = ROOT,
    git_sha: str = "",
    allow_version_mismatch: bool = False,
) -> Path:
    if target not in ALLOWED_TARGETS:
        raise ValueError(f"Unsupported release target {target!r}; expected one of {sorted(ALLOWED_TARGETS)}")
    meta = read_cargo_metadata(root)
    validate_tag(tag, meta["version"], allow_mismatch=allow_version_mismatch)

    exe = ".exe" if "windows" in target else ""
    bin_entries: list[tuple[str, Path]] = []
    manifest_bins: list[dict] = []
    for name in BINARIES:
        fname = name + exe
        src = bin_dir / fname
        if not src.is_file() or src.is_symlink():
            raise FileNotFoundError(f"Missing or invalid release binary: {src}")
        size = src.stat().st_size
        if size == 0:
            raise ValueError(f"Release binary is empty: {src}")
        bin_entries.append((f"bin/{fname}", src))
        manifest_bins.append({
            "name": fname,
            "size": size,
            "sha256": sha256_file(src),
        })

    support_entries: list[tuple[str, Path]] = []
    for rel in SUPPORT_FILES:
        src = root / rel
        if not src.is_file():
            raise FileNotFoundError(f"Missing required release support file: {src}")
        support_entries.append((rel, src))

    manifest = {
        "schema_version": 1,
        "tag": tag,
        "package_name": meta["package_name"],
        "version": meta["version"],
        "target": target,
        "git_sha": git_sha,
        "rust_toolchain": meta["rust_toolchain"],
        "llvm_version": meta["llvm_version"],
        "binaries": manifest_bins,
    }
    manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")

    output_dir.mkdir(parents=True, exist_ok=True)
    stem = f"lyra-{tag}-{target}"
    out_path = output_dir / archive_name(tag, target)

    if out_path.name.endswith(".zip"):
        with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
            for arc_rel, src in bin_entries:
                zi = zipfile.ZipInfo(f"{stem}/{arc_rel}", date_time=(2026, 1, 1, 0, 0, 0))
                zi.compress_type = zipfile.ZIP_DEFLATED
                zi.external_attr = (stat.S_IFREG | 0o755) << 16
                zf.writestr(zi, src.read_bytes())
            for arc_rel, src in support_entries:
                zi = zipfile.ZipInfo(f"{stem}/{arc_rel}", date_time=(2026, 1, 1, 0, 0, 0))
                zi.compress_type = zipfile.ZIP_DEFLATED
                mode = 0o755 if arc_rel.endswith(".py") else 0o644
                zi.external_attr = (stat.S_IFREG | mode) << 16
                zf.writestr(zi, src.read_bytes())
            zi = zipfile.ZipInfo(f"{stem}/MANIFEST.json", date_time=(2026, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = (stat.S_IFREG | 0o644) << 16
            zf.writestr(zi, manifest_bytes)
    else:
        with tarfile.open(out_path, "w:gz", compresslevel=9, format=tarfile.GNU_FORMAT) as tf:
            def _add_bytes(arcname: str, data: bytes, mode: int) -> None:
                info = tarfile.TarInfo(name=arcname)
                info.size = len(data)
                info.mode = mode
                info.mtime = 1767225600
                info.uid = 0
                info.gid = 0
                info.uname = "root"
                info.gname = "root"
                import io
                tf.addfile(info, io.BytesIO(data))

            for arc_rel, src in bin_entries:
                _add_bytes(f"{stem}/{arc_rel}", src.read_bytes(), 0o755)
            for arc_rel, src in support_entries:
                mode = 0o755 if arc_rel.endswith(".py") else 0o644
                _add_bytes(f"{stem}/{arc_rel}", src.read_bytes(), mode)
            _add_bytes(f"{stem}/MANIFEST.json", manifest_bytes, 0o644)

    digest = sha256_file(out_path)
    (output_dir / f"{out_path.name}.sha256").write_text(
        f"{digest}  {out_path.name}\n", encoding="utf-8"
    )
    return out_path


def write_checksums(input_dir: Path, output_path: Path) -> list[str]:
    archives = sorted(
        p for p in input_dir.rglob("*")
        if p.is_file() and (p.name.endswith(".tar.gz") or p.name.endswith(".zip"))
    )
    if not archives:
        raise FileNotFoundError(f"No release archives found under {input_dir}")
    lines = [f"{sha256_file(p)}  {p.name}" for p in archives]
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return lines


def extract_release_notes(tag: str, changelog_path: Path) -> str:
    text = changelog_path.read_text(encoding="utf-8")
    version = tag.removeprefix("v")
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for line in text.splitlines():
        if line.startswith("## "):
            current = line[3:].strip()
            sections[current] = []
        elif current is not None:
            sections[current].append(line)

    body_lines = None
    for candidate in (tag, version, f"[{tag}]", f"[{version}]", "Unreleased"):
        for heading, lines in sections.items():
            if heading == candidate or heading.startswith(candidate + " "):
                body_lines = lines
                break
        if body_lines is not None:
            break

    body = "\n".join(body_lines).strip() if body_lines else ""
    footer = (
        "\n\n### Installation & SDK requirement\n"
        "- Each platform archive contains `bin/lyra`, `bin/lyra_linker`, and `bin/lyra_wrapper` "
        "built together, plus `scripts/build_llvm.py`, `patches/`, and `tests/llvm23_*`.\n"
        "- Runtime execution requires `LYRA_LLVM_BIN` pointing to a prepared LLVM 23.1.6 SDK "
        "(see `README.md`).\n"
        "- Verify downloads against `SHA256SUMS.txt`.\n"
    )
    return (body + footer).lstrip()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_pkg = sub.add_parser("package", help="Build a single-platform release archive")
    p_pkg.add_argument("--tag", required=True)
    p_pkg.add_argument("--target", required=True)
    p_pkg.add_argument("--bin-dir", type=Path, required=True)
    p_pkg.add_argument("--output-dir", type=Path, required=True)
    p_pkg.add_argument("--git-sha", default="")
    p_pkg.add_argument("--allow-version-mismatch", action="store_true")

    p_sum = sub.add_parser("checksums", help="Write combined SHA256SUMS.txt for archives")
    p_sum.add_argument("--input-dir", type=Path, required=True)
    p_sum.add_argument("--output", type=Path, required=True)

    p_notes = sub.add_parser("notes", help="Extract release notes from CHANGELOG.md")
    p_notes.add_argument("--tag", required=True)
    p_notes.add_argument("--changelog", type=Path, default=ROOT / "CHANGELOG.md")
    p_notes.add_argument("--output", type=Path)

    args = parser.parse_args()
    if args.cmd == "package":
        archive = package_release(
            tag=args.tag,
            target=args.target,
            bin_dir=args.bin_dir.resolve(),
            output_dir=args.output_dir.resolve(),
            git_sha=args.git_sha,
            allow_version_mismatch=args.allow_version_mismatch,
        )
        print(f"Packaged: {archive}")
        return 0
    if args.cmd == "checksums":
        lines = write_checksums(args.input_dir.resolve(), args.output.resolve())
        for line in lines:
            print(line)
        return 0
    if args.cmd == "notes":
        notes = extract_release_notes(args.tag, args.changelog.resolve())
        if args.output:
            args.output.write_text(notes, encoding="utf-8")
        else:
            sys.stdout.write(notes)
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
