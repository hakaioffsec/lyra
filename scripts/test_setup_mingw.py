# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit tests for pinned LLVM-MinGW 23.1.6 archive verification and extraction."""

import hashlib
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import setup_mingw as sm


def make_zip(path: Path, entries: list[tuple[str, bytes, int | None]]) -> str:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data, mode in entries:
            info = zipfile.ZipInfo(name)
            if mode is not None:
                info.external_attr = (mode & 0xFFFF) << 16
            zf.writestr(info, data)
    return hashlib.sha256(path.read_bytes()).hexdigest()


class SetupMingwTests(unittest.TestCase):
    def test_valid_install_marker_reuse_and_github_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            archive = tmp_path / "mock-ucrt.zip"
            entries = [
                (f"llvm-mingw-{sm.RELEASE}-ucrt-x86_64/{rel}", b"stub", None)
                for rel in sm.REQUIRED_FILES
            ]
            digest = make_zip(archive, entries)

            root = tmp_path / "install"
            prefix = sm.install_provider(
                "ucrt",
                root,
                tmp_path / "cache",
                explicit_archive=archive,
                expected_sha256=digest,
            )
            self.assertTrue((prefix / sm.MARKER).is_file())
            for rel in sm.REQUIRED_FILES:
                self.assertTrue((prefix / rel).is_file(), rel)

            # Reuse verified prefix even when the archive is removed.
            archive.unlink()
            reused = sm.install_provider(
                "ucrt",
                root,
                tmp_path / "cache",
                explicit_archive=archive,
                expected_sha256=digest,
            )
            self.assertEqual(reused, prefix)

            gh_env = tmp_path / "github_env.txt"
            old = os.environ.get("GITHUB_ENV")
            os.environ["GITHUB_ENV"] = str(gh_env)
            try:
                sm.export_github_env(sm.PROVIDERS["ucrt"]["env_var"], prefix)
            finally:
                if old is None:
                    os.environ.pop("GITHUB_ENV", None)
                else:
                    os.environ["GITHUB_ENV"] = old
            self.assertIn(f"LYRA_MINGW_UCRT_PREFIX={prefix}\n", gh_env.read_text(encoding="utf-8"))

    def test_rejects_sha256_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            archive = tmp_path / "bad.zip"
            make_zip(archive, [("root/bin/clang.exe", b"x", None)])
            with self.assertRaisesRegex(RuntimeError, "SHA-256 mismatch"):
                sm.install_provider(
                    "msvcrt",
                    tmp_path / "install",
                    tmp_path / "cache",
                    explicit_archive=archive,
                    expected_sha256="0" * 64,
                )

    def test_rejects_unsafe_zip_paths_and_symlinks(self):
        cases = [
            ("../escape.txt", b"bad", None, "traversal"),
            ("root/../../escape.txt", b"bad", None, "traversal"),
            ("/abs/evil.txt", b"bad", None, "absolute"),
            ("C:evil.txt", b"bad", None, "drive"),
            ("root/link", b"target", stat.S_IFLNK | 0o777, "symlink"),
        ]
        for member, data, mode, expected in cases:
            with self.subTest(member=member):
                with tempfile.TemporaryDirectory() as tmp:
                    tmp_path = Path(tmp)
                    archive = tmp_path / "unsafe.zip"
                    digest = make_zip(archive, [(member, data, mode)])
                    with self.assertRaisesRegex(RuntimeError, expected):
                        sm.install_provider(
                            "ucrt",
                            tmp_path / "install",
                            tmp_path / "cache",
                            explicit_archive=archive,
                            expected_sha256=digest,
                            verify_files=False,
                        )

    def test_pinned_digests_are_well_formed_sha256(self):
        for arch, providers in sm.PROVIDERS_BY_ARCH.items():
            for crt, spec in providers.items():
                self.assertEqual(len(spec["sha256"]), 64, f"{arch}/{crt}")
                int(spec["sha256"], 16)
                self.assertIn(sm.RELEASE, spec["url"])
                self.assertIn(crt, spec["filename"])
                self.assertIn(arch, spec["filename"])

    def test_aarch64_ucrt_install_and_msvcrt_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            archive = tmp_path / "mock-ucrt-arm64.zip"
            required = sm.required_files_for_arch("aarch64")
            entries = [
                (f"llvm-mingw-{sm.RELEASE}-ucrt-aarch64/{rel}", b"stub", None)
                for rel in required
            ]
            digest = make_zip(archive, entries)

            root = tmp_path / "install"
            prefix = sm.install_provider(
                "ucrt",
                root,
                tmp_path / "cache",
                explicit_archive=archive,
                expected_sha256=digest,
                arch="aarch64",
            )
            self.assertTrue((prefix / sm.MARKER).is_file())
            self.assertTrue((prefix / "aarch64-w64-mingw32/lib/libc++.a").is_file())
            with self.assertRaisesRegex(ValueError, "Unsupported CRT provider"):
                sm.install_provider(
                    "msvcrt",
                    root,
                    tmp_path / "cache",
                    explicit_archive=archive,
                    expected_sha256=digest,
                    arch="aarch64",
                )


if __name__ == "__main__":
    unittest.main()
