"""Pinned native SDK sources must survive moving upstream versions safely."""
import hashlib
import io
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest

from setup_ci import (
    LINUX_ARM64_LLVM_SHA256,
    LINUX_ARM64_LLVM_URL,
    TARGETS,
    WINDOWS_ARM64_LLVM_SHA256,
    WINDOWS_ARM64_LLVM_URL,
    WINDOWS_LLVM_SHA256,
    WINDOWS_LLVM_URL,
    install_archive,
    pin_homebrew_core,
    windows_msvc_config,
)


class HomebrewSnapshotTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.remote = self.root / "upstream.git"
        self.core = self.root / "Homebrew core"
        subprocess.run(["git", "init", "--bare", "--quiet", str(self.remote)], check=True)
        self.git("symbolic-ref", "HEAD", "refs/heads/main")
        self.pinned = self.publish("23.1.6")
        self.latest = self.publish("23.1.7", self.pinned)

    def git(self, *args, text=None):
        return subprocess.check_output(
            ["git", "--git-dir", str(self.remote), "-c", "user.name=SDK fixture",
             "-c", "user.email=sdk@example.invalid", "-c", "commit.gpgsign=false", *args],
            input=text.encode("utf-8") if text is not None else None, stderr=subprocess.STDOUT,
        ).decode("utf-8").strip()

    def publish(self, version, parent=None):
        blob = self.git("hash-object", "-w", "--stdin", text=version + "\n")
        tree = self.git("mktree", text=f"100644 blob {blob}\tllvm-version\n")
        commit = self.git("commit-tree", tree, "-m", version,
                          *(["-p", parent] if parent else []))
        self.git("update-ref", "refs/heads/main", commit)
        return commit

    def pin(self, revision=None):
        pin_homebrew_core(self.core, str(self.remote), revision or self.pinned)

    def head(self):
        return subprocess.check_output(
            ["git", "-C", str(self.core), "rev-parse", "HEAD"], text=True,
        ).strip()

    def test_pin_ignores_newer_upstream_and_existing_clean_checkout(self):
        self.pin(self.latest)
        self.pin()
        self.assertEqual(self.head(), self.pinned)
        self.assertEqual((self.core / "llvm-version").read_text(), "23.1.6\n")
        self.publish("23.1.8", self.latest)
        self.pin()
        self.assertEqual(self.head(), self.pinned)
        self.assertEqual((self.core / "llvm-version").read_text(), "23.1.6\n")

    def test_dirty_tracked_or_untracked_files_are_preserved(self):
        self.pin(self.latest)
        for name in ("llvm-version", "local-formula.rb"):
            with self.subTest(name=name):
                path = self.core / name
                original = path.read_text() if path.exists() else None
                path.write_text("local changes\n")
                with self.assertRaisesRegex(RuntimeError, "dirty Homebrew/core"):
                    self.pin()
                self.assertEqual(self.head(), self.latest)
                self.assertEqual(path.read_text(), "local changes\n")
                if original is None:
                    path.unlink()
                else:
                    path.write_text(original)

    def test_unavailable_revision_does_not_change_existing_checkout(self):
        self.pin()
        with self.assertRaises(subprocess.CalledProcessError):
            self.pin("0" * 40)
        self.assertEqual(self.head(), self.pinned)
        self.assertEqual((self.core / "llvm-version").read_text(), "23.1.6\n")

    def test_non_git_directory_is_not_replaced(self):
        self.core.mkdir()
        path = self.core / "local-formula.rb"
        path.write_text("local changes\n")
        with self.assertRaisesRegex(RuntimeError, "non-Git Homebrew/core"):
            self.pin()
        self.assertEqual(path.read_text(), "local changes\n")
        self.assertFalse((self.core / ".git").exists())


class SDKArchiveTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.temp = self.root / "toolchain"
        self.temp.mkdir()

    def bundle(self, entries):
        archive = self.root / "sdk.tar.xz"
        with tarfile.open(archive, "w:xz") as bundle:
            for name, data, link in entries:
                member = tarfile.TarInfo(name)
                if link is not None:
                    member.type = tarfile.SYMTYPE
                    member.linkname = link
                    bundle.addfile(member)
                else:
                    member.size = len(data)
                    member.mode = 0o755 if "/bin/" in name else 0o644
                    bundle.addfile(member, io.BytesIO(data))
        return archive.as_uri(), hashlib.sha256(archive.read_bytes()).hexdigest()

    def test_verified_development_bundle_preserves_headers_libraries_and_links(self):
        entries = [
            ("sdk/bin/clang", b"compiler fixture\n", None),
            ("sdk/bin/clang++", b"", "clang"),
            ("sdk/include/llvm/Config/abi-breaking.h", b"#define LLVM_ENABLE_ABI_BREAKING_CHECKS 0\n", None),
            ("sdk/lib/libLLVMCodeGen.a", b"!<arch>\n", None),
        ]
        prefix = install_archive(self.temp, *self.bundle(entries))
        self.assertEqual(prefix, self.temp / "stock")
        for name, data, link in entries:
            path = prefix / name.removeprefix("sdk/")
            if link is not None:
                self.assertTrue(path.is_symlink())
                self.assertEqual(path.read_bytes(), b"compiler fixture\n")
            else:
                self.assertEqual(path.read_bytes(), data)
        self.assertFalse((self.temp / "llvm-unpack").exists())

    def test_checksum_mismatch_prevents_extraction(self):
        url, _ = self.bundle([("sdk/bin/clang", b"untrusted", None)])
        with self.assertRaisesRegex(RuntimeError, "SHA256 mismatch"):
            install_archive(self.temp, url, "0" * 64)
        self.assertFalse((self.temp / "stock").exists())
        self.assertFalse((self.temp / "llvm-unpack").exists())

    def test_path_and_symlink_escapes_are_rejected(self):
        for name, link in [("../escaped", None), ("sdk/link", "../../escaped")]:
            with self.subTest(name=name):
                # Each failed extraction retains its own diagnostic directory.
                temp = self.root / ("path-case" if link is None else "link-case")
                temp.mkdir()
                with self.assertRaises(tarfile.FilterError):
                    install_archive(temp, *self.bundle([(name, b"unsafe", link)]))
                self.assertFalse((temp / "stock").exists())
                self.assertFalse((self.root / "escaped").exists())

    def test_multiple_roots_do_not_publish_sdk(self):
        with self.assertRaisesRegex(RuntimeError, "one top-level"):
            install_archive(self.temp, *self.bundle([
                ("sdk/bin/clang", b"compiler", None),
                ("unexpected/file", b"extra", None),
            ]))
        self.assertFalse((self.temp / "stock").exists())

    def test_linux_arm64_target_and_pinned_archive_metadata(self):
        self.assertEqual(TARGETS[("Linux", "aarch64")], "aarch64-unknown-linux-gnu")
        self.assertIn("LLVM-23.1.6-Linux-ARM64.tar.xz", LINUX_ARM64_LLVM_URL)
        self.assertEqual(len(LINUX_ARM64_LLVM_SHA256), 64)

    def test_windows_arm64_target_and_pinned_archive_metadata(self):
        self.assertEqual(TARGETS[("Windows", "arm64")], "aarch64-pc-windows-msvc")
        self.assertEqual(TARGETS[("Windows", "aarch64")], "aarch64-pc-windows-msvc")
        self.assertIn("clang%2Bllvm-23.1.6-aarch64-pc-windows-msvc.tar.xz", WINDOWS_ARM64_LLVM_URL)
        self.assertEqual(len(WINDOWS_ARM64_LLVM_SHA256), 64)
        x64 = windows_msvc_config("AMD64")
        self.assertEqual(x64["target"], "x86_64-pc-windows-msvc")
        self.assertEqual(x64["arch"], "x64")
        self.assertEqual(x64["llvm_url"], WINDOWS_LLVM_URL)
        self.assertEqual(x64["llvm_sha256"], WINDOWS_LLVM_SHA256)
        arm64 = windows_msvc_config("ARM64")
        self.assertEqual(arm64["target"], "aarch64-pc-windows-msvc")
        self.assertEqual(arm64["arch"], "arm64")
        self.assertEqual(arm64["vs_component"], "Microsoft.VisualStudio.Component.VC.Tools.ARM64")
        self.assertEqual(arm64["llvm_url"], WINDOWS_ARM64_LLVM_URL)
        self.assertEqual(arm64["llvm_sha256"], WINDOWS_ARM64_LLVM_SHA256)
        with self.assertRaisesRegex(RuntimeError, "Unsupported Windows architecture"):
            windows_msvc_config("riscv64")


if __name__ == "__main__":
    unittest.main()
