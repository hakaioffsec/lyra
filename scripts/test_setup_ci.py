"""Pinned macOS package recipes must survive moving upstream versions safely."""
from pathlib import Path
import subprocess
import tempfile
import unittest

from setup_ci import pin_homebrew_core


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
            input=text, text=True, stderr=subprocess.STDOUT,
        ).strip()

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


if __name__ == "__main__":
    unittest.main()
