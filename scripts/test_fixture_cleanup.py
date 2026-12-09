# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Owned native-fixture cleanup must handle Cargo's deep Windows paths."""

import os
from pathlib import Path
import shutil
import tempfile
import unittest

from build_llvm import _filesystem_path
from ci_smoke import remove_tree


class FixtureCleanupTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, _filesystem_path(self.root))

    def test_long_fingerprint_files_are_removed_without_touching_siblings(self):
        target = self.root / "target cache with spaces"
        directory = target.joinpath(*(["nested fingerprint directory"] * 8))
        Path(_filesystem_path(directory)).mkdir(parents=True)
        for name in ("run-build-script-build-script-build", "run-build-script-build-script-build.json"):
            artifact = directory / name
            self.assertGreater(len(str(artifact)), 260)
            Path(_filesystem_path(artifact)).write_bytes(b"owned Cargo fingerprint")
        sibling = self.root / "retained evidence"
        sibling.write_bytes(b"preserve this result")

        remove_tree(target)

        self.assertFalse(os.path.lexists(_filesystem_path(target)))
        self.assertEqual(sibling.read_bytes(), b"preserve this result")

    def test_wrong_object_type_is_not_silently_removed(self):
        artifact = self.root / "not a directory"
        artifact.write_bytes(b"preserve non-directory input")
        with self.assertRaises(OSError):
            remove_tree(artifact)
        self.assertEqual(artifact.read_bytes(), b"preserve non-directory input")


if __name__ == "__main__":
    unittest.main()
