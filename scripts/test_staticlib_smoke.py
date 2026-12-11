# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
import unittest

from staticlib_smoke import native_libraries


class StaticlibHarnessTests(unittest.TestCase):
    def test_native_library_requirements_come_from_rustc(self):
        self.assertEqual(native_libraries("note: native-static-libs: -lSystem -lc -lm\n"),
                         ["-lSystem", "-lc", "-lm"])
        self.assertEqual(native_libraries("note: native-static-libs: kernel32.lib ws2_32.lib\n"),
                         ["kernel32.lib", "ws2_32.lib"])
        self.assertEqual(native_libraries('note: native-static-libs: -ldl -lpthread\\n"}\n'),
                         ["-ldl", "-lpthread"])
        with self.assertRaises(RuntimeError):
            native_libraries("compile succeeded")
        with self.assertRaises(RuntimeError):
            native_libraries("native-static-libs: --unexpected-option\n")


if __name__ == "__main__":
    unittest.main()
