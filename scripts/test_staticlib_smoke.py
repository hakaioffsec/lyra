# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
import unittest

from staticlib_smoke import clang_link_libraries, native_libraries


class StaticlibHarnessTests(unittest.TestCase):
    def test_native_library_requirements_come_from_rustc(self):
        self.assertEqual(native_libraries("note: native-static-libs: -lSystem -lc -lm\n"),
                         ["-lSystem", "-lc", "-lm"])
        self.assertEqual(native_libraries("note: native-static-libs: kernel32.lib ws2_32.lib /defaultlib:msvcrt\n"),
                         ["kernel32.lib", "ws2_32.lib", "/defaultlib:msvcrt"])
        self.assertEqual(clang_link_libraries(["kernel32.lib", "/defaultlib:msvcrt"]),
                         ["-fms-runtime-lib=dll", "-Wl,/nodefaultlib:libcmt",
                          "-Wl,kernel32.lib", "-Wl,/defaultlib:msvcrt"])
        self.assertEqual(clang_link_libraries(["kernel32.lib", "static_provider.lib"]),
                         ["-Wl,kernel32.lib", "-Wl,static_provider.lib"])
        self.assertEqual(clang_link_libraries(["-lSystem", "-lc"]),
                         ["-lSystem", "-lc"])
        self.assertEqual(native_libraries('note: native-static-libs: -ldl -lpthread\\n"}\n'),
                         ["-ldl", "-lpthread"])
        with self.assertRaises(RuntimeError):
            native_libraries("compile succeeded")
        with self.assertRaises(RuntimeError):
            native_libraries("native-static-libs: --unexpected-option\n")
        with self.assertRaises(RuntimeError):
            native_libraries("native-static-libs: /defaultlib:msvcrt;evil\n")


if __name__ == "__main__":
    unittest.main()
