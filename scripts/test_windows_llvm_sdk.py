"""Runtime-library validation for MSVC COFF directive reports."""
import unittest

from windows_llvm_sdk import is_release_static_crt, requires_dependency_repair


class CrtDirectiveTests(unittest.TestCase):
    def test_accepts_static_release_directives_from_c_and_cpp(self):
        for directives in (
            'Directive(s): /DEFAULTLIB:"LIBCMT" /DEFAULTLIB:"OLDNAMES"',
            '/DEFAULTLIB:libcmt.lib /DEFAULTLIB:oldnames.lib',
            '/FAILIFMISMATCH:"RuntimeLibrary=MT_StaticRelease"',
        ):
            with self.subTest(directives=directives):
                self.assertTrue(is_release_static_crt(directives))

    def test_rejects_missing_debug_dynamic_and_mixed_runtimes(self):
        for directives in (
            '', '/DEFAULTLIB:"MSVCRT"', '/DEFAULTLIB:"LIBCMTD"',
            '/DEFAULTLIB:LIBCMT_EXTRA',
            '/DEFAULTLIB:LIBCMT /DEFAULTLIB:"MSVCRT.lib"',
            '/DEFAULTLIB:"LIBCMT" /DEFAULTLIB:"MSVCRTD"',
            '/DEFAULTLIB:"LIBCMT" /FAILIFMISMATCH:"RuntimeLibrary=MD_DynamicRelease"',
            '/DEFAULTLIB:"LIBCMT" /FAILIFMISMATCH:"RuntimeLibrary=MTd_StaticDebug"',
        ):
            with self.subTest(directives=directives):
                self.assertFalse(is_release_static_crt(directives))


class DependencyConfigurationTests(unittest.TestCase):
    def configuration(self, values):
        return "".join(f"set({name} {value})\n" for name, value in zip(
            ("LLVM_ENABLE_ZLIB", "LLVM_ENABLE_ZSTD", "LLVM_ENABLE_LIBXML2"), values))

    def test_source_and_stock_sdk_dependency_configurations(self):
        for disabled in ("OFF", "FALSE", "0", ""):
            self.assertFalse(requires_dependency_repair(
                self.configuration([disabled] * 3), "psapi.lib shell32.lib"))
        for enabled in ("ON", "TRUE", "1", "FORCE_ON"):
            self.assertTrue(requires_dependency_repair(
                self.configuration([enabled] * 3), "zs.lib zstd_static.lib xml2s.lib"))

    def test_rejects_inconsistent_or_unresolved_configuration(self):
        for values in (("ON", "OFF", "OFF"), ("OFF", "ON", "ON"),
                       ("${DYNAMIC}", "OFF", "OFF"), ("UNKNOWN", "OFF", "OFF")):
            with self.subTest(values=values), self.assertRaises(RuntimeError):
                requires_dependency_repair(self.configuration(values), "psapi.lib")
        for libraries in ("zs.lib", "zstd_static.lib", "xml2s.lib", "libxml2s.lib"):
            with self.subTest(libraries=libraries), self.assertRaises(RuntimeError):
                requires_dependency_repair(self.configuration(["OFF"] * 3), libraries)
        for text in ("", self.configuration(["OFF"] * 3) + "set(LLVM_ENABLE_ZLIB ON)\n"):
            with self.assertRaises(RuntimeError):
                requires_dependency_repair(text, "psapi.lib")


if __name__ == "__main__":
    unittest.main()
