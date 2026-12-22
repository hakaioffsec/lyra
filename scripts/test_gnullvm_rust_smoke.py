# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit tests for Windows x86_64-pc-windows-gnullvm (UCRT) Rust PE verification."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gnullvm_rust_smoke as grs


UCRT_PE_SAMPLE = """\
File: test_project.exe
Format: COFF-x86-64
Arch: x86_64
AddressSize: 64bit
ImageFileHeader {
  Machine: IMAGE_FILE_MACHINE_AMD64 (0x8664)
}
Import {
  Name: KERNEL32.dll
}
Import {
  Name: api-ms-win-crt-runtime-l1-1-0.dll
}
Import {
  Name: api-ms-win-crt-heap-l1-1-0.dll
}
"""


class GnullvmRustSmokeTests(unittest.TestCase):
    def test_accepts_amd64_ucrt_pe(self):
        info = grs.verify_gnullvm_ucrt_pe_readobj(UCRT_PE_SAMPLE)
        self.assertEqual(info["format"], "COFF-x86-64")
        self.assertEqual(info["machine"], "IMAGE_FILE_MACHINE_AMD64")
        self.assertFalse(info["is_dll"])
        self.assertIn("KERNEL32.dll", info["imports"])

    def test_enforces_dll_characteristic_for_cdylib(self):
        with self.assertRaisesRegex(RuntimeError, "IMAGE_FILE_DLL"):
            grs.verify_gnullvm_ucrt_pe_readobj(UCRT_PE_SAMPLE, expect_dll=True)
        dll_sample = UCRT_PE_SAMPLE.replace(
            "ImageFileHeader {\n",
            "ImageFileHeader {\n  Characteristics [\n    IMAGE_FILE_DLL (0x2000)\n  ]\n",
        )
        info = grs.verify_gnullvm_ucrt_pe_readobj(dll_sample, expect_dll=True)
        self.assertTrue(info["is_dll"])

    def test_accepts_ucrtbase_dll(self):
        alt = UCRT_PE_SAMPLE.replace("api-ms-win-crt-runtime-l1-1-0.dll", "ucrtbase.dll")
        info = grs.verify_gnullvm_ucrt_pe_readobj(alt)
        self.assertIn("ucrtbase.dll", info["imports"])

    def test_rejects_msvcrt_or_vcruntime_imports(self):
        with_msvcrt = UCRT_PE_SAMPLE + "Import {\n  Name: msvcrt.dll\n}\n"
        with self.assertRaisesRegex(RuntimeError, "MSVCRT/VCRUNTIME"):
            grs.verify_gnullvm_ucrt_pe_readobj(with_msvcrt)
        with_vcrt = UCRT_PE_SAMPLE + "Import {\n  Name: VCRUNTIME140.dll\n}\n"
        with self.assertRaisesRegex(RuntimeError, "MSVCRT/VCRUNTIME"):
            grs.verify_gnullvm_ucrt_pe_readobj(with_vcrt)

    def test_rejects_missing_ucrt_or_wrong_machine(self):
        no_ucrt = UCRT_PE_SAMPLE.replace("api-ms-win-crt-", "other-")
        with self.assertRaisesRegex(RuntimeError, "UCRT"):
            grs.verify_gnullvm_ucrt_pe_readobj(no_ucrt)
        arm = UCRT_PE_SAMPLE.replace("IMAGE_FILE_MACHINE_AMD64", "IMAGE_FILE_MACHINE_ARM64")
        with self.assertRaisesRegex(RuntimeError, "IMAGE_FILE_MACHINE_AMD64"):
            grs.verify_gnullvm_ucrt_pe_readobj(arm)

    def test_accepts_arm64_ucrt_pe_and_rejects_x86_64_mismatch(self):
        arm_sample = (
            UCRT_PE_SAMPLE.replace("COFF-x86-64", "COFF-ARM64")
            .replace("Arch: x86_64", "Arch: aarch64")
            .replace("IMAGE_FILE_MACHINE_AMD64 (0x8664)", "IMAGE_FILE_MACHINE_ARM64 (0xAA64)")
        )
        info = grs.verify_gnullvm_ucrt_pe_readobj(
            arm_sample, target="aarch64-pc-windows-gnullvm"
        )
        self.assertEqual(info["format"], "COFF-ARM64")
        self.assertEqual(info["machine"], "IMAGE_FILE_MACHINE_ARM64")
        self.assertFalse(info["is_dll"])
        with self.assertRaisesRegex(RuntimeError, "COFF-ARM64"):
            grs.verify_gnullvm_ucrt_pe_readobj(
                UCRT_PE_SAMPLE, target="aarch64-pc-windows-gnullvm"
            )


if __name__ == "__main__":
    unittest.main()
