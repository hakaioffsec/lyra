# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit tests for static Linux musl (x86_64 and aarch64) ELF and coverage verification."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import musl_smoke as ms


STATIC_ELF_SAMPLE = """\
File: test_project
Format: elf64-x86-64
Arch: x86_64
AddressSize: 64bit
ElfHeader {
  Machine: EM_X86_64 (0x3E)
}
ProgramHeaders [
  ProgramHeader {
    Type: PT_LOAD (0x1)
  }
  ProgramHeader {
    Type: PT_GNU_STACK (0x6474E551)
  }
]
DynamicSection [
]
"""

STATIC_ELF_AARCH64_SAMPLE = """\
File: test_project
Format: elf64-littleaarch64
Arch: aarch64
AddressSize: 64bit
ElfHeader {
  Machine: EM_AARCH64 (0xB7)
}
ProgramHeaders [
  ProgramHeader {
    Type: PT_LOAD (0x1)
  }
  ProgramHeader {
    Type: PT_GNU_STACK (0x6474E551)
  }
]
DynamicSection [
]
"""


class MuslSmokeTests(unittest.TestCase):
    def test_accepts_static_x86_64_elf(self):
        info = ms.verify_static_musl_elf_readobj(STATIC_ELF_SAMPLE)
        self.assertTrue(info["static"])
        self.assertEqual(info["format"], "elf64-x86-64")
        self.assertEqual(info["machine"], "EM_X86_64")
        self.assertEqual(info["needed"], [])

    def test_accepts_static_aarch64_elf(self):
        info = ms.verify_static_musl_elf_readobj(
            STATIC_ELF_AARCH64_SAMPLE, target="aarch64-unknown-linux-musl"
        )
        self.assertTrue(info["static"])
        self.assertEqual(info["format"], "elf64-littleaarch64")
        self.assertEqual(info["machine"], "EM_AARCH64")
        self.assertEqual(info["needed"], [])

    def test_rejects_dynamic_pt_interp(self):
        dyn = STATIC_ELF_SAMPLE.replace("Type: PT_GNU_STACK", "Type: PT_INTERP")
        with self.assertRaisesRegex(RuntimeError, "PT_INTERP"):
            ms.verify_static_musl_elf_readobj(dyn)
        dyn_arm = STATIC_ELF_AARCH64_SAMPLE.replace("Type: PT_GNU_STACK", "Type: PT_INTERP")
        with self.assertRaisesRegex(RuntimeError, "PT_INTERP"):
            ms.verify_static_musl_elf_readobj(dyn_arm, target="aarch64-unknown-linux-musl")

    def test_rejects_dt_needed_glibc(self):
        dyn = STATIC_ELF_SAMPLE.replace(
            "DynamicSection [\n]",
            "DynamicSection [\n  0x0000000000000001 NEEDED Shared library: [libc.so.6]\n]",
        )
        with self.assertRaisesRegex(RuntimeError, "DT_NEEDED"):
            ms.verify_static_musl_elf_readobj(dyn)

    def test_rejects_wrong_architecture(self):
        with self.assertRaisesRegex(RuntimeError, "elf64-x86-64"):
            ms.verify_static_musl_elf_readobj(
                STATIC_ELF_AARCH64_SAMPLE, target="x86_64-unknown-linux-musl"
            )
        with self.assertRaisesRegex(RuntimeError, "elf64-littleaarch64"):
            ms.verify_static_musl_elf_readobj(
                STATIC_ELF_SAMPLE, target="aarch64-unknown-linux-musl"
            )

    def test_default_host_musl_target_mapping(self):
        self.assertEqual(ms.default_host_musl_target("x86_64"), "x86_64-unknown-linux-musl")
        self.assertEqual(ms.default_host_musl_target("amd64"), "x86_64-unknown-linux-musl")
        self.assertEqual(ms.default_host_musl_target("aarch64"), "aarch64-unknown-linux-musl")
        self.assertEqual(ms.default_host_musl_target("arm64"), "aarch64-unknown-linux-musl")
        with self.assertRaisesRegex(RuntimeError, "Unsupported host architecture"):
            ms.default_host_musl_target("riscv64")

    def test_parses_lyra_coverage_rows(self):
        sample = (
            "normal log line\n"
            'LYRA_COVERAGE {"pass":"virtualize","transformed":4,"skipped":10}\n'
            'LYRA_COVERAGE {"pass":"constant_blinding","transformed":12}\n'
        )
        rows = ms.parse_coverage_rows(sample)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["pass"], "virtualize")
        self.assertEqual(rows[0]["transformed"], 4)
        self.assertEqual(rows[1]["transformed"], 12)


if __name__ == "__main__":
    unittest.main()
