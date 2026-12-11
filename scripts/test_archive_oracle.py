# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
import unittest

from archive_oracle import compare, members


def member(name, payload):
    header = (name.ljust(16) + "0".ljust(12) + "0".ljust(6) + "0".ljust(6)
              + "644".ljust(8) + str(len(payload)).ljust(10) + "`\n").encode()
    return header + payload + (b"\n" if len(payload) % 2 else b"")


def archive(payload=b"main", extra=b"dependency"):
    return (b"!<arch>\n" + member("/", b"index") + member("main.o/", payload)
            + member("main_helper.o/", extra) + member("allocator.o/", b"allocator"))


class ArchiveOracleTests(unittest.TestCase):
    def test_exact_allowed_replacement_preserves_other_payloads(self):
        self.assertEqual(compare(archive(), archive(b"changed"), {"main.o": b"changed"})["preserved"], 2)
        with self.assertRaises(ValueError):
            compare(archive(), archive(b"changed", b"corrupt"), {"main.o": b"changed"})
        with self.assertRaises(ValueError):
            compare(archive(), archive(b"changed"), {})

    def test_absent_and_duplicate_member_are_not_coverage(self):
        with self.assertRaises(ValueError):
            compare(archive(), archive(), {"missing.o": b"anything"})
        duplicate = archive() + member("main.o/", b"duplicate")
        with self.assertRaises(ValueError):
            compare(duplicate, duplicate, {"main.o": b"main"})

    def test_native_long_names_and_truncation(self):
        name = b"very-long-main-cgu.rcgu.o"
        gnu = b"!<arch>\n" + member("//", name + b"/\n") + member("/0", b"object")
        coff = b"!<arch>\n" + member("//", name + b"\0") + member("/0", b"object")
        bsd = b"!<arch>\n" + member(f"#1/{len(name)}", name + b"object")
        for data in (gnu, coff, bsd):
            self.assertEqual(members(data)[-1].name, name.decode())
            self.assertEqual(members(data)[-1].payload, b"object")
            with self.assertRaises(ValueError):
                members(data[:-1])


if __name__ == "__main__":
    unittest.main()
