# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import corpus_benchmark as cb


class CorpusBenchmarkTests(unittest.TestCase):
    def test_parse_coverage_summary_aggregates_modules_and_loop_skips(self):
        sample = "\n".join([
            "normal log line",
            'LYRA_COVERAGE {"pass":"virtualize","considered":9,"transformed":3,"skipped":6,"skipped_loop_functions":5}',
            'LYRA_COVERAGE {"pass":"virtualize","considered":4,"transformed":1,"skipped":3,"skipped_loop_functions":2}',
            'LYRA_COVERAGE {"pass":"constant-blind","considered":100,"transformed":12,"skipped":88}',
            "LYRA_COVERAGE not-valid-json",
        ])
        agg = cb.parse_coverage_summary(sample)
        self.assertEqual(agg["virtualize"]["modules"], 2)
        self.assertEqual(agg["virtualize"]["considered"], 13)
        self.assertEqual(agg["virtualize"]["transformed"], 4)
        self.assertEqual(agg["virtualize"]["skipped"], 9)
        self.assertEqual(agg["virtualize"]["skipped_loop_functions"], 7)
        self.assertEqual(agg["constant-blind"]["transformed"], 12)

    def test_expected_zlib_crc_is_deterministic_8_hex(self):
        c1 = cb.expected_zlib_crc()
        c2 = cb.expected_zlib_crc()
        self.assertEqual(c1, c2)
        self.assertEqual(len(c1), 8)
        int(c1, 16)

    def test_expected_fmt_crc_is_deterministic_8_hex(self):
        c1 = cb.expected_fmt_crc(records=64)
        c2 = cb.expected_fmt_crc(records=64)
        self.assertEqual(c1, c2)
        self.assertEqual(len(c1), 8)
        int(c1, 16)

    def test_format_markdown_summary_renders_all_sections(self):
        report = {
            "host": {"system": "Darwin", "machine": "arm64"},
            "seed": 42,
            "runs": 3,
            "workloads": {
                "rust-workloads": {
                    "no-passes": {
                        "build_seconds": 1.0,
                        "binary_bytes": 400000,
                        "binary_ratio": 1.0,
                        "peak_rss_bytes": 4 * 1024 * 1024,
                        "workloads": {
                            "startup": {"median_ms": 2.0},
                            "integer": {"median_ms": 9.0},
                            "text": {"median_ms": 2.2},
                            "fft": {"median_ms": 2.0},
                        },
                        "ratios": {"startup": 1.0, "integer": 1.0, "text": 1.0, "fft": 1.0},
                        "coverage": {},
                    },
                },
                "zlib-1.3.1": {
                    "preset-balanced-vm": {
                        "build_seconds": 6.5,
                        "libz_bytes": 220000,
                        "libz_ratio": 1.4,
                        "comp_median_ms": 110.0,
                        "comp_ratio": 1.8,
                        "uncomp_median_ms": 12.0,
                        "uncomp_ratio": 1.6,
                        "peak_rss_bytes": 12 * 1024 * 1024,
                        "coverage": {
                            "virtualize": {"transformed": 18, "skipped_loop_functions": 45},
                        },
                    },
                },
                f"fmt-{cb.FMT_VERSION}": {
                    "preset-balanced-vm": {
                        "build_seconds": 4.2,
                        "libfmt_bytes": 310000,
                        "libfmt_ratio": 1.35,
                        "fmt_median_ms": 9.5,
                        "fmt_ratio": 1.08,
                        "peak_rss_bytes": 6 * 1024 * 1024,
                        "exceptions_verified": 4,
                        "coverage": {
                            "virtualize": {"transformed": 8, "skipped_loop_functions": 19},
                        },
                    },
                },
                f"lz4_flex-{cb.LZ4_FLEX_VERSION}": {
                    "preset-balanced-vm": {
                        "build_seconds": 2.1,
                        "binary_bytes": 520000,
                        "binary_ratio": 1.12,
                        "comp_median_ms": 7.4,
                        "comp_ratio": 1.05,
                        "uncomp_median_ms": 1.9,
                        "uncomp_ratio": 1.02,
                        "peak_rss_bytes": 8 * 1024 * 1024,
                        "coverage": {
                            "virtualize": {"transformed": 6, "skipped_loop_functions": 14},
                        },
                    },
                },
                f"sqlite-{cb.SQLITE_VERSION}": {
                    "preset-balanced-vm": {
                        "build_seconds": 9.1,
                        "obj_bytes": 1600000,
                        "obj_ratio": 1.25,
                        "median_ms": 14.2,
                        "time_ratio": 1.04,
                        "peak_rss_bytes": 10 * 1024 * 1024,
                        "coverage": {
                            "virtualize": {"transformed": 4, "skipped_loop_functions": 512},
                        },
                    },
                },
                f"sha2-{cb.SHA2_VERSION}": {
                    "preset-balanced-vm": {
                        "build_seconds": 2.4,
                        "binary_bytes": 490000,
                        "binary_ratio": 1.09,
                        "median_ms": 22.5,
                        "time_ratio": 1.02,
                        "peak_rss_bytes": 5 * 1024 * 1024,
                        "coverage": {
                            "virtualize": {"transformed": 5, "skipped_loop_functions": 9},
                        },
                    },
                },
                f"serde_json-{cb.SERDE_JSON_VERSION}": {
                    "preset-balanced-vm": {
                        "build_seconds": 3.8,
                        "binary_bytes": 740000,
                        "binary_ratio": 1.18,
                        "median_ms": 8.6,
                        "time_ratio": 1.07,
                        "peak_rss_bytes": 7 * 1024 * 1024,
                        "coverage": {
                            "virtualize": {"transformed": 8, "skipped_loop_functions": 31},
                        },
                    },
                },
            },
        }
        md = cb.format_markdown_summary(report)
        self.assertIn("Rust Multi-Workload", md)
        self.assertIn("zlib 1.3.1", md)
        self.assertIn("18 / 45", md)
        self.assertIn(f"fmt {cb.FMT_VERSION}", md)
        self.assertIn("PASS (4)", md)
        self.assertIn(f"lz4_flex {cb.LZ4_FLEX_VERSION}", md)
        self.assertIn("6 / 14", md)
        self.assertIn(f"sqlite3 {cb.SQLITE_VERSION}", md)
        self.assertIn("4 / 512", md)
        self.assertIn(f"sha2 {cb.SHA2_VERSION}", md)
        self.assertIn("5 / 9", md)
        self.assertIn(f"serde_json {cb.SERDE_JSON_VERSION}", md)
        self.assertIn("8 / 31", md)
        self.assertEqual(len(cb.SQLITE_SHA256), 64)
        int(cb.SQLITE_SHA256, 16)


if __name__ == "__main__":
    unittest.main()
