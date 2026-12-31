# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit tests for native release archive packaging and checksums."""

import json
from pathlib import Path
import tarfile
import tempfile
import unittest
import urllib.error
import zipfile

import package_release as pr


class PackageReleaseTests(unittest.TestCase):
    def test_validate_tag_matches_cargo_version(self):
        meta = pr.read_cargo_metadata()
        self.assertEqual(meta["package_name"], "lyra-ir")
        pr.validate_tag(f"v{meta['version']}", meta["version"])
        with self.assertRaises(ValueError):
            pr.validate_tag(meta["version"], meta["version"])
        with self.assertRaises(ValueError):
            pr.validate_tag("v9.9.9", meta["version"])
        pr.validate_tag("v9.9.9-rc.1", meta["version"], allow_mismatch=True)

    def test_package_unix_tarball_and_windows_zip_layout(self):
        meta = pr.read_cargo_metadata()
        tag = f"v{meta['version']}"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            unix_bins = tmp_path / "unix-bins"
            win_bins = tmp_path / "win-bins"
            unix_bins.mkdir()
            win_bins.mkdir()
            for name in pr.BINARIES:
                (unix_bins / name).write_bytes(f"elf-{name}".encode("utf-8"))
                (win_bins / f"{name}.exe").write_bytes(f"pe-{name}".encode("utf-8"))

            out_dir = tmp_path / "dist"
            linux_tar = pr.package_release(
                tag=tag,
                target="x86_64-unknown-linux-gnu",
                bin_dir=unix_bins,
                output_dir=out_dir,
                git_sha="deadbeef",
            )
            linux_arm_tar = pr.package_release(
                tag=tag,
                target="aarch64-unknown-linux-gnu",
                bin_dir=unix_bins,
                output_dir=out_dir,
                git_sha="deadbeef",
            )
            win_zip = pr.package_release(
                tag=tag,
                target="x86_64-pc-windows-msvc",
                bin_dir=win_bins,
                output_dir=out_dir,
                git_sha="deadbeef",
            )
            win_arm_zip = pr.package_release(
                tag=tag,
                target="aarch64-pc-windows-msvc",
                bin_dir=win_bins,
                output_dir=out_dir,
                git_sha="deadbeef",
            )

            self.assertEqual(linux_tar.name, f"lyra-{tag}-x86_64-unknown-linux-gnu.tar.gz")
            self.assertEqual(linux_arm_tar.name, f"lyra-{tag}-aarch64-unknown-linux-gnu.tar.gz")
            self.assertEqual(win_zip.name, f"lyra-{tag}-x86_64-pc-windows-msvc.zip")
            self.assertEqual(win_arm_zip.name, f"lyra-{tag}-aarch64-pc-windows-msvc.zip")

            with tarfile.open(linux_tar, "r:gz") as tf:
                names = set(tf.getnames())
                prefix = f"lyra-{tag}-x86_64-unknown-linux-gnu"
                for name in pr.BINARIES:
                    self.assertIn(f"{prefix}/bin/{name}", names)
                    self.assertEqual(tf.getmember(f"{prefix}/bin/{name}").mode, 0o755)
                self.assertIn(f"{prefix}/LICENSE", names)
                self.assertIn(f"{prefix}/LICENSE-EXCEPTION.md", names)
                self.assertIn(f"{prefix}/include/lyra.h", names)
                self.assertEqual(tf.getmember(f"{prefix}/include/lyra.h").mode, 0o644)
                self.assertEqual(
                    tf.extractfile(f"{prefix}/include/lyra.h").read(),
                    (pr.ROOT / "include/lyra.h").read_bytes(),
                )
                self.assertIn(f"{prefix}/scripts/build_llvm.py", names)
                self.assertIn(f"{prefix}/patches/llvm23-static-alloca-unmerge.patch", names)
                manifest = json.loads(tf.extractfile(f"{prefix}/MANIFEST.json").read().decode("utf-8"))
                self.assertEqual(manifest["package_name"], "lyra-ir")
                self.assertEqual(manifest["target"], "x86_64-unknown-linux-gnu")
                self.assertEqual(len(manifest["binaries"]), 3)

            with zipfile.ZipFile(win_zip, "r") as zf:
                names = set(zf.namelist())
                prefix = f"lyra-{tag}-x86_64-pc-windows-msvc"
                for name in pr.BINARIES:
                    self.assertIn(f"{prefix}/bin/{name}.exe", names)
                self.assertIn(f"{prefix}/MANIFEST.json", names)
                self.assertIn(f"{prefix}/include/lyra.h", names)
                self.assertEqual(
                    zf.read(f"{prefix}/include/lyra.h"),
                    (pr.ROOT / "include/lyra.h").read_bytes(),
                )
                self.assertIn(f"{prefix}/scripts/windows_llvm_sdk.py", names)

            sums = out_dir / "SHA256SUMS.txt"
            lines = pr.write_checksums(out_dir, sums)
            self.assertEqual(len(lines), 4)
            self.assertIn(linux_tar.name, sums.read_text(encoding="utf-8"))
            self.assertIn(linux_arm_tar.name, sums.read_text(encoding="utf-8"))
            self.assertIn(win_zip.name, sums.read_text(encoding="utf-8"))
            self.assertIn(win_arm_zip.name, sums.read_text(encoding="utf-8"))

    def test_extract_release_notes_falls_back_to_unreleased(self):
        notes_v01 = pr.extract_release_notes("v0.1.0", pr.ROOT / "CHANGELOG.md")
        self.assertIn("Frontends & developer experience", notes_v01)
        self.assertIn("LYRA_LLVM_BIN", notes_v01)
        self.assertIn("SHA256SUMS.txt", notes_v01)
        notes_v02 = pr.extract_release_notes("v0.2.0", pr.ROOT / "CHANGELOG.md")
        self.assertIn("RSA-512", notes_v02)
        self.assertIn("windows_llvm_sdk.py", notes_v02)
        self.assertIn("SHA256SUMS.txt", notes_v02)
        notes_v03 = pr.extract_release_notes("v0.3.0", pr.ROOT / "CHANGELOG.md")
        self.assertIn("balanced-vm", notes_v03)
        self.assertIn("lz4_flex", notes_v03)
        self.assertIn("SHA256SUMS.txt", notes_v03)
        notes_v04 = pr.extract_release_notes("v0.4.0", pr.ROOT / "CHANGELOG.md")
        self.assertIn("lyra inspect", notes_v04)
        self.assertIn("lyra doctor", notes_v04)
        self.assertIn("sqlite3 3.49.2", notes_v04)
        self.assertIn("SHA256SUMS.txt", notes_v04)
        notes_v05 = pr.extract_release_notes("v0.5.0", pr.ROOT / "CHANGELOG.md")
        self.assertIn("lyra-macros", notes_v05)
        self.assertIn("IEEE-754", notes_v05)
        self.assertIn("include/lyra.h", notes_v05)
        self.assertIn("SHA256SUMS.txt", notes_v05)
        notes_v06 = pr.extract_release_notes("v0.6.0", pr.ROOT / "CHANGELOG.md")
        self.assertIn("lyra compile-commands", notes_v06)
        self.assertIn("@__lyra_pf_memeq", notes_v06)
        self.assertIn("@__lyra_vm_divrem128", notes_v06)
        self.assertIn("cpp20_eh", notes_v06)
        self.assertIn("SHA256SUMS.txt", notes_v06)
        notes_v07 = pr.extract_release_notes("v0.7.0", pr.ROOT / "CHANGELOG.md")
        self.assertIn("lyra cargo", notes_v07)
        self.assertIn("lyra shim", notes_v07)
        self.assertIn("@__lyra_vm_read_", notes_v07)
        self.assertIn("catchswitch", notes_v07)
        self.assertIn("v9_hybrid", notes_v07)
        self.assertIn("SHA256SUMS.txt", notes_v07)
        notes_v08 = pr.extract_release_notes("v0.8.0", pr.ROOT / "CHANGELOG.md")
        self.assertIn("@__lyra_vm_write_", notes_v08)
        self.assertIn("aarch64-pc-windows-msvc", notes_v08)
        self.assertIn("standalone_table_getter", notes_v08)
        self.assertIn("v10_adversarial", notes_v08)
        self.assertIn("SHA256SUMS.txt", notes_v08)
        notes_v09 = pr.extract_release_notes("v0.9.0", pr.ROOT / "CHANGELOG.md")
        self.assertIn("@__lyra_pf_dyneq_spn", notes_v09)
        self.assertIn("aarch64-pc-windows-gnullvm", notes_v09)
        self.assertIn("--meson-native-file", notes_v09)
        self.assertIn("v11_compiler_bench", notes_v09)
        self.assertIn("SHA256SUMS.txt", notes_v09)
        notes_v10 = pr.extract_release_notes("v1.0.0", pr.ROOT / "CHANGELOG.md")
        self.assertIn("docs/stability.md", notes_v10)
        self.assertIn("v12_dsp_codec", notes_v10)
        self.assertIn("--full-lto", notes_v10)
        self.assertIn("--toolchain", notes_v10)
        self.assertIn("tracing", notes_v10)
        self.assertIn("SHA256SUMS.txt", notes_v10)
        notes_v11 = pr.extract_release_notes("v1.1.0", pr.ROOT / "CHANGELOG.md")
        self.assertIn("--vm-threaded-dispatch", notes_v11)
        self.assertIn("eval_trace_devirt.py", notes_v11)
        self.assertIn("hot_loop_indirect_call", notes_v11)
        self.assertIn("small_constants", notes_v11)
        self.assertIn("catchswitch", notes_v11)
        self.assertIn("SHA256SUMS.txt", notes_v11)
        notes_v111 = pr.extract_release_notes("v1.1.1", pr.ROOT / "CHANGELOG.md")
        self.assertIn("SwitchDense", notes_v111)
        self.assertIn("DispatchRowPtr", notes_v111)
        self.assertIn("SHA256SUMS.txt", notes_v111)
        notes_v120 = pr.extract_release_notes("v1.2.0", pr.ROOT / "CHANGELOG.md")
        self.assertIn("Klimov–Shamir", notes_v120)
        self.assertIn("EmitBlindedDualCheck", notes_v120)
        self.assertIn("icmp_ordered_encoded", notes_v120)
        self.assertIn("SHA256SUMS.txt", notes_v120)
        notes_v130 = pr.extract_release_notes("v1.3.0", pr.ROOT / "CHANGELOG.md")
        self.assertIn("v13_telemetry_router", notes_v130)
        self.assertIn("1.101.0", notes_v130)
        self.assertIn("barrel shifts", notes_v130)
        self.assertIn("auth_forgery_blocked", notes_v130)
        self.assertIn("SHA256SUMS.txt", notes_v130)
        notes_v140 = pr.extract_release_notes("v1.4.0", pr.ROOT / "CHANGELOG.md")
        self.assertIn("audit_fingerprint.py", notes_v140)
        self.assertIn("dispatched_branches", notes_v140)
        self.assertIn("SuperDag", notes_v140)
        self.assertIn("SHA256SUMS.txt", notes_v140)
        notes_v150 = pr.extract_release_notes("v1.5.0", pr.ROOT / "CHANGELOG.md")
        self.assertIn("--whole-program-lto", notes_v150)
        self.assertIn("--vm-shared-engine", notes_v150)
        self.assertIn("R_mid", notes_v150)
        self.assertIn("hot_i128", notes_v150)
        self.assertIn("SHA256SUMS.txt", notes_v150)
        notes_v160 = pr.extract_release_notes("v1.6.0", pr.ROOT / "CHANGELOG.md")
        self.assertIn("implicit_flow_args", notes_v160)
        self.assertIn("mixed_width_sites", notes_v160)
        self.assertIn("tracelift_causal_slice_break", notes_v160)
        self.assertIn("grade_multi_run_responses", notes_v160)
        self.assertIn("cleanuppad", notes_v160)
        self.assertIn("sbom.spdx.json", notes_v160)
        self.assertIn("SHA256SUMS.txt", notes_v160)

    def test_macros_version_parity_and_idempotent_publish_probe(self):
        root_meta, macros_meta = pr.validate_version_parity()
        self.assertEqual(root_meta["package_name"], "lyra-ir")
        self.assertEqual(macros_meta["package_name"], "lyra-macros")
        self.assertEqual(root_meta["version"], macros_meta["version"])
        self.assertEqual(macros_meta["license"], "MIT OR Apache-2.0")

        class FakeResp:
            def __init__(self, status, body):
                self.status = status
                self._body = body.encode("utf-8")

            def read(self):
                return self._body

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        self.assertTrue(
            pr.is_crate_version_published(
                "lyra-macros",
                "0.5.0",
                opener=lambda req, timeout=30: FakeResp(200, '{"version":{"num":"0.5.0"}}'),
            )
        )
        self.assertFalse(
            pr.is_crate_version_published(
                "lyra-macros",
                "0.6.0",
                opener=lambda req, timeout=30: (_ for _ in ()).throw(
                    urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, None)
                ),
            )
        )


if __name__ == "__main__":
    unittest.main()
