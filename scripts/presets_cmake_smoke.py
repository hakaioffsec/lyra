# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Native qualification for built-in --preset profiles and the `lyra cmake` subcommand."""

import json
import os
import re
import shutil
import subprocess

from ci_smoke import EXE, ROOT, require


def run_suite(runner):
    ir_fixture = ROOT / "tests/opaque_predicates.ir"
    cmake_src = ROOT / "tests/clang_project"

    def test_preset_cli_and_ir(directory):
        for preset in ("balanced", "max-advanced", "max-nonlinear", "vm-hardened"):
            out_ll = directory / f"{preset}.ll"
            prev = runner.env.get("LYRA_COVERAGE")
            runner.env["LYRA_COVERAGE"] = "1"
            try:
                stdout, stderr = runner.run(
                    directory, f"ir-{preset}",
                    [runner.lyra, "ir", "--input", ir_fixture, "--output", out_ll,
                     "--preset", preset, "--seed", "42"],
                    cwd=directory, timeout=60, capture=True,
                )
            finally:
                if prev is None:
                    runner.env.pop("LYRA_COVERAGE", None)
                else:
                    runner.env["LYRA_COVERAGE"] = prev
            text = (stdout + b"\n" + stderr).decode("utf-8", errors="replace")
            rows = [json.loads(line.removeprefix("LYRA_COVERAGE "))
                    for line in text.splitlines() if line.startswith("LYRA_COVERAGE ")]
            seen = {r["pass"] for r in rows}
            require("constant-blind" in seen and "string-enc" in seen,
                    f"{preset}: missing expected core passes in {seen}")
            if preset in ("max-advanced", "max-nonlinear", "vm-hardened"):
                require("virtualize" in seen, f"{preset}: expected virtualize pass in {seen}")
            else:
                require("virtualize" not in seen and "control-flow-flatten" not in seen,
                        f"balanced preset unexpectedly enabled VM/flattening: {seen}")
            require(out_ll.is_file() and out_ll.stat().st_size > 0, f"{preset}: missing output IR")

        # Conflicting preset + MBA flag must fail without creating output.
        bad_out = directory / "conflict.ll"
        proc = subprocess.run(
            [str(runner.lyra), "ir", "--input", str(ir_fixture), "--output", str(bad_out),
             "--preset", "max-advanced", "--mba-nonlinear"],
            cwd=directory, env=runner.env, capture_output=True, text=True, timeout=30,
        )
        require(proc.returncode != 0, "expected --preset max-advanced + --mba-nonlinear to fail")
        require(not bad_out.exists(), "conflicting preset invocation must not create output")

    runner.case("presets-cmake/ir-presets", test_preset_cli_and_ir)

    def test_cmake_reject_invalid(directory):
        bad_src = directory / "not-cmake"
        bad_src.mkdir()
        bad_build = directory / "bad-build"
        proc = subprocess.run(
            [str(runner.lyra), "cmake", "--source", str(bad_src), "--build", str(bad_build),
             "--preset", "balanced", "--seed", "42"],
            cwd=directory, env=runner.env, capture_output=True, text=True, timeout=30,
        )
        require(proc.returncode != 0, "expected lyra cmake without CMakeLists.txt to fail")
        require(not bad_build.exists(), "failed lyra cmake validation must not create build dir")

    runner.case("presets-cmake/cmake-reject-invalid", test_cmake_reject_invalid)

    if shutil.which("cmake") is None:
        return

    def test_cmake_end_to_end(directory):
        src_copy = directory / "src"
        shutil.copytree(cmake_src, src_copy)
        plain_build = directory / "plain-build"
        obf_build = directory / "obf-build"

        extra_cmake = []
        if os.name == "nt":
            extra_cmake = [
                "-DCMAKE_C_FLAGS_RELEASE=/O1 /Z7",
                "-DCMAKE_CXX_FLAGS_RELEASE=/O1 /Z7",
                "-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreadedDLL",
            ]
        elif runner.env.get("SDKROOT"):
            extra_cmake = [f"-DCMAKE_OSX_SYSROOT={runner.env['SDKROOT']}"]

        # Baseline no-pass build through lyra cmake
        runner.run(
            directory, "cmake-plain",
            [runner.lyra, "cmake", "--source", src_copy, "--build", plain_build,
             "--seed", "42", "--jobs", "2", "--", *extra_cmake],
            cwd=directory, timeout=240,
        )
        # Obfuscated balanced preset build through lyra cmake
        runner.run(
            directory, "cmake-balanced",
            [runner.lyra, "cmake", "--source", src_copy, "--build", obf_build,
             "--preset", "balanced", "--seed", "42", "--jobs", "2", "--", *extra_cmake],
            cwd=directory, timeout=240,
        )
        profile_file = obf_build / ".lyra-cmake-profile.json"
        require(profile_file.is_file(), "expected lyra cmake to write .lyra-cmake-profile.json")
        profile_data = json.loads(profile_file.read_text(encoding="utf-8"))
        require(profile_data["version"] == 1 and profile_data["seed"] == 42
                and "mba-advanced" in profile_data["passes"]
                and "constant-blind-fp" in profile_data["passes"]
                and "constant-blind-icmp" in profile_data["passes"],
                f"unexpected generated CMake profile: {profile_data}")

        for kind in ("direct", "static", "shared"):
            plain_out, plain_err = runner.run(
                directory, f"run-plain-{kind}",
                [plain_build / "bin" / ("consumer_" + kind + EXE)],
                cwd=directory, timeout=30, capture=True,
            )
            obf_out, obf_err = runner.run(
                directory, f"run-obf-{kind}",
                [obf_build / "bin" / ("consumer_" + kind + EXE)],
                cwd=directory, timeout=30, capture=True,
            )
            plain_out = plain_out.replace(b"\r\n", b"\n")
            obf_out = obf_out.replace(b"\r\n", b"\n")
            require(not plain_err and not obf_err, f"{kind}: unexpected stderr")
            require(re.fullmatch(rb"clang native: \d+ revision=\d+\n", obf_out),
                    f"{kind}: unexpected output {obf_out!r}")
            require(obf_out == plain_out, f"{kind}: obfuscated output {obf_out!r} != plain {plain_out!r}")

        # Verify obfuscated executable actually differs from no-pass baseline.
        plain_bin = (plain_build / "bin" / ("consumer_direct" + EXE)).read_bytes()
        obf_bin = (obf_build / "bin" / ("consumer_direct" + EXE)).read_bytes()
        require(obf_bin != plain_bin, "lyra cmake balanced output matched no-pass binary")

    runner.case("presets-cmake/cmake-end-to-end", test_cmake_end_to_end)
