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
        for preset in ("balanced", "balanced-vm", "max-advanced", "max-nonlinear", "vm-hardened"):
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
            if preset in ("balanced-vm", "max-advanced", "max-nonlinear", "vm-hardened"):
                require("virtualize" in seen, f"{preset}: expected virtualize pass in {seen}")
                if preset == "balanced-vm":
                    require("control-flow-flatten" not in seen,
                            f"balanced-vm unexpectedly enabled flattening: {seen}")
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

        # --preset balanced-vm (--vm-skip-loops) keeps natural loops and in-loop callees native
        # while virtualizing loop-free control functions in the same module.
        loop_ir = directory / "loop_vs_cold.ll"
        loop_ir.write_text(
            "define internal i32 @in_loop_leaf(i32 %x) noinline {\n"
            "entry:\n"
            "  %a = xor i32 %x, 1650317971\n"
            "  %b = add i32 %a, 2971215073\n"
            "  %c = mul i32 %b, 2654435761\n"
            "  ret i32 %c\n"
            "}\n"
            "define i32 @hot_loop_fn(i32 %seed, i32 %n) {\n"
            "entry:\n"
            "  %z = icmp eq i32 %n, 0\n"
            "  br i1 %z, label %done, label %loop\n"
            "loop:\n"
            "  %i = phi i32 [ 0, %entry ], [ %ni, %loop ]\n"
            "  %acc = phi i32 [ %seed, %entry ], [ %nacc, %loop ]\n"
            "  %s = call i32 @in_loop_leaf(i32 %acc)\n"
            "  %nacc = xor i32 %s, %i\n"
            "  %ni = add i32 %i, 1\n"
            "  %c = icmp ult i32 %ni, %n\n"
            "  br i1 %c, label %loop, label %done\n"
            "done:\n"
            "  %out = phi i32 [ %seed, %entry ], [ %nacc, %loop ]\n"
            "  ret i32 %out\n"
            "}\n"
            "define i32 @cold_gate(i64 %k) {\n"
            "entry:\n"
            "  %a = xor i64 %k, 11400714819323198485\n"
            "  %b = mul i64 %a, 7046029254386353131\n"
            "  %eq = icmp eq i64 %b, 11190917226401535503\n"
            "  %res = select i1 %eq, i32 1, i32 0\n"
            "  ret i32 %res\n"
            "}\n",
            encoding="utf-8",
        )
        loop_out = directory / "loop_vs_cold.balanced_vm.ll"
        prev = runner.env.get("LYRA_COVERAGE")
        runner.env["LYRA_COVERAGE"] = "1"
        try:
            stdout, stderr = runner.run(
                directory, "ir-balanced-vm-loop-skip",
                [runner.lyra, "ir", "--input", loop_ir, "--output", loop_out,
                 "--preset", "balanced-vm", "--seed", "42"],
                cwd=directory, timeout=60, capture=True,
            )
        finally:
            if prev is None:
                runner.env.pop("LYRA_COVERAGE", None)
            else:
                runner.env["LYRA_COVERAGE"] = prev
        text = (stdout + b"\n" + stderr).decode("utf-8", errors="replace")
        vm_rows = [json.loads(line.removeprefix("LYRA_COVERAGE "))
                   for line in text.splitlines()
                   if line.startswith("LYRA_COVERAGE ")
                   and json.loads(line.removeprefix("LYRA_COVERAGE ")).get("pass") == "virtualize"]
        require(len(vm_rows) == 1, f"expected 1 virtualize coverage row, got {vm_rows}")
        require(vm_rows[0].get("skipped_loop_functions") == 2 and vm_rows[0].get("transformed") == 1,
                f"expected 2 loop/callee skips and 1 VM transform: {vm_rows[0]}")
        out_text = loop_out.read_text(encoding="utf-8")
        require("lyra.vm.opaque_dispatch" in out_text, "expected cold_gate to be virtualized")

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
        plain_outputs = {}
        for kind in ("direct", "static", "shared"):
            plain_out, plain_err = runner.run(
                directory, f"run-plain-{kind}",
                [plain_build / "bin" / ("consumer_" + kind + EXE)],
                cwd=directory, timeout=30, capture=True,
            )
            plain_out = plain_out.replace(b"\r\n", b"\n")
            require(not plain_err, f"{kind}: unexpected plain stderr")
            require(re.fullmatch(rb"clang native: \d+ revision=\d+\n", plain_out),
                    f"{kind}: unexpected plain output {plain_out!r}")
            plain_outputs[kind] = plain_out
        plain_bin = (plain_build / "bin" / ("consumer_direct" + EXE)).read_bytes()

        # Qualify all three production presets through `lyra cmake` across direct/static/shared.
        preset_specs = (
            ("balanced", ("mba-advanced", "constant-blind-fp", "constant-blind-icmp"), False, False),
            ("balanced-vm", ("mba-advanced", "virtualize", "vm-opaque-dispatch", "vm-skip-loops"), True, True),
            ("vm-hardened", ("virtualize", "vm-opaque-dispatch", "vm-handler-nonlinear", "constant-blind-icmp"), True, False),
        )
        prev_cov = runner.env.get("LYRA_COVERAGE")
        runner.env["LYRA_COVERAGE"] = "1"
        try:
            for preset_name, expected_passes, expect_vm, expect_skip_loops in preset_specs:
                preset_build = directory / f"obf-{preset_name}-build"
                stdout, stderr = runner.run(
                    directory, f"cmake-{preset_name}",
                    [runner.lyra, "cmake", "--source", src_copy, "--build", preset_build,
                     "--preset", preset_name, "--seed", "42", "--jobs", "2", "--", *extra_cmake],
                    cwd=directory, timeout=240, capture=True,
                )
                profile_file = preset_build / ".lyra-cmake-profile.json"
                require(profile_file.is_file(),
                        f"{preset_name}: expected lyra cmake to write .lyra-cmake-profile.json")
                profile_data = json.loads(profile_file.read_text(encoding="utf-8"))
                require(profile_data["version"] == 1 and profile_data["seed"] == 42,
                        f"{preset_name}: unexpected profile metadata: {profile_data}")
                for pass_name in expected_passes:
                    require(pass_name in profile_data["passes"],
                            f"{preset_name}: missing {pass_name} in generated profile {profile_data['passes']}")
                cov_text = (stdout + b"\n" + stderr).decode("utf-8", errors="replace")
                vm_rows = []
                for raw_line in cov_text.splitlines():
                    line = raw_line.strip()
                    if line.startswith("LYRA_COVERAGE "):
                        row = json.loads(line.removeprefix("LYRA_COVERAGE "))
                        if row.get("pass") == "virtualize":
                            vm_rows.append(row)
                if expect_vm:
                    require(vm_rows and sum(int(r.get("transformed", 0)) for r in vm_rows) > 0,
                            f"{preset_name}: expected positive VM coverage across CMake build: {vm_rows}")
                    total_skips = sum(int(r.get("skipped_loop_functions", 0)) for r in vm_rows)
                    if expect_skip_loops:
                        require(total_skips > 0,
                                f"{preset_name}: expected --vm-skip-loops skips > 0, got {vm_rows}")
                    else:
                        require(total_skips == 0,
                                f"{preset_name}: unexpected loop skips without --vm-skip-loops: {vm_rows}")
                else:
                    require(not vm_rows, f"{preset_name}: unexpectedly ran virtualize: {vm_rows}")

                for kind in ("direct", "static", "shared"):
                    obf_out, obf_err = runner.run(
                        directory, f"run-{preset_name}-{kind}",
                        [preset_build / "bin" / ("consumer_" + kind + EXE)],
                        cwd=directory, timeout=30, capture=True,
                    )
                    obf_out = obf_out.replace(b"\r\n", b"\n")
                    require(not obf_err, f"{preset_name}/{kind}: unexpected stderr")
                    require(obf_out == plain_outputs[kind],
                            f"{preset_name}/{kind}: obfuscated output {obf_out!r} != plain {plain_outputs[kind]!r}")

                obf_bin = (preset_build / "bin" / ("consumer_direct" + EXE)).read_bytes()
                require(obf_bin != plain_bin,
                        f"lyra cmake {preset_name} output matched no-pass binary")
        finally:
            if prev_cov is None:
                runner.env.pop("LYRA_COVERAGE", None)
            else:
                runner.env["LYRA_COVERAGE"] = prev_cov

    runner.case("presets-cmake/cmake-end-to-end", test_cmake_end_to_end)
