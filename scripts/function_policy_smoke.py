#!/usr/bin/env python3
# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Native restriction-only selection/profile oracles for IR, Clang and Cargo."""
import argparse
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
EXE = ".exe" if os.name == "nt" else ""
SELECTED = ["selection_selected", "selection_arithmetic", "clone_leaf"]
QUOTED = '-policy name λ "quoted"'


def require(value, message):
    if not value:
        raise RuntimeError(message)


def decode_name(name):
    if not name.startswith('"'):
        return name
    data = bytearray()
    for match in re.finditer(r'\\([0-9a-fA-F]{2})|([^\\]+)', name[1:-1]):
        data.extend(bytes([int(match[1], 16)]) if match[1] else match[2].encode())
    return data.decode("utf-8")


def functions(text):
    pattern = r'^(define\b[^\n]*@(?P<name>"(?:[^"\\]|\\[0-9a-fA-F]{2})*"|[^\s(]+)\([^\n]*\{)\n(?P<body>.*?)^}'
    return {decode_name(match["name"]): (match[1], match["body"])
            for match in re.finditer(pattern, text, re.M | re.S)}


def normalized(body):
    return re.sub(r'!\d+', '!N', body).strip()


def global_definition(text, name):
    match = re.search(r'^@' + re.escape(name) + r'\s*=.*$', text, re.M)
    require(match is not None, "missing global " + name)
    return normalized(match[0])


def profile(path, passes, names=SELECTED, excludes=(), seed=42):
    path.write_text(json.dumps({"version": 1, "seed": seed, "passes": passes,
                               "include-functions": list(names), "exclude-functions": list(excludes)},
                              ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


class PolicySuite:
    def __init__(self, runner):
        self.runner = runner
        self.original = None
        self.text = None
        self.explicit = None

    def run(self, directory, label, command, **kwargs):
        return self.runner.run(directory, label, command, timeout=120, **kwargs)

    def prepare(self, directory):
        source = directory / "source.ll"
        source.write_text((ROOT / "tests/function_policy.ir").read_text().replace(
            "__LYRA_TARGET__", self.runner.target))
        self.original = directory / "original.ll"
        self.run(directory, "canonical-input", [self.runner.llvm_bin / ("opt" + EXE),
                 "--non-global-value-max-name-size=-1", "-passes=verify", "-S", source, "-o", self.original])
        self.text = self.original.read_text()
        self.execute(directory, self.original)

    def execute(self, directory, ir):
        toolchain = self.runner.import_toolchain(directory)
        artifact = self.runner.native_build(directory, ir, optimize=True, toolchain=toolchain)
        self.run(directory, "native-oracle", [artifact])

    def assert_exclusions(self, text, *, policy):
        before, after = functions(self.text), functions(text)
        excluded = ["selection_source_excluded"]
        if policy:
            excluded += ["selection_excluded", "main"]
        for name in excluded:
            require(name in after and normalized(before[name][1]) == normalized(after[name][1]),
                    "excluded function changed: " + name)
        protected = ["source_excluded_values"]
        if policy:
            protected += ["shared_values", "shared_text"]
        for name in protected:
            require(global_definition(self.text, name) == global_definition(text, name),
                    "protected storage changed: " + name)
        attributes = dict(re.findall(r'^attributes #(\d+) = \{(.*?)\}$', text, re.M))
        for name in ("selection_source_excluded", "selection_excluded", "main"):
            header = after[name][0]
            expanded = header + " ".join(attributes[n] for n in re.findall(r'#(\d+)', header))
            require(('"lyra.no_obfuscate"' in expanded) == (name == "selection_source_excluded"),
                    "source opt-out lost or temporary function marker leaked: " + name)
        require(not re.search(r'^@[^\n]*!lyra\.no_obfuscate\b', text, re.M),
                "temporary protected-global metadata leaked")

    def transform(self, directory, passes, *, policy=True, config=False, excludes=()):
        output = directory / "output.ll"
        command = [self.runner.lyra, "ir", "--input", self.original, "--output", output]
        if config:
            configuration = directory / "profile with spaces.json"
            profile(configuration, passes, excludes=excludes)
            command += ["--profile", configuration]
        else:
            command += ["--seed", "42", *["--" + name for name in passes]]
            if policy:
                command += [argument for name in SELECTED for argument in ("--include-function", name)]
                command += [argument for name in excludes for argument in ("--exclude-function", name)]
        self.run(directory, "transform", command)
        text = output.read_text()
        self.assert_exclusions(text, policy=policy)
        self.execute(directory, output)
        return text

    def body_control(self, directory):
        text = self.transform(directory, ["constant-blind"], policy=False)
        require(normalized(functions(text)["selection_excluded"][1]) != normalized(
            functions(self.text)["selection_excluded"][1]), "unfiltered control did not transform the ordinary neighbor")

    def selected_body(self, directory, config=False):
        text = self.transform(directory, ["mba-advanced", "constant-blind"], config=config)
        require(normalized(functions(text)["selection_arithmetic"][1]) != normalized(
            functions(self.text)["selection_arithmetic"][1]), "selected arithmetic witness did not change")
        if config:
            require(text == self.explicit, "profile differs from equivalent explicit options and seed")
        else:
            self.explicit = text

    def additive_override(self, directory):
        configuration = directory / "base profile.json"
        profile(configuration, ["constant-blind"], seed=0)
        output = directory / "output.ll"
        self.run(directory, "transform", [self.runner.lyra, "ir", "--input", self.original,
                 "--output", output, "--profile", configuration, "--mba-advanced", "--seed", "42"])
        text = output.read_text()
        require(text == self.explicit, "CLI additions or explicit seed failed to override the profile base")
        self.assert_exclusions(text, policy=True)
        self.execute(directory, output)

    def exclusion_priority(self, directory):
        text = self.transform(directory, ["constant-blind"], excludes=["selection_arithmetic"])
        before, after = functions(self.text), functions(text)
        require(normalized(before["selection_arithmetic"][1]) == normalized(after["selection_arithmetic"][1]),
                "include won over an explicit exclusion")
        require(normalized(before["selection_selected"][1]) != normalized(after["selection_selected"][1]),
                "independent selected function was incorrectly excluded")

    def data_control(self, directory, pass_name, global_name):
        text = self.transform(directory, [pass_name], policy=False)
        require(global_definition(text, global_name) != global_definition(self.text, global_name),
                "unfiltered storage control did not change: " + global_name)

    def selected_data(self, directory, pass_name, global_name):
        text = self.transform(directory, [pass_name])
        require(global_definition(text, global_name) != global_definition(self.text, global_name),
                "selected-only storage was over-excluded: " + global_name)

    def clone_control(self, directory):
        text = self.transform(directory, ["function-clone"], policy=False)
        before, after = functions(self.text), functions(text)
        added = set(after) - set(before)
        require(len(added) == 1 and set(before) <= set(after),
                "unfiltered clone control did not produce its real clone")
        clone = added.pop()
        require(normalized(after[clone][1]) != normalized(before["clone_leaf"][1]),
                "unfiltered clone control did not diversify the clone")
        require("@" + clone + "(" in after["selection_selected"][1],
                "unfiltered clone control did not execute the diversified clone")

    def clone_boundary(self, directory):
        text = self.transform(directory, ["function-clone"])
        require(set(functions(text)) == set(functions(self.text)), "clone crossed an excluded caller boundary")
        require(normalized(functions(text)["clone_leaf"][1]) == normalized(functions(self.text)["clone_leaf"][1]),
                "rejected clone candidate was mutated")

    def vm_boundary(self, directory, superinstructions=False):
        configuration = directory / "vm-policy.json"
        profile(configuration, ["virtualize", *(["vm-superinstructions"] if superinstructions else [])],
                names=["selection_arithmetic"])
        output = directory / "output.ll"
        self.run(directory, "transform", [self.runner.lyra, "ir", "--input", self.original,
                 "--output", output, "--profile", configuration])
        text = output.read_text()
        self.assert_exclusions(text, policy=True)
        require('"lyra.vm"' in text and normalized(functions(text)["selection_arithmetic"][1]) !=
                normalized(functions(self.text)["selection_arithmetic"][1]), "selected VM body stayed native")
        self.execute(directory, output)

    def invalid_profiles(self, directory):
        output = directory / "sentinel.ll"
        sentinel = b"existing output must survive\x00\xff\n"
        bad = [
            '{"version":3,"seed":0,"passes":[]}',
            '{"version":1,"seed":0,"passes":[],"preset":"balanced"}',
            '{"version":1,"seed":0,"passes":[],"overrides":[]}',
            '{"version":1,"seed":0,"passes":["mba","mba-advanced"]}',
            '{"version":1,"seed":0,"passes":["vm-superinstructions"]}',
            '{"version":1,"version":1,"seed":0,"passes":[]}',
            '{"version":1,"seed":0,"passes":[],"unknown":true}',
            '{"version":1,"seed":0,"passes":[],"include-functions":["bad\\u0000name"]}',
            '{"version":2,"seed":0,"overrides":[{"functions":[]}]}',
            '{"version":2,"seed":0,"overrides":[{"functions":["a"]},{"functions":["a"]}]}',
            '{"version":2,"seed":0,"passes":["virtualize"],"vm-max-functions":17}',
        ]
        for index, body in enumerate(bad):
            configuration = directory / f"invalid-{index}.json"
            configuration.write_text(body)
            output.write_bytes(sentinel)
            _, stderr = self.run(directory, f"invalid-{index}", [self.runner.lyra, "ir", "--input", directory / "absent.ll",
                     "--output", output, "--profile", configuration], expected_codes=(1, 2), capture=True)
            require(b"read textual LLVM IR" not in stderr and b"absent.ll" not in stderr,
                    "invalid profile reached IR input access before validation")
            require(output.read_bytes() == sentinel, "invalid profile changed existing output")
        configuration = directory / "alias.json"
        profile(configuration, ["constant-blind"])
        original = configuration.read_bytes()
        self.run(directory, "config-output-alias", [self.runner.lyra, "ir", "--input", self.original,
                 "--output", configuration, "--profile", configuration], expected_codes=(1, 2))
        require(configuration.read_bytes() == original, "profile/output alias damaged configuration")

    def frontend_evidence(self, original, transformed, names):
        before, after = functions(original), functions(transformed)
        require(normalized(before["policy_excluded"][1]) == normalized(after["policy_excluded"][1]),
                "frontend policy changed the excluded function")
        for name in names:
            require(name in before and name in after and normalized(before[name][1]) != normalized(after[name][1]),
                    "frontend did not transform selected witness " + name)

    def clang(self, directory, language):
        driver = self.runner.llvm_bin / (("clang++" if language == "c++" else "clang") + EXE)
        configuration = directory / "compiler profile.json"
        profile(configuration, ["mba-advanced", "constant-blind"], names=["policy_selected"])
        obj = directory / "selected object.o"
        toolchain = self.runner.import_toolchain(directory)
        self.run(directory, "compile", [self.runner.lyra, "cc", "--profile", configuration, "--keep-temps", "--",
                 driver, *toolchain, "-x", language, "-O1", "-c", ROOT / "tests/function_policy.c", "-o", obj])
        originals = list(directory.rglob("original.ll"))
        transformed = list(directory.rglob("transformed.ll"))
        require(len(originals) == len(transformed) == 1, "missing unique Clang policy intermediates")
        self.frontend_evidence(originals[0].read_text(), transformed[0].read_text(), ["policy_selected"])
        artifact = directory / ("policy-consumer" + EXE)
        self.run(directory, "link", [driver, *toolchain, obj, "-o", artifact])
        stdout, stderr = self.run(directory, "runtime", [artifact], capture=True)
        require(stdout.replace(b"\r\n", b"\n") == b"function policy: ok\n" and not stderr,
                "Clang policy native oracle failed")

    def cargo_cleanup(self, directory, configured=False):
        project = directory / "project with spaces"
        shutil.copytree(ROOT / "tests/function_policy_project", project, ignore=shutil.ignore_patterns("target", ".git"))
        cleanup = directory / "configured target with spaces" if configured else project / "target"
        cleanup.mkdir()
        configuration = cleanup / "profile.json"
        profile(configuration, ["constant-blind"], names=["policy_selected"])
        original = configuration.read_bytes()
        canary = cleanup / "keep.txt"
        canary.write_bytes(b"cleanup sentinel")
        output = directory / ("existing-output" + EXE)
        output.write_bytes(b"output sentinel")
        previous = self.runner.env.get("CARGO_TARGET_DIR")
        if configured:
            self.runner.env["CARGO_TARGET_DIR"] = str(cleanup)
        else:
            self.runner.env.pop("CARGO_TARGET_DIR", None)
        try:
            _, stderr = self.run(directory, "reject-profile-cleanup", [
                self.runner.lyra, "--project", project, "--target", self.runner.target,
                "--output", output, "--profile", configuration], cwd=project,
                expected_codes=(1, 2), capture=True)
        finally:
            if previous is None:
                self.runner.env.pop("CARGO_TARGET_DIR", None)
            else:
                self.runner.env["CARGO_TARGET_DIR"] = previous
        require(b"cleanup directory" in stderr, "unsafe profile failed outside the Cargo cleanup guard")
        require(configuration.read_bytes() == original and canary.read_bytes() == b"cleanup sentinel",
                "Cargo cleanup deleted or changed profile inputs")
        require(output.read_bytes() == b"output sentinel", "cleanup rejection changed delivered output")

    def cargo(self, directory):
        project = directory / "project with spaces"
        shutil.copytree(ROOT / "tests/function_policy_project", project, ignore=shutil.ignore_patterns("target", ".git"))
        configuration = directory / "Rust profile with spaces.json"
        profile(configuration, ["mba-advanced", "constant-blind"], names=["policy_selected", QUOTED])
        artifact = directory / ("policy-probe" + EXE)
        self.run(directory, "build", [self.runner.lyra, "--project", project, "--target", self.runner.target,
                 "--output", artifact, "--profile", configuration, "--keep-temps"], cwd=project)
        originals = list((project / "target" / self.runner.target / "release").rglob("function_policy_probe*.ll"))
        transformed = list((directory / "tmp").rglob("function_policy_probe.obf.ll"))
        require(len(originals) == len(transformed) == 1, "missing unique Cargo policy intermediates")
        self.frontend_evidence(originals[0].read_text(), transformed[0].read_text(), ["policy_selected", QUOTED])
        stdout, stderr = self.run(directory, "runtime", [artifact], capture=True)
        require(stdout.replace(b"\r\n", b"\n") == b"function policy: ok\n" and not stderr,
                "Cargo policy native oracle failed")

    def layered_v2_ir(self, directory):
        configuration = directory / "layered-v2.json"
        configuration.write_text(json.dumps({
            "version": 2,
            "seed": 42,
            "preset": "balanced",
            "include-functions": ["selection_selected", "selection_arithmetic", "selection_excluded"],
            "exclude-functions": ["selection_excluded"],
            "overrides": [
                {
                    "functions": ["selection_arithmetic", "selection_excluded"],
                    "preset": "vm-hardened",
                    "vm-max-functions": 6,
                }
            ],
        }))
        output = directory / "output.ll"
        self.run(directory, "transform", [self.runner.lyra, "ir", "--input", self.original,
                 "--output", output, "--profile", configuration])
        text = output.read_text()
        self.assert_exclusions(text, policy=True)
        after = functions(text)
        before = functions(self.text)
        require('"lyra.vm"' in text, "layered v2 override did not virtualize targeted function")
        require("selection_arithmetic" in after and
                normalized(after["selection_arithmetic"][1]) != normalized(before["selection_arithmetic"][1]),
                "layered v2 override did not transform selection_arithmetic")
        require("selection_selected" in after and
                normalized(after["selection_selected"][1]) != normalized(before["selection_selected"][1]),
                "layered v2 base tier did not transform selection_selected")
        require('"lyra.vm"' not in after["selection_selected"][0],
                "layered v2 base tier unexpectedly virtualized selection_selected")
        self.execute(directory, output)

    def layered_v2_cargo(self, directory):
        project = directory / "layered cargo project"
        shutil.copytree(ROOT / "tests/function_policy_project", project, ignore=shutil.ignore_patterns("target", ".git"))
        configuration = directory / "layered-cargo-v2.json"
        configuration.write_text(json.dumps({
            "version": 2,
            "seed": 42,
            "preset": "balanced",
            "exclude-functions": ["policy_excluded"],
            "overrides": [
                {
                    "functions": ["policy_selected", QUOTED],
                    "preset": "vm-hardened",
                    "vm-max-functions": 6,
                }
            ],
        }))
        artifact = directory / ("layered-probe" + EXE)
        self.run(directory, "build", [self.runner.lyra, "--project", project, "--target", self.runner.target,
                 "--output", artifact, "--profile", configuration, "--keep-temps"], cwd=project)
        originals = list((project / "target" / self.runner.target / "release").rglob("function_policy_probe*.ll"))
        transformed = list((directory / "tmp").rglob("function_policy_probe.obf.ll"))
        require(len(originals) == len(transformed) == 1, "missing unique Cargo layered-v2 intermediates")
        self.frontend_evidence(originals[0].read_text(), transformed[0].read_text(), ["policy_selected", QUOTED])
        stdout, stderr = self.run(directory, "runtime", [artifact], capture=True)
        require(stdout.replace(b"\r\n", b"\n") == b"function policy: ok\n" and not stderr,
                "Cargo layered-v2 native oracle failed")

    def inspect_ir_and_clang(self, directory):
        starter = directory / "starter-ir.json"
        stdout, stderr = self.run(
            directory, "inspect-ir",
            [self.runner.lyra, "inspect", "--input", self.original,
             "--json", "--seed", "42", "--emit-profile", starter],
            capture=True,
        )
        require(not stderr, f"unexpected stderr from lyra inspect --input: {stderr!r}")
        report = json.loads(stdout.decode("utf-8"))
        require(report["schema_version"] == 1, f"unexpected inspect schema: {report}")
        by_name = {row["name"]: row for row in report["functions"]}
        require("selection_source_excluded" in by_name and by_name["selection_source_excluded"]["has_no_obfuscate"],
                "lyra inspect missed source lyra.no_obfuscate attribute")
        require(not by_name["selection_source_excluded"]["vm_hardened_eligible"],
                "lyra inspect marked source-excluded function VM-eligible")
        require(len(report["recommended_vm_override_functions"]) > 0,
                "lyra inspect produced no VM override recommendations on function_policy.ir")
        require(starter.is_file(), "lyra inspect --emit-profile did not create starter profile")

        # Round-trip the emitted starter v2 profile through `lyra ir` + native oracle.
        out_ll = directory / "inspect-roundtrip.ll"
        self.run(directory, "inspect-roundtrip",
                 [self.runner.lyra, "ir", "--input", self.original,
                  "--output", out_ll, "--profile", starter])
        self.execute(directory, out_ll)

        # Inspect single-TU C compilation at -Os (verifies bounded-loop balanced-vm heuristic + read-only Clang IR).
        driver = self.runner.llvm_bin / ("clang" + EXE)
        toolchain = self.runner.import_toolchain(directory)
        clang_starter = directory / "starter-clang.json"
        ghost_obj = directory / "must-not-be-created.o"
        c_stdout, c_stderr = self.run(
            directory, "inspect-clang",
            [self.runner.lyra, "inspect", "--json", "--seed", "42",
             "--emit-profile", clang_starter, "--",
             driver, *toolchain, "-Os", "-c", ROOT / "tests/heldout_analysis/protocol.c",
             "-o", ghost_obj],
            capture=True,
        )
        require(not c_stderr, f"unexpected stderr from lyra inspect -- clang: {c_stderr!r}")
        require(not ghost_obj.exists(), "lyra inspect -- clang unexpectedly created compiler object output")
        c_report = json.loads(c_stdout.decode("utf-8"))
        c_by_name = {row["name"]: row for row in c_report["functions"]}
        require("proto_dynamic_handshake" in c_by_name
                and c_by_name["proto_dynamic_handshake"]["balanced_vm_eligible"]
                and c_by_name["proto_dynamic_handshake"]["loop_kind"] in ("bounded_small", "none"),
                f"expected proto_dynamic_handshake balanced-vm eligible: {c_by_name.get('proto_dynamic_handshake')}")
        require("proto_cipher_round" in c_by_name
                and c_by_name["proto_cipher_round"]["loop_kind"] == "unbounded_or_nested"
                and not c_by_name["proto_cipher_round"]["balanced_vm_eligible"],
                f"expected proto_cipher_round loop-hot: {c_by_name.get('proto_cipher_round')}")
        recs = set(c_report["recommended_vm_override_functions"])
        # On x86-64 -Os, Clang may expand 28-byte memcmp in proto_verify_token
        # to i128 before Lyra's constant-blind-memeq stage runs, whereas
        # proto_dispatch_tag and proto_dynamic_handshake stay pure i32/i64 on
        # every target architecture.
        require({"proto_dispatch_tag", "proto_dynamic_handshake"}.issubset(recs)
                and "proto_cipher_round" not in recs,
                f"unexpected protocol.c recommendations: {recs}")
        require("proto_verify_token" in c_by_name,
                f"expected proto_verify_token in inspect report: {list(c_by_name)}")
        require(clang_starter.is_file(), "lyra inspect -- clang did not create starter profile")

    def inspect_cargo_project(self, directory):
        ws = directory / "ws"
        shutil.copytree(
            ROOT / "tests" / "test_workspace_project",
            ws,
            ignore=shutil.ignore_patterns("target", ".git"),
        )
        require(not (ws / "target").exists(), "workspace fixture unexpectedly had target/")
        starter = directory / "starter-cargo.json"
        stdout, stderr = self.run(
            directory, "inspect-cargo",
            [self.runner.lyra, "inspect", "--project", ws,
             "--json", "--seed", "42", "--emit-profile", starter],
            capture=True,
        )
        require(not stderr, f"unexpected stderr from lyra inspect --project: {stderr!r}")
        require(not (ws / "target").exists(),
                "lyra inspect --project unexpectedly mutated project target/ directory")
        report = json.loads(stdout.decode("utf-8"))
        require(report["schema_version"] == 1 and report["mode"] == "cargo-project",
                f"unexpected Cargo inspect report metadata: {report.get('mode')}")
        mod_labels = {m["label"] for m in report["modules"]}
        require({"hyphen_app", "hyphen_lib"}.issubset(mod_labels),
                f"expected both workspace crates in inspect modules: {mod_labels}")
        require(report["summary"]["total_defined_functions"] > 0,
                "expected defined functions from workspace inspect")
        require(isinstance(report["skip_reason_counts"], dict),
                "expected skip_reason_counts map in inspect JSON")
        for row in report["functions"]:
            require(row["estimated_vm_cost_tier"] in ("low", "medium", "high", "excluded"),
                    f"invalid cost tier in row: {row}")
        require(starter.is_file(), "lyra inspect --project did not emit starter v2 profile")

        # Round-trip the emitted starter v2 profile into a real Cargo build + native execution.
        artifact = directory / ("ws-roundtrip" + EXE)
        self.run(
            directory, "inspect-cargo-roundtrip",
            [self.runner.lyra, "--project", ws, "--bin", "hyphen-app",
             "--obfuscate-crate", "hyphen-app", "--obfuscate-crate", "hyphen-lib",
             "--profile", starter, "--output", artifact],
        )
        run_out, run_err = self.run(directory, "inspect-cargo-run", [artifact], capture=True)
        require(run_out and not run_err,
                f"workspace round-trip execution failed: stdout={run_out!r} stderr={run_err!r}")

    def inspect_compile_commands(self, directory):
        driver = self.runner.llvm_bin / ("clang" + EXE)
        toolchain = [str(a) for a in self.runner.import_toolchain(directory)]
        heldout_dir = ROOT / "tests" / "heldout_analysis"
        ghost1 = directory / "must-not-exist-1.o"
        ghost2 = directory / "must-not-exist-2.o"
        cmd2_argv = [
            str(self.runner.lyra), "cc", "--preset", "balanced", "--",
            str(driver), *toolchain, "-Os", "-c", "coupled.c", "-o", str(ghost2),
        ]
        cmd2_str = subprocess.list2cmdline(cmd2_argv) if os.name == "nt" else shlex.join(cmd2_argv)
        db_path = directory / "compile_commands.json"
        db_entries = [
            {
                "directory": str(heldout_dir),
                "file": "protocol.c",
                "arguments": [str(driver), *toolchain, "-Os", "-c", "protocol.c", "-o", str(ghost1)],
            },
            {
                "directory": str(heldout_dir),
                "file": "coupled.c",
                "command": cmd2_str,
            },
            {
                "directory": str(heldout_dir),
                "file": "boot.S",
                "command": "cc -c boot.S -o boot.o",
            },
        ]
        db_path.write_text(json.dumps(db_entries, indent=2), encoding="utf-8")
        starter = directory / "starter-cdb.json"
        stdout, stderr = self.run(
            directory, "inspect-cdb",
            [self.runner.lyra, "inspect", "--compile-commands", db_path,
             "--json", "--seed", "42", "--emit-profile", starter],
            capture=True,
        )
        require(not stderr, f"unexpected stderr from lyra inspect --compile-commands: {stderr!r}")
        require(not ghost1.exists() and not ghost2.exists(),
                "lyra inspect --compile-commands unexpectedly created user object outputs")
        report = json.loads(stdout.decode("utf-8"))
        require(report["schema_version"] == 1 and report["mode"] == "compile-commands",
                f"unexpected compile-commands report mode: {report.get('mode')}")
        require(len(report["modules"]) == 2,
                f"expected 2 C modules inspected, got: {report['modules']}")
        require(len(report["skipped_units"]) == 1
                and report["skipped_units"][0]["reason"] == "non_c_cxx_source",
                f"expected 1 skipped assembly unit, got: {report.get('skipped_units')}")
        recs = set(report["recommended_vm_override_functions"])
        require({"proto_dispatch_tag", "proto_dynamic_handshake", "heldout_coupled_check"}.issubset(recs)
                and "proto_cipher_round" not in recs,
                f"unexpected compile-commands recommendations: {recs}")
        require(starter.is_file(), "lyra inspect --compile-commands did not emit starter v2 profile")

    def rust_function_macros(self, directory):
        macros_path = (ROOT / "crates" / "lyra-macros").resolve().as_posix()
        proj = directory / "macro-app"
        (proj / "src").mkdir(parents=True)
        (proj / "Cargo.toml").write_text(
            f'[package]\nname = "macro_probe"\nversion = "0.1.0"\nedition = "2021"\n\n'
            f'[workspace]\n\n[dependencies]\nlyra-macros = {{ path = "{macros_path}" }}\n',
            encoding="utf-8",
        )
        (proj / "src" / "main.rs").write_text(
            """use lyra_macros as lyra;
use std::hint::black_box;

#[lyra::vm(strict)]
#[no_mangle]
pub extern "C" fn macro_forced_small(x: u32) -> bool {
    x == 0x1234_5678
}

#[lyra::vm(strict)]
#[no_mangle]
pub extern "C" fn macro_forced_loop(n: u32, seed: u32) -> u32 {
    let mut acc = seed;
    let mut i = 0u32;
    while i < n {
        acc = (acc ^ 0x1234_5678).wrapping_add(i.wrapping_mul(17));
        i += 1;
    }
    acc
}

#[lyra::no_obfuscate]
#[no_mangle]
pub extern "C" fn macro_opted_out(x: u32) -> u32 {
    (x ^ 0x55aa_1234).wrapping_add(9)
}

#[lyra::flatten]
#[lyra::mba(nonlinear)]
#[no_mangle]
pub extern "C" fn macro_stacked(a: u32, b: u32) -> u32 {
    if (a ^ b) & 1 != 0 {
        a.wrapping_add(b ^ 0x1357_9bdf)
    } else {
        a.wrapping_sub(b ^ 0x2468_ace0)
    }
}

#[lyra::vm(strict)]
#[no_mangle]
pub extern "C" fn macro_fp_vm(a: f64, b: f64) -> f64 {
    let x = a * 1.375 + b;
    if x < 0.0 {
        -x
    } else {
        x / (b.abs() + 2.5)
    }
}

#[lyra::vm(strict)]
#[no_mangle]
pub fn macro_i128_vm(a: u128, b: u128) -> u128 {
    a.wrapping_mul(b).wrapping_add(a ^ 0x1234_5678_9abc_def0_0fed_cba9_8765_4321u128)
}

struct MacroVault(u64);

#[lyra::vm(strict)]
impl MacroVault {
    pub fn fold_key(&self, k: u64) -> u64 {
        (self.0 ^ k).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(13)
    }

    #[lyra::no_obfuscate]
    pub fn plain_tag(&self) -> u64 {
        self.0 ^ 0x55aa_33cc
    }
}

fn main() {
    let r0 = u32::from(macro_forced_small(black_box(0x1234_5678)))
        ^ (u32::from(macro_forced_small(black_box(0x1234_5679))) << 1);
    let r1 = macro_forced_loop(black_box(16), black_box(0x9e37_79b9));
    let r2 = macro_opted_out(black_box(0x2244_6688));
    let r3 = macro_stacked(black_box(0x1111_2223), black_box(0x3333_4444))
        ^ macro_stacked(black_box(0x1111_2222), black_box(0x3333_4444));
    let r4 = macro_fp_vm(black_box(3.5), black_box(-1.25)).to_bits()
        ^ macro_fp_vm(black_box(-0.0), black_box(0.0)).to_bits();
    let r5 = macro_i128_vm(
        black_box(0xffff_ffff_ffff_ffffu128),
        black_box(0x1_0000_0000_0000_0003u128),
    );
    let vault = MacroVault(black_box(0xfeed_face_cafe_babe));
    let r6 = vault.fold_key(black_box(0x1122_3344_5566_7788)) ^ vault.plain_tag();
    println!(
        "macros: ok {:08x} {:08x} {:08x} {:08x} {:016x} {:032x} {:016x}",
        r0, r1, r2, r3, r4, r5, r6
    );
}
""",
            encoding="utf-8",
        )

        # 1. Plain cargo build + oracle execution (zero runtime overhead without Lyra).
        plain_target = directory / "plain-target"
        self.run(
            directory, "plain-cargo-build",
            ["cargo", "build", "--release", "--target", self.runner.target,
             "--target-dir", plain_target],
            cwd=proj,
        )
        plain_bin = plain_target / self.runner.target / "release" / ("macro_probe" + EXE)
        expected_out, plain_err = self.run(directory, "plain-run", [plain_bin], capture=True)
        expected_out = expected_out.replace(b"\r\n", b"\n")
        require(expected_out.startswith(b"macros: ok ") and not plain_err,
                f"plain macro oracle failed: out={expected_out!r} err={plain_err!r}")

        # 2. `lyra inspect --project` reports annotations and eligibility cleanly.
        insp_out, insp_err = self.run(
            directory, "inspect-macros",
            [self.runner.lyra, "inspect", "--project", proj, "--target", self.runner.target, "--json"],
            capture=True,
        )
        require(not insp_err, f"unexpected stderr from lyra inspect on macro crate: {insp_err!r}")
        report = json.loads(insp_out.decode("utf-8"))
        require(report["summary"]["annotated_functions"] >= 4,
                f"expected >=4 annotated functions in inspect summary: {report['summary']}")
        by_name = {row["name"]: row for row in report["functions"]}
        require("macro_forced_small" in by_name and by_name["macro_forced_small"]["vm_hardened_eligible"],
                f"expected macro_forced_small eligible in inspect: {by_name.get('macro_forced_small')}")
        require(by_name["macro_forced_small"].get("annotations") == ["vm,strict"],
                f"unexpected annotations on macro_forced_small: {by_name['macro_forced_small']}")
        require(by_name["macro_opted_out"]["has_no_obfuscate"],
                f"expected macro_opted_out marked no_obfuscate: {by_name['macro_opted_out']}")
        fold_insp = [row for name, row in by_name.items() if "fold_key" in name]
        tag_insp = [row for name, row in by_name.items() if "plain_tag" in name]
        require(len(fold_insp) == 1 and fold_insp[0].get("annotations") == ["vm,strict"]
                and fold_insp[0]["vm_hardened_eligible"],
                f"expected impl-annotated fold_key eligible with vm,strict in inspect: {fold_insp}")
        require(len(tag_insp) == 1 and tag_insp[0]["has_no_obfuscate"],
                f"expected impl #[lyra::no_obfuscate] plain_tag in inspect: {tag_insp}")

        # 3. `lyra --preset balanced-vm`: forced small + loop functions BOTH virtualize,
        #    markers are stripped, and opted-out body stays untouched.
        art_bvm = directory / ("macro-bvm" + EXE)
        self.run(
            directory, "lyra-balanced-vm",
            [self.runner.lyra, "--project", proj, "--target", self.runner.target,
             "--preset", "balanced-vm", "--seed", "42", "--keep-temps", "--output", art_bvm],
            cwd=proj,
        )
        obf_irs = list((directory / "tmp").rglob("macro_probe.obf.ll"))
        require(len(obf_irs) == 1, f"expected unique macro_probe.obf.ll, got {obf_irs}")
        obf_ir = obf_irs[0].read_text(encoding="utf-8", errors="replace")
        require("lyra.attr:" not in obf_ir and "lyra.vm.force" not in obf_ir,
                "annotation or temporary VM force markers leaked into transformed IR")
        after_fns = functions(obf_ir)
        for vm_fn in ("macro_forced_small", "macro_forced_loop", "macro_fp_vm", "macro_i128_vm"):
            require(vm_fn in after_fns, f"missing {vm_fn} in transformed IR")
            # Check function attribute group carries "lyra.vm".
            header = after_fns[vm_fn][0]
            attr_ref = re.search(r'#(\d+)\b', header)
            require(attr_ref is not None, f"missing attribute ref on {vm_fn}: {header}")
            attr_def = re.search(r'^attributes #' + attr_ref.group(1) + r' = \{[^\n]*\}', obf_ir, re.M)
            require(attr_def is not None and '"lyra.vm"' in attr_def.group(0),
                    f"{vm_fn} was not virtualized: {attr_def.group(0) if attr_def else None}")
        vm_count = 0
        for name, (header, _) in after_fns.items():
            attr_ref = re.search(r'#(\d+)\b', header)
            if attr_ref:
                attr_def = re.search(r'^attributes #' + attr_ref.group(1) + r' = \{[^\n]*\}', obf_ir, re.M)
                if attr_def is not None and '"lyra.vm"' in attr_def.group(0):
                    vm_count += 1
        require(vm_count >= 5,
                f"expected >=5 virtualized functions (4 free + impl MacroVault::fold_key), got {vm_count}")
        tag_syms = [n for n in after_fns if "plain_tag" in n]
        require(len(tag_syms) == 1,
                f"expected opted-out impl method plain_tag to retain symbol name, got {tag_syms}")
        tag_ref = re.search(r'#(\d+)\b', after_fns[tag_syms[0]][0])
        tag_attr = re.search(r'^attributes #' + tag_ref.group(1) + r' = \{[^\n]*\}', obf_ir, re.M) if tag_ref else None
        require(tag_attr is None or '"lyra.vm"' not in tag_attr.group(0),
                f"impl-level #[lyra::no_obfuscate] method plain_tag was unexpectedly virtualized")
        require(b"lyra.attr:" not in art_bvm.read_bytes(),
                "annotation marker string leaked into final Rust binary")
        bvm_out, bvm_err = self.run(directory, "run-bvm", [art_bvm], capture=True)
        require(bvm_out.replace(b"\r\n", b"\n") == expected_out and not bvm_err,
                f"macro balanced-vm oracle mismatch: {bvm_out!r} != {expected_out!r}")

        # 4. No-CLI-pass run: source macros alone drive obfuscation.
        art_only = directory / ("macro-only" + EXE)
        self.run(
            directory, "lyra-annotations-only",
            [self.runner.lyra, "--project", proj, "--target", self.runner.target,
             "--seed", "42", "--output", art_only],
            cwd=proj,
        )
        only_out, only_err = self.run(directory, "run-only", [art_only], capture=True)
        require(only_out.replace(b"\r\n", b"\n") == expected_out and not only_err,
                f"annotations-only oracle mismatch: {only_out!r} != {expected_out!r}")

        # 5. Strict failure check on genuinely unsupported inline-asm #[lyra::vm(strict)].
        fail_proj = directory / "macro-strict-fail"
        (fail_proj / "src").mkdir(parents=True)
        (fail_proj / "Cargo.toml").write_text(
            f'[package]\nname = "macro_strict_fail"\nversion = "0.1.0"\nedition = "2021"\n\n'
            f'[workspace]\n\n[dependencies]\nlyra-macros = {{ path = "{macros_path}" }}\n',
            encoding="utf-8",
        )
        (fail_proj / "src" / "main.rs").write_text(
            """use lyra_macros as lyra;
use std::hint::black_box;

#[lyra::vm(strict)]
#[no_mangle]
pub extern "C" fn unsupported_asm_vm(x: u64) -> u64 {
    unsafe { core::arch::asm!("nop", options(nomem, nostack)); }
    x.wrapping_mul(3) ^ 7
}

fn main() {
    println!("{}", unsupported_asm_vm(black_box(3)));
}
""",
            encoding="utf-8",
        )
        fail_out = directory / ("macro-strict-fail" + EXE)
        _, fail_err = self.run(
            directory, "strict-fail",
            [self.runner.lyra, "--project", fail_proj, "--target", self.runner.target,
             "--seed", "42", "--output", fail_out],
            cwd=fail_proj, expected_codes=(1, 101), capture=True,
        )
        require(b"strict annotation" in fail_err and b"unsupported_asm_vm" in fail_err,
                f"expected strict annotation failure diagnostic, got: {fail_err!r}")

    def clang_lyra_h_macros(self, directory):
        driver = self.runner.llvm_bin / ("clang" + EXE)
        toolchain = self.runner.import_toolchain(directory)
        inc_dir = ROOT / "include"
        src = directory / "lyra_h_probe.c"
        src.write_text(
            """#include <stdint.h>
#include <stdio.h>
#include "lyra.h"

LYRA_VM_STRICT
uint32_t c_small_vm(uint32_t x) {
    return (x == 0x12345678u) ? 1u : 0u;
}

LYRA_VM_HARDENED_STRICT
uint32_t c_loop_vm(uint32_t n, uint32_t seed) {
    uint32_t acc = seed;
    for (uint32_t i = 0; i < n; ++i) {
        acc = (acc ^ 0x12345678u) + i * 17u;
    }
    return acc;
}

LYRA_NO_OBFUSCATE
uint32_t c_opted_out(uint32_t x) {
    return (x ^ 0x55aa1234u) + 9u;
}

LYRA_FLATTEN
LYRA_MBA_NONLINEAR
uint32_t c_stacked(uint32_t a, uint32_t b) {
    if ((a ^ b) & 1u) {
        return a + (b ^ 0x13579bdfu);
    }
    return a - (b ^ 0x2468ace0u);
}

LYRA_VM_STRICT
double c_fp_vm(double x, double y) {
    double v = x * 1.375 + y;
    return (v < 0.0) ? -v : (v / (y * y + 2.5));
}

int main(void) {
    volatile uint32_t k0 = 0x12345678u, k1 = 0x12345679u, n = 16u, s = 0x9e3779b9u;
    volatile uint32_t o = 0x22446688u, a = 0x11112223u, b = 0x33334444u;
    volatile double fx = 3.5, fy = -1.25;
    uint32_t r0 = c_small_vm(k0) ^ (c_small_vm(k1) << 1);
    uint32_t r1 = c_loop_vm(n, s);
    uint32_t r2 = c_opted_out(o);
    uint32_t r3 = c_stacked(a, b) ^ c_stacked(a - 1u, b);
    double r4 = c_fp_vm(fx, fy);
    printf("lyra.h: ok %08x %08x %08x %08x %.6f\\n", r0, r1, r2, r3, r4);
    return 0;
}
""",
            encoding="utf-8",
        )

        # 1. Inspect C file with lyra.h annotations cleanly.
        ghost_obj = directory / "ghost.o"
        insp_out, insp_err = self.run(
            directory, "inspect-c-macros",
            [self.runner.lyra, "inspect", "--json", "--",
             driver, *toolchain, f"-I{inc_dir}", "-O2", "-c", src, "-o", ghost_obj],
            capture=True,
        )
        require(not insp_err and not ghost_obj.exists(),
                f"lyra inspect -- clang failed or created ghost.o: {insp_err!r}")
        report = json.loads(insp_out.decode("utf-8"))
        require(report["summary"]["annotated_functions"] == 5,
                f"expected 5 annotated C functions, got: {report['summary']}")
        by_name = {row["name"]: row for row in report["functions"]}
        require(by_name["c_small_vm"]["vm_hardened_eligible"]
                and by_name["c_fp_vm"]["vm_hardened_eligible"]
                and by_name["c_opted_out"]["has_no_obfuscate"],
                f"unexpected C inspect rows: {by_name}")

        # 2. Plain build + oracle run.
        plain_obj = directory / "plain.o"
        plain_bin = directory / ("plain" + EXE)
        self.run(directory, "plain-compile", [driver, *toolchain, f"-I{inc_dir}", "-O2", "-c", src, "-o", plain_obj])
        self.run(directory, "plain-link", [driver, *toolchain, plain_obj, "-o", plain_bin])
        expected_out, plain_err = self.run(directory, "plain-run", [plain_bin], capture=True)
        expected_out = expected_out.replace(b"\r\n", b"\n")
        require(expected_out.startswith(b"lyra.h: ok ") and not plain_err,
                f"plain C lyra.h oracle failed: {expected_out!r} {plain_err!r}")

        # 3. `lyra cc` with NO CLI pass flags: lyra.h annotations drive VM/flatten/MBA.
        obf_obj = directory / "obf.o"
        obf_bin = directory / ("obf" + EXE)
        self.run(
            directory, "lyra-cc-compile",
            [self.runner.lyra, "cc", "--seed", "42", "--",
             driver, *toolchain, f"-I{inc_dir}", "-O2", "-c", src, "-o", obf_obj],
        )
        obf_bytes = obf_obj.read_bytes()
        require(b"lyra:vm" not in obf_bytes and b"lyra:no_obfuscate" not in obf_bytes,
                "lyra.h annotation strings leaked into compiled object")
        require(len(obf_bytes) > len(plain_obj.read_bytes()) + 512,
                "expected VM/flattening code growth in lyra.h annotated object")
        self.run(directory, "lyra-cc-link", [driver, *toolchain, obf_obj, "-o", obf_bin])
        obf_out, obf_err = self.run(directory, "obf-run", [obf_bin], capture=True)
        require(obf_out.replace(b"\r\n", b"\n") == expected_out and not obf_err,
                f"lyra.h native oracle mismatch: {obf_out!r} != {expected_out!r}")

        # 4. Strict failure check on unsupported variadic LYRA_VM function.
        bad_src = directory / "bad_vararg.c"
        bad_src.write_text(
            '#include <stdarg.h>\n#include "lyra.h"\n'
            'LYRA_VM int bad_vararg(int n, ...) {\n'
            '    va_list ap; va_start(ap, n); int v = va_arg(ap, int); va_end(ap); return n + v;\n'
            '}\n',
            encoding="utf-8",
        )
        bad_obj = directory / "bad_vararg.o"
        _, bad_err = self.run(
            directory, "lyra-cc-strict-fail",
            [self.runner.lyra, "cc", "--strict-annotations", "--seed", "42", "--",
             driver, *toolchain, f"-I{inc_dir}", "-O2", "-c", bad_src, "-o", bad_obj],
            expected_codes=(1, 2), capture=True,
        )
        require(b"strict annotation" in bad_err and b"bad_vararg" in bad_err,
                f"expected strict annotation failure on bad_vararg, got: {bad_err!r}")

    def lyra_cargo_passthrough(self, directory):
        proj = directory / "cargo_passthrough_proj"
        (proj / "src" / "bin").mkdir(parents=True)
        (proj / "tests").mkdir(parents=True)
        canary = "LYRA_CARGO_PASSTHROUGH_CANARY_5A2C8E"
        lib_canary = "LYRA_CARGO_LIB_CANARY_8F4D2B10"
        test_canary = "LYRA_CARGO_INT_TEST_CANARY_9C3E7A"
        (proj / "Cargo.toml").write_text(
            '[package]\n'
            'name = "cargo_passthrough_proj"\n'
            'version = "0.1.0"\n'
            'edition = "2021"\n\n'
            '[workspace]\n\n'
            '[features]\n'
            'default = ["extra"]\n'
            'extra = []\n'
            'fast = []\n',
            encoding="utf-8",
        )
        (proj / "src" / "lib.rs").write_text(
            f'pub static LIB_CANARY: &str = "{lib_canary}";\n\n'
            '#[inline(never)]\n'
            'pub fn lib_fold(x: u32) -> u32 {\n'
            '    let mut h = x ^ 0x3141_5926u32;\n'
            '    for i in 0..4u32 {\n'
            '        h = h.rotate_left(7) ^ 0x2718_2818u32.wrapping_add(i);\n'
            '    }\n'
            '    h\n'
            '}\n',
            encoding="utf-8",
        )
        (proj / "src" / "main.rs").write_text(
            'use std::hint::black_box;\n\n'
            f'static CANARY: &str = "{canary}";\n\n'
            '#[inline(never)]\n'
            'fn fold_tag(x: u32) -> u32 {\n'
            '    let mut h = x ^ 0x51a7_c3d9u32;\n'
            '    for i in 0..6u32 {\n'
            '        h = h.rotate_left(5) ^ 0x9e37_79b9u32.wrapping_add(i);\n'
            '    }\n'
            '    h ^ cargo_passthrough_proj::lib_fold(x)\n'
            '}\n\n'
            'fn mode_label() -> &\'static str {\n'
            '    if cfg!(feature = "extra") { "extra" }\n'
            '    else if cfg!(feature = "fast") { "fast" }\n'
            '    else { "bare" }\n'
            '}\n\n'
            'fn main() {\n'
            '    let tag = fold_tag(black_box(42));\n'
            '    println!("{}:{}:{}:{}", mode_label(), tag, CANARY.len(), cargo_passthrough_proj::LIB_CANARY.len());\n'
            '}\n\n'
            '#[cfg(test)]\n'
            'mod tests {\n'
            '    use super::*;\n'
            '    #[test]\n'
            '    fn verifies_fold_tag_and_canary() {\n'
            '        assert_ne!(fold_tag(black_box(42)), 0);\n'
            '        assert_eq!(CANARY.len(), 36);\n'
            '        assert_eq!(cargo_passthrough_proj::LIB_CANARY.len(), 30);\n'
            '    }\n'
            '}\n',
            encoding="utf-8",
        )
        (proj / "src" / "bin" / "helper_cli.rs").write_text(
            'use std::hint::black_box;\n'
            'fn main() {\n'
            '    let v = cargo_passthrough_proj::lib_fold(black_box(7));\n'
            '    println!("helper:{}:{}", v, cargo_passthrough_proj::LIB_CANARY.len());\n'
            '}\n',
            encoding="utf-8",
        )
        (proj / "tests" / "integration_oracle.rs").write_text(
            'use std::hint::black_box;\n'
            f'static TEST_CANARY: &str = "{test_canary}";\n'
            '#[test]\n'
            'fn integration_checks_obfuscated_lib_and_harness() {\n'
            '    assert_ne!(cargo_passthrough_proj::lib_fold(black_box(99)), 0);\n'
            '    assert_eq!(cargo_passthrough_proj::LIB_CANARY.len(), 30);\n'
            '    assert_eq!(TEST_CANARY.len(), 33);\n'
            '}\n',
            encoding="utf-8",
        )
        self.run(
            directory,
            "lyra-cargo-build",
            [
                self.runner.lyra,
                "cargo",
                "--project",
                proj,
                "--target",
                self.runner.target,
                "--preset",
                "balanced-vm",
                "--seed",
                "42",
                "--clean",
                "--",
                "build",
                "--release",
                "--bins",
                "--no-default-features",
                "--features",
                "fast",
            ],
            cwd=proj,
        )
        built = proj / "target" / self.runner.target / "release" / ("cargo_passthrough_proj" + EXE)
        helper = proj / "target" / self.runner.target / "release" / ("helper_cli" + EXE)
        require(built.is_file(), f"lyra cargo build did not produce {built}")
        require(helper.is_file(), f"lyra cargo build --bins did not produce {helper}")
        built_bytes = built.read_bytes()
        helper_bytes = helper.read_bytes()
        require(canary.encode("ascii") not in built_bytes,
                "lyra cargo build leaked plaintext bin canary into release binary")
        require(lib_canary.encode("ascii") not in built_bytes,
                "lyra cargo build leaked plaintext lib canary into release binary")
        require(lib_canary.encode("ascii") not in helper_bytes,
                "lyra cargo build --bins leaked plaintext lib canary into second binary")
        out, err = self.run(directory, "lyra-cargo-run", [built], capture=True)
        require(out.startswith(b"fast:") and out.strip().endswith(b":36:30") and not err,
                f"unexpected lyra cargo binary output: stdout={out!r} stderr={err!r}")
        hout, herr = self.run(directory, "lyra-cargo-helper-run", [helper], capture=True)
        require(hout.startswith(b"helper:") and hout.strip().endswith(b":30") and not herr,
                f"unexpected lyra cargo helper_cli output: stdout={hout!r} stderr={herr!r}")

        int_out, _ = self.run(
            directory,
            "lyra-cargo-int-test",
            [
                self.runner.lyra,
                "cargo",
                "--project",
                proj,
                "--target",
                self.runner.target,
                "--preset",
                "balanced",
                "--seed",
                "42",
                "--",
                "test",
                "--release",
                "--test",
                "integration_oracle",
                "--",
                "--nocapture",
            ],
            cwd=proj,
            capture=True,
        )
        require(b"integration_checks_obfuscated_lib_and_harness ... ok" in int_out,
                f"lyra cargo test --test integration_oracle failed: {int_out!r}")
        rel_dir = proj / "target" / self.runner.target / "release"
        int_bins = [
            p for p in rel_dir.rglob(f"integration_oracle-*{EXE}")
            if p.is_file()
            and p.suffix == EXE
            and not p.name.endswith(".d")
            and ".dSYM" not in p.parts
        ]
        require(len(int_bins) >= 1, f"expected built integration_oracle test binary under {rel_dir}")
        for tb in int_bins:
            tb_bytes = tb.read_bytes()
            require(test_canary.encode("ascii") not in tb_bytes,
                    f"lyra cargo test leaked plaintext test-harness canary into {tb}")
            require(lib_canary.encode("ascii") not in tb_bytes,
                    f"lyra cargo test leaked plaintext lib canary into {tb}")

        test_out, _ = self.run(
            directory,
            "lyra-cargo-test-all",
            [
                self.runner.lyra,
                "cargo",
                "--project",
                proj,
                "--target",
                self.runner.target,
                "--preset",
                "balanced",
                "--seed",
                "42",
                "--",
                "test",
                "--release",
                "--all-targets",
                "--",
                "--nocapture",
            ],
            cwd=proj,
            capture=True,
        )
        require(b"verifies_fold_tag_and_canary ... ok" in test_out,
                f"lyra cargo test --all-targets did not run unit test cleanly: {test_out!r}")
        require(b"integration_checks_obfuscated_lib_and_harness ... ok" in test_out,
                f"lyra cargo test --all-targets did not run integration test cleanly: {test_out!r}")


def run_suite(runner):
    from ci_smoke import ADVANCED_FLAGS
    suite = PolicySuite(runner)
    if not runner.case("policy/preflight", runner.preflight):
        return
    if not runner.case("policy/setup", suite.prepare):
        return
    runner.case("policy/unfiltered-body-control", suite.body_control)
    if runner.case("policy/explicit-selection", suite.selected_body):
        runner.case("policy/equivalent-profile", lambda directory: suite.selected_body(directory, config=True))
        runner.case("policy/additive-cli-seed-override", suite.additive_override)
    runner.case("policy/exclusion-priority", suite.exclusion_priority)
    for pass_name, shared, selected in (("string-enc", "shared_text", "selected_text"),
                                       ("array-encode", "shared_values", "selected_values")):
        runner.case("policy/" + pass_name + "-control", lambda directory, p=pass_name, g=shared: suite.data_control(directory, p, g))
        runner.case("policy/" + pass_name + "-selected", lambda directory, p=pass_name, g=selected: suite.selected_data(directory, p, g))
    runner.case("policy/clone-control", suite.clone_control)
    runner.case("policy/clone-caller-boundary", suite.clone_boundary)
    runner.case("policy/vm-boundary", suite.vm_boundary)
    runner.case("policy/vm-super-boundary", lambda directory: suite.vm_boundary(directory, superinstructions=True))
    flags = [flag[2:] for flag in [*ADVANCED_FLAGS, "--array-encode", "--indirect-global", "--gep-offset"]]
    runner.case("policy/composed", lambda directory: suite.transform(directory, flags))
    runner.case("policy/invalid-profiles", suite.invalid_profiles)
    runner.case("policy/clang-c", lambda directory: suite.clang(directory, "c"))
    runner.case("policy/clang-cxx", lambda directory: suite.clang(directory, "c++"))
    runner.case("policy/cargo-default-cleanup", suite.cargo_cleanup)
    runner.case("policy/cargo-configured-cleanup", lambda directory: suite.cargo_cleanup(directory, configured=True))
    runner.case("policy/cargo-quoted-names", suite.cargo)
    runner.case("policy/layered-v2-ir", suite.layered_v2_ir)
    runner.case("policy/layered-v2-cargo", suite.layered_v2_cargo)
    runner.case("policy/inspect-ir-and-clang", suite.inspect_ir_and_clang)
    runner.case("policy/inspect-cargo-project", suite.inspect_cargo_project)
    runner.case("policy/inspect-compile-commands", suite.inspect_compile_commands)
    runner.case("policy/rust-function-macros", suite.rust_function_macros)
    runner.case("policy/clang-lyra-h-macros", suite.clang_lyra_h_macros)
    runner.case("policy/lyra-cargo-passthrough", suite.lyra_cargo_passthrough)


def main():
    from ci_smoke import Runner
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lyra", type=Path, required=True)
    parser.add_argument("--llvm-bin", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    if (not args.output.is_absolute() or output.exists()
            or output.is_relative_to(ROOT / "tests/function_policy_project")):
        parser.error("--output must be a new absolute directory outside the source fixture")
    output.mkdir(parents=True)
    runner = Runner(output, args.llvm_bin, args.lyra)
    try:
        run_suite(runner)
    finally:
        runner.save_report()
    return int(any(row["status"] == "failed" for row in runner.report["results"]))


if __name__ == "__main__":
    sys.exit(main())
