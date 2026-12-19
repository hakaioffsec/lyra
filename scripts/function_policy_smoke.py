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
