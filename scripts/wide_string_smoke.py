#!/usr/bin/env python3
# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Typed-wide C/C++ selection: native values, real IR, and provider-object bytes.

This suite does not count Rust byte aggregates as typed-wide coverage and does
not claim mapped-import qualification. The oracle driver is always a separate,
plain translation unit; its expected plaintext is never scanned as provider data.
"""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import sys

from function_policy_smoke import decode_name, functions, normalized

ROOT = Path(__file__).resolve().parents[1]
EXE = ".exe" if os.name == "nt" else ""
NAME = r'"(?:[^"\\]|\\[0-9a-fA-F]{2})*"|[-a-zA-Z$._0-9]+'
GLOBAL = re.compile(r'^@(' + NAME + r')\s*=\s*(.*)$', re.M)
REFERENCE = re.compile(r'@(' + NAME + r')')
# Independent expectations, not values scraped from compiler output.
VALUES = {
    "wide_c16": (16, [76, 121, 114, 97, 49, 54, 58, 0, 0x3a9, 0xd83d, 0xde42, 33, 0]),
    "wide_c32": (32, [76, 121, 114, 97, 51, 50, 58, 0, 0x3a9, 0x1f642, 33, 0]),
    "wide_cpp16": (16, [0x4358, 0x1616, 0, 0xd83d, 0xde80, 0xd800, 0xffff, 0]),
    "wide_cpp32": (32, [0x43585050, 0x3232, 0, 0x1f680, 0xd800, 0xffffffff, 0x80000000, 0]),
}
GETTERS = {
    "c": ("wide_c16", "wide_c32", "wide_c_numeric", "wide_c_mutable", "wide_c_zero"),
    "cpp": ("wide_cpp16", "wide_cpp32", "wide_cpp_numeric", "wide_cpp_startup",
            "wide_cpp_tls", "wide_cpp_protected", "wide_cpp_coalesced"),
}
UNLISTED = {"wide_c_numeric", "wide_cpp_numeric"}
FIELDS = ("encrypted_wide16_arrays", "encrypted_wide32_arrays", "encrypted_wide_bytes")


def require(value, message):
    if not value:
        raise RuntimeError(message)


def globals_by_name(text):
    return {decode_name(match[1]): match[2] for match in GLOBAL.finditer(text)}


def getter_globals(text, language):
    """Resolve only explicitly named fixture getters, never guess ABI mangling."""
    definitions, bodies = globals_by_name(text), functions(text)
    result = {}
    for getter in GETTERS[language]:
        require(getter in bodies, "missing fixture getter " + getter)
        referenced = {decode_name(match[1]) for match in REFERENCE.finditer(bodies[getter][1])}
        candidates = referenced & definitions.keys()
        require(len(candidates) == 1, f"{getter}: expected one direct storage reference, got {candidates}")
        result[getter] = candidates.pop()
    require(len(set(result.values())) == len(result), "fixture getters unexpectedly share storage")
    return result


def storage(definition):
    match = re.search(r'\b(constant|global) (\[(\d+) x i(16|32)\]) ', definition)
    require(match is not None, "fixture storage is not a bare typed wide array: " + definition)
    alignment = re.search(r'\balign (\d+)\b', definition)
    require(alignment is not None, "wide fixture has no explicit alignment")
    width, count = int(match[4]), int(match[3])
    initializer = definition[match.end():].split(", align ", 1)[0]
    if initializer.startswith("zeroinitializer"):
        values = [0] * count
    else:
        units = re.findall(r'\bi' + str(width) + r' (-?\d+)', initializer)
        require(len(units) == count, "unexpected wide initializer representation: " + definition)
        values = [int(unit) & ((1 << width) - 1) for unit in units]
    data = b"".join(value.to_bytes(width // 8, "little") for value in values)
    return match[1], match[2], int(alignment[1]), data


def canonical_ir(text):
    return re.sub(r'^; ModuleID = .*\n', '', text, flags=re.M)


class WideSuite:
    def __init__(self, runner):
        self.runner = runner
        self.cc = runner.llvm_bin / ("clang" + EXE)
        self.cxx = runner.llvm_bin / ("clang++" + EXE)
        self.common = []
        self.names = {}
        self.original = {}
        self.cli_ir = {}
        self.empty_ir = {}
        self.driver = None

    def run(self, directory, label, command, **kwargs):
        return self.runner.run(directory, label, command, timeout=120, **kwargs)

    def preflight(self, directory):
        machine = platform.machine().lower()
        require(machine in ("x86_64", "amd64", "arm64", "aarch64"), "unsupported native wide-string architecture")
        require(sys.platform == "darwin" or sys.platform.startswith("linux") or os.name == "nt",
                "unsupported native wide-string platform")
        require(self.runner.lyra.is_file(), "missing built Lyra executable")
        receipt_path = self.runner.llvm_bin.parent / ".lyra-llvm-sdk.json"
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        require(receipt.get("complete") is True, "prepared LLVM SDK receipt is incomplete")
        shutil.copy2(receipt_path, directory / "sdk-receipt.json")
        versions = {}
        for name in ("clang", "clang++", "llc", "opt", "llvm-readobj"):
            tool = self.runner.llvm_bin / (name + EXE)
            require(tool.is_file(), "missing prepared tool " + str(tool))
            out, err = self.run(directory, name + "-version", [tool, "--version"], capture=True)
            version = (out + err).decode("utf-8", errors="replace")
            require(re.search(r'(?:LLVM|clang) version 23\.1\.6(?:\s|$)', version, re.I),
                    "wide-string suite requires prepared LLVM 23.1.6: " + str(tool))
            versions[name] = version
        if self.runner.clang_toolchain is not None:
            self.runner.clang_toolchain.preflight(self.runner, directory)
            self.common = list(self.runner.clang_toolchain.flags)
        elif sys.platform == "darwin":
            sdk, _ = self.run(directory, "native-sdk", ["xcrun", "--show-sdk-path"], capture=True)
            arch = "x86_64" if machine == "x86_64" else "arm64"
            self.common = ["--target=" + arch + "-apple-darwin", "-isysroot", sdk.decode().strip()]
        out, _ = self.run(directory, "target", [self.cc, *self.common, "-print-target-triple"], capture=True)
        self.target = out.decode().strip()
        require(self.target.startswith(("x86_64-", "aarch64-", "arm64-")), "unsupported native target " + self.target)
        self.runner.report["wide_strings"] = {
            "target": self.target, "versions": versions,
            "coverage_scope": "C/C++ bare typed i16/i32 arrays; Rust byte aggregates are legacy coverage",
            "composition_scope": "no mapped imports; no import coverage claimed",
            "expected_per_execution": dict(zip(FIELDS, (2, 2, 122))),
        }
        self.driver = directory / "oracle-driver.o"
        self.run(directory, "compile-oracle-driver", [self.cxx, *self.options("cpp"), "-c",
                 ROOT / "tests/string_wide_driver.cpp", "-o", self.driver])

    def options(self, language):
        return [*self.common, "-O2", "-std=" + ("c11" if language == "c" else "c++17"),
                *(["-pthread", "-fPIC"] if os.name != "nt" else [])]

    def selectors(self, language):
        return [name for getter, name in self.names[language].items() if getter not in UNLISTED]

    def flags(self, directory, language, passes, seed, mode):
        policy = ["--exclude-function", "wide_cpp_protected"]
        if mode == "no-passes":
            return ["--seed", str(seed)]
        names = self.selectors(language)
        if mode == "empty-selection":
            return ["--seed", str(seed), "--string-enc", *policy]
        if mode == "missing-selection":
            names = ["wide.fixture.absent.global"]
        if mode in ("profile", "profile-pass-cli-names", "profile-names-cli-pass", "additive"):
            config = directory / "wide profile.json"
            profile_names = names if mode in ("profile", "profile-names-cli-pass") else names[:1] if mode == "additive" else []
            profile_passes = [] if mode == "profile-names-cli-pass" else [flag[2:] for flag in passes]
            config.write_text(json.dumps({"version": 1, "seed": seed, "passes": profile_passes,
                                         "wide-string-globals": profile_names,
                                         "exclude-functions": ["wide_cpp_protected"]}, indent=2) + "\n", encoding="utf-8")
            cli_names = names[1:] if mode == "additive" else names if mode == "profile-pass-cli-names" else []
            return ["--profile", config, *(["--string-enc"] if mode == "profile-names-cli-pass" else []),
                    *[arg for name in cli_names for arg in ("--wide-string-global", name)]]
        return ["--seed", str(seed), *passes, *policy,
                *[arg for name in names for arg in ("--wide-string-global", name)]]

    def compile(self, directory, language, flags, *, plain=False):
        obj = directory / "provider.o"
        source = ROOT / ("tests/string_wide_provider." + ("c" if language == "c" else "cpp"))
        compiler = self.cc if language == "c" else self.cxx
        prefix = [] if plain else [self.runner.lyra, "cc", *flags, "--keep-temps", "--"]
        previous = self.runner.env.get("LYRA_COVERAGE")
        self.runner.env["LYRA_COVERAGE"] = "1"
        try:
            self.run(directory, "compile", [*prefix, compiler, *self.options(language), "-c", source, "-o", obj])
        finally:
            if previous is None:
                self.runner.env.pop("LYRA_COVERAGE", None)
            else:
                self.runner.env["LYRA_COVERAGE"] = previous
        self.run(directory, "object-sections", [self.runner.llvm_bin / ("llvm-readobj" + EXE),
                 "--file-headers", "--sections", obj])
        if plain:
            return obj, None, None, []
        originals, outputs = list(directory.rglob("original.ll")), list(directory.rglob("transformed.ll"))
        require(len(originals) == len(outputs) == 1, "Lyra did not retain unique real Clang IR intermediates")
        before, after = originals[0].read_text(encoding="utf-8"), outputs[0].read_text(encoding="utf-8")
        records = []
        for stream in ("stdout", "stderr"):
            for line in (directory / ("compile." + stream + ".log")).read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("LYRA_COVERAGE "):
                    records.append(json.loads(line.removeprefix("LYRA_COVERAGE ")))
        (directory / "coverage.json").write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
        self.run(directory, "verify-transformed", [self.runner.llvm_bin / ("opt" + EXE),
                 "-passes=verify", "-disable-output", outputs[0]])
        return obj, before, after, records

    def inspect(self, directory, language, obj, before, after, records, *, encrypted, string_enabled):
        definitions = globals_by_name(before)
        transformed = globals_by_name(after)
        names = getter_globals(before, language)
        require(names == self.names[language], "ABI global names changed between equivalent Clang invocations")
        evidence = {}
        object_bytes = obj.read_bytes()
        for getter, name in names.items():
            require(name in transformed, "transformation replaced fixture global identity: " + name)
            old, new = storage(definitions[name]), storage(transformed[name])
            require(old[1:3] == new[1:3], "wide storage type/alignment changed: " + name)
            if getter in VALUES:
                width, values = VALUES[getter]
                expected = b"".join(value.to_bytes(width // 8, "little") for value in values)
                require(old[0] == "constant" and old[3] == expected,
                        "real emitted typed storage disagrees with independent expected code units: " + getter)
                require(re.search(r'\b(private|internal)\b', definitions[name]), "selected storage is not private/internal")
                require((new[3] != expected) == encrypted, "unexpected selected initializer transformation: " + getter)
                require((expected not in object_bytes) == encrypted,
                        "optimized provider object has wrong selected plaintext presence: " + getter)
                require(new[3] in object_bytes, "optimized provider object lost the retained initializer bytes: " + getter)
            else:
                require(normalized(definitions[name]) == normalized(transformed[name]),
                        "unselected/ineligible/protected wide storage changed: " + getter)
            evidence[getter] = {"global": name, "type": old[1], "alignment": old[2],
                                "original_hex": old[3].hex(), "transformed_hex": new[3].hex(),
                                "encrypted": getter in VALUES and encrypted}
        rows = [row for row in records if row["pass"] == "string-enc"]
        if string_enabled:
            expected = (1, 1, 74 if language == "c" else 48) if encrypted else (0, 0, 0)
            require(len(rows) == 1 and tuple(rows[0].get(field) for field in FIELDS) == expected,
                    f"expected exact successful typed-wide counts {expected}, got {rows}")
        else:
            require(not rows, "no-pass invocation unexpectedly ran string encryption")
        (directory / "storage-evidence.json").write_text(json.dumps({
            "globals": evidence, "provider_object_sha256": hashlib.sha256(object_bytes).hexdigest(),
            "oracle_driver_excluded_from_object_scan": True}, indent=2) + "\n", encoding="utf-8")

    def execute(self, directory, objects):
        executable = directory / ("wide-consumer" + EXE)
        self.run(directory, "link", [self.cxx, *self.common, *(["-pthread"] if os.name != "nt" else []),
                 *objects, self.driver, "-o", executable])
        stdout, stderr = self.run(directory, "runtime", [executable], capture=True)
        require(stdout.replace(b"\r\n", b"\n") == b"typed wide strings: ok\n" and not stderr,
                "independent code-unit/startup/TLS/pointer/alignment oracle failed")

    def prepare(self, directory):
        objects = []
        for language in GETTERS:
            subdir = directory / language
            subdir.mkdir()
            obj, before, after, rows = self.compile(subdir, language, ["--seed", "0"])
            self.names[language] = getter_globals(before, language)
            self.original[language] = next(subdir.rglob("original.ll"))
            self.inspect(subdir, language, obj, before, after, rows, encrypted=False, string_enabled=False)
            objects.append(obj)
        (directory / "compiler-global-names.json").write_text(json.dumps(self.names, indent=2) + "\n", encoding="utf-8")
        self.execute(directory, objects)

    def case(self, directory, passes, seed, mode):
        objects = []
        for language in GETTERS:
            subdir = directory / language
            subdir.mkdir()
            flags = [] if mode == "plain" else self.flags(subdir, language, passes, seed, mode)
            obj, before, after, rows = self.compile(subdir, language, flags, plain=mode == "plain")
            if mode == "plain":
                data = obj.read_bytes()
                for getter in GETTERS[language]:
                    if getter in VALUES:
                        width, values = VALUES[getter]
                        require(b"".join(value.to_bytes(width // 8, "little") for value in values) in data,
                                "plain optimized provider object lacks independent expected wide storage")
            else:
                enabled = mode != "no-passes"
                encrypted = mode not in ("no-passes", "empty-selection", "missing-selection")
                self.inspect(subdir, language, obj, before, after, rows, encrypted=encrypted, string_enabled=enabled)
                if mode == "composition":
                    for flag in ("--mba", "--mba-advanced", "--constant-blind", "--array-encode"):
                        if (flag in passes and (flag != "--array-encode" or language == "c")
                                and ("--virtualize" not in passes or flag == "--array-encode")):
                            require(any(row["pass"] == flag[2:] and row["transformed"] > 0 for row in rows),
                                    "composition lacks a successful " + flag + " witness")
                key = (language, seed)
                if mode == "empty-selection":
                    self.empty_ir[key] = canonical_ir(after)
                elif mode == "missing-selection":
                    require(canonical_ir(after) == self.empty_ir[key],
                            "missing wide names changed the legacy string-encryption RNG/output")
                if mode == "cli" and passes == ["--string-enc"]:
                    self.cli_ir[key] = canonical_ir(after)
                elif mode in ("profile", "profile-pass-cli-names", "profile-names-cli-pass", "additive"):
                    require(canonical_ir(after) == self.cli_ir[key], "profile/additive CLI differs from equivalent explicit selection")
            objects.append(obj)
        self.execute(directory, objects)

    def failures(self, directory):
        output = directory / "preserved.ll"
        sentinel = b"existing output must survive\x00\xff\n"
        name = self.selectors("c")[0]
        base = {"version": 1, "seed": 0, "passes": ["string-enc"], "wide-string-globals": [name]}
        bad_profiles = [base | {"passes": []},
                        *[base | {"wide-string-globals": names} for names in
                          ([""], ["bad\x00name"], ["x" * 4097], ["\u03bb" * 2049], [name] * 257)]]
        cases = [("cli-dependency", ["--wide-string-global", name]),
                 ("cli-empty", ["--string-enc", "--wide-string-global", ""]),
                 ("cli-too-long", ["--string-enc", "--wide-string-global", "x" * 4097])]
        for index, body in enumerate(bad_profiles):
            config = directory / f"invalid-{index}.json"
            config.write_text(json.dumps(body) + "\n", encoding="utf-8")
            cases.append((f"profile-{index}", ["--profile", config]))
        additive = directory / "additive-overflow.json"
        additive.write_text(json.dumps(base | {"wide-string-globals": [f"absent.{i}" for i in range(256)]}), encoding="utf-8")
        cases.append(("additive-limit", ["--profile", additive, "--wide-string-global", name]))
        for label, flags in cases:
            output.write_bytes(sentinel)
            missing = directory / "must-not-read-input.ll"
            _, stderr = self.run(directory, label, [self.runner.lyra, "ir", "--input", missing,
                                  "--output", output, *flags], expected_codes=(1, 2), capture=True)
            require(b"wide" in stderr.lower() and b"must-not-read-input" not in stderr,
                    "selection validation did not precede input access: " + label)
            require(output.read_bytes() == sentinel, "validation failure changed existing output: " + label)
        config = directory / "alias-profile.json"
        config.write_text(json.dumps(base), encoding="utf-8")
        original = config.read_bytes()
        self.run(directory, "profile-output-alias", [self.runner.lyra, "ir", "--input", self.original["c"],
                 "--output", config, "--profile", config], expected_codes=(1, 2))
        require(config.read_bytes() == original, "profile/output alias damaged profile")
        self.run(directory, "cc-profile-output-alias", [self.runner.lyra, "cc", "--profile", config,
                 "--", self.cc, *self.options("c"), "-c", ROOT / "tests/string_wide_provider.c",
                 "-o", config], expected_codes=(1, 2))
        require(config.read_bytes() == original, "cc profile/output alias damaged profile")
        source = directory / "aliased.c"
        shutil.copy2(ROOT / "tests/string_wide_provider.c", source)
        source_bytes = source.read_bytes()
        self.run(directory, "source-output-alias", [self.runner.lyra, "cc", "--profile", config, "--", self.cc,
                 *self.options("c"), "-I", ROOT / "tests", "-c", source, "-o", source], expected_codes=(1, 2))
        require(source.read_bytes() == source_bytes, "source/output alias damaged C input")
        output.write_bytes(sentinel)
        _, stderr = self.run(directory, "cc-dependency-preservation",
                 [self.runner.lyra, "cc", "--wide-string-global", name,
                  "--", self.cc, "-c", directory / "absent.c", "-o", output],
                 expected_codes=(1, 2), capture=True)
        require(b"wide" in stderr.lower() and b"string-enc" in stderr and b"absent.c" not in stderr,
                "cc selection dependency did not precede compiler input access")
        require(output.read_bytes() == sentinel, "cc dependency failure damaged output")


def run_suite(runner):
    from ci_smoke import ARRAY_FLAGS, ARRAY_ADVANCED_FLAGS
    suite = WideSuite(runner)
    if not runner.case("wide-strings/preflight", suite.preflight):
        return
    if not runner.case("wide-strings/prepare", suite.prepare):
        return
    runner.case("wide-strings/failure-preservation", suite.failures)
    profiles = {
        "wide-mba": ["--string-enc", "--mba"],
        "wide-mba-advanced": ["--string-enc", "--mba-advanced"],
        "wide-constants": ["--string-enc", "--constant-blind"],
        "wide-array": ["--array-encode", "--string-enc"],
        "all-fourteen-no-import": ARRAY_FLAGS,
        "all-fourteen-no-import-advanced": ARRAY_ADVANCED_FLAGS,
        "native-thirteen-no-import": [flag for flag in ARRAY_FLAGS if flag != "--virtualize"],
        "native-thirteen-no-import-advanced": [flag for flag in ARRAY_ADVANCED_FLAGS if flag != "--virtualize"],
    }
    for seed in (0, 1, 42):
        for mode in ("plain", "no-passes", "empty-selection", "missing-selection", "cli", "profile",
                     "profile-pass-cli-names", "profile-names-cli-pass", "additive"):
            runner.case(f"wide-strings/{mode}/seed-{seed}",
                        lambda directory, mode=mode, seed=seed: suite.case(directory, ["--string-enc"], seed, mode))
        for name, passes in profiles.items():
            runner.case(f"wide-strings/{name}/seed-{seed}",
                        lambda directory, passes=passes, seed=seed: suite.case(directory, passes, seed, "composition"))
