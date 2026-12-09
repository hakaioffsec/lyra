#!/usr/bin/env python3
# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Pinned-Clang PCH native oracles, invoked by ci_smoke with a real Runner."""

import json
import os
from pathlib import Path
import re
import shutil

from function_policy_smoke import functions, normalized, require

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/pch_native"
EXE = ".exe" if os.name == "nt" else ""
SENTINEL = b"existing PCH/native output must survive\x00\xff\n"
LANGUAGES = {
    "c": {
        "driver": "clang", "language": "c", "standard": "c11", "bias": "17",
        "header": "c declarations.h", "source": "c consumer.c",
        "expected": (b"pch c: 75 18 revision=23\n"
                     b"pch c: 72 29 revision=23\n"
                     b"pch c: 66 27 revision=23\n"
                     b"pch c: 97 36 revision=23\n"
                     b"pch c: 74 19 revision=23\n"),
    },
    "cxx": {
        "driver": "clang++", "language": "c++", "standard": "c++17", "bias": "29",
        "header": "cxx declarations.hpp", "source": "cxx consumer.cpp",
        "expected": (b"pch cxx: 184 18 revision=23\n"
                     b"pch cxx: 187 29 revision=23\n"
                     b"pch cxx: 129 27 revision=23\n"
                     b"pch cxx: 226 36 revision=23\n"
                     b"pch cxx: 185 19 revision=23\n"),
    },
}


def snapshot(paths):
    return {path: path.read_bytes() for path in paths}


def unchanged(before, label):
    for path, content in before.items():
        require(path.is_file() and path.read_bytes() == content,
                f"{label} changed protected input/output {path}")


def coverage(directory, label):
    records = []
    for stream in ("stdout", "stderr"):
        for line in (directory / f"{label}.{stream}.log").read_text(
                encoding="utf-8", errors="replace").splitlines():
            if line.startswith("LYRA_COVERAGE "):
                records.append(json.loads(line.removeprefix("LYRA_COVERAGE ")))
    return records


def response_text(arguments):
    return " ".join('"' + str(arg).replace("\\", "\\\\").replace('"', '\\"') + '"'
                    for arg in arguments) + "\n"


def serialized_diagnostics(path):
    content = path.read_bytes()
    require(content.startswith(b"DIAG") and b"lyra-pch-diagnostic-probe" in content,
            "requested binary diagnostics did not retain the real compiler warning")


def semantic_bodies(text):
    attributes = dict(re.findall(r"^attributes (#\d+) = (.+)$", text, re.M))
    def expand(match):
        token = match[0]
        if token.startswith(";"):
            return ""
        return attributes[token] if token.startswith("#") else token
    # Attribute IDs and printer-generated predecessor comments are not IR semantics.
    return {name: normalized(re.sub(r'"(?:[^"\\]|\\.)*"|#\d+|;[^\n]*', expand, body))
            for name, (_, body) in functions(text).items()}


class PchSuite:
    def __init__(self, runner):
        self.runner = runner

    def run(self, directory, label, argv, **kwargs):
        return self.runner.run(directory, label, argv, cwd=directory, timeout=120, **kwargs)

    def preflight(self, directory):
        # Standalone callers need not have initialized Runner.target themselves.
        if not hasattr(self.runner, "target"):
            self.runner.preflight(directory)
        receipt_path = self.runner.llvm_bin.parent / ".lyra-llvm-sdk.json"
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        require(receipt.get("complete") is True, "the prepared LLVM SDK receipt is incomplete")
        shutil.copy2(receipt_path, directory / "sdk-receipt.json")
        versions = {}
        for name in ("clang", "clang++", "llc", "opt"):
            tool = self.runner.llvm_bin / (name + EXE)
            require(tool.is_file(), f"missing prepared SDK tool: {tool}")
            out, err = self.run(directory, name + "-version", [tool, "--version"], capture=True)
            text = (out + err).decode("utf-8", errors="replace")
            require(re.search(r"(?:LLVM|clang) version 23\.1\.6(?:\s|$)", text, re.I),
                    f"{tool} is not pinned LLVM 23.1.6")
            versions[name] = text
        self.runner.report["pch_native"] = {"target": self.runner.target, "versions": versions}

    def prepare(self, directory, language):
        config = LANGUAGES[language]
        source = directory / "source with spaces"
        shutil.copytree(FIXTURE, source)
        profile = directory / "selected profile with spaces.json"
        profile.write_text(json.dumps({"version": 1, "seed": 42,
                                      "passes": ["constant-blind"],
                                      "include-functions": [f"pch_{language}_selected"]}) + "\n",
                           encoding="utf-8")
        toolchain = self.runner.import_toolchain(directory)
        return {
            "language": language, "config": config, "root": source,
            "source": source / config["source"], "header": source / config["header"],
            "profile": profile,
            # GNU-style clang/clang++ exists on all three SDK hosts, including MSVC targets.
            "driver": self.runner.llvm_bin / (config["driver"] + EXE),
            "flags": [*toolchain, "-O1", "-g", "-std=" + config["standard"],
                      "-DPCH_BIAS=" + config["bias"]],
            "inputs": snapshot([*source.iterdir(), profile]),
        }

    def prefix(self, context):
        return [self.runner.lyra, "cc", "--profile", context["profile"], "--keep-temps", "--"]

    def create_args(self, context, output, *, header=None):
        return [context["driver"], *context["flags"], "-x",
                context["config"]["language"] + "-header", "-c",
                header or context["header"], "-o", output]

    def consume_args(self, context, pch, output):
        return [context["driver"], *context["flags"], "-include-pch", pch,
                "-c", context["source"], "-o", output]

    def assert_creation(self, directory, label, output):
        require(output.is_file() and output.stat().st_size > len(SENTINEL), "no serialized PCH output")
        require(all(row["transformed"] == 0 for row in coverage(directory, label)),
                "PCH serialization claimed transformed IR coverage")
        require(not list(directory.rglob("original.ll")) and not list(directory.rglob("transformed.ll")),
                "PCH serialization unexpectedly ran the textual-IR transformation pipeline")

    def dependencies(self, depfile, target, source, *, header=False):
        text = depfile.read_text(encoding="utf-8")
        require(text.startswith(target.replace(" ", "\\ ") + ":"),
                "dependency target was rewritten to an intermediate output")
        require(source.name.replace(" ", "\\ ") in text,
                "dependency file lost its original source/header")
        if header:
            require("nested\\ values.h" in text, "PCH dependency file lost its nested header")
        require("original.ll" not in text and "transformed.ll" not in text and ".lyra-" not in text,
                "dependency file leaked private compilation intermediates")

    def ir_evidence(self, directory, context):
        originals = list(directory.rglob("original.ll"))
        transformed = list(directory.rglob("transformed.ll"))
        require(len(originals) == len(transformed) == 1, "missing consuming-object retained IR pair")
        before, after = (paths[0].read_text(encoding="utf-8") for paths in (originals, transformed))
        old, new = semantic_bodies(before), semantic_bodies(after)
        selected = "pch_" + context["language"] + "_selected"
        control = "pch_" + context["language"] + "_control"
        require(selected in old and selected in new and
                old[selected] != new[selected],
                "the executed selected consuming function did not transform")
        for name in (control, "main"):
            require(name in old and name in new and old[name] == new[name],
                    f"profile-excluded consuming function changed: {name}")
        source_before = re.search(r'^source_filename = (.+)$', before, re.M)
        source_after = re.search(r'^source_filename = (.+)$', after, re.M)
        require(source_before and source_after and source_before[1] == source_after[1]
                and context["source"].name in source_after[1],
                "consuming IR lost the original source_filename")
        for text in (before, after):
            files = dict(re.findall(r'^!(\d+) = !DIFile\(([^\n]+)\)', text, re.M))
            require("!DICompileUnit(" in text and
                    any(context["header"].name in value for value in files.values()),
                    "PCH type/header debug identity was lost")
            for name in (selected, control):
                subprogram = re.search(r'!DISubprogram\(name: "' + re.escape(name)
                                       + r'"[^\n]*?file: !(\d+)', text)
                require(subprogram and context["source"].name in files.get(subprogram[1], ""),
                        f"debug source identity was lost for {name}")
        self.run(directory, "verify-consuming-ir", [self.runner.llvm_bin / ("opt" + EXE),
                 "-passes=verify", "-disable-output", transformed[0]])

    def positive(self, directory, language):
        context = self.prepare(directory, language)
        pches = {}
        for wrapped in (False, True):
            kind = "lyra" if wrapped else "plain"
            build = directory / (kind + " PCH with spaces")
            build.mkdir()
            pch = build / "compiled header.pch"
            pch.write_bytes(SENTINEL)
            depfile = build / "header dependencies.d"
            target = "requested PCH target.pch"
            diagnostics = build / "header diagnostics.dia"
            self.run(build, "create", [*(self.prefix(context) if wrapped else []),
                     *self.create_args(context, pch), "-MMD", "-MF", depfile, "-MQ", target,
                     "--serialize-diagnostics", diagnostics, "-Wlyra-pch-diagnostic-probe"])
            serialized_diagnostics(diagnostics)
            if wrapped:
                self.assert_creation(build, "create", pch)
            self.dependencies(depfile, target, context["header"], header=True)
            pches[kind] = pch
        protected = snapshot(pches.values())
        # Both cross-directions matter: Lyra's serialized output must be usable by Clang,
        # and a stock Clang PCH must not bypass Lyra's real consuming-object passes.
        for producer, pch in pches.items():
            for wrapped in (False, True):
                consumer = "lyra" if wrapped else "plain"
                build = directory / (producer + " PCH to " + consumer + " object")
                build.mkdir()
                obj = build / "consumer object.o"
                depfile = build / "consumer dependencies.d"
                target = "requested consumer target.o"
                diagnostics = build / "consumer diagnostics.dia"
                compiler_args = [*self.consume_args(context, pch, obj), "-MMD", "-MF", depfile,
                                 "-MQ", target, "--serialize-diagnostics", diagnostics,
                                 "-Wlyra-pch-diagnostic-probe"]
                if wrapped:
                    response = build / "consumer arguments.rsp"
                    response.write_text(response_text(compiler_args[1:]), encoding="utf-8")
                    compiler_args = [context["driver"], "--rsp-quoting=posix", "@" + str(response)]
                self.run(build, "consume", [*(self.prefix(context) if wrapped else []), *compiler_args])
                serialized_diagnostics(diagnostics)
                self.dependencies(depfile, target, context["source"])
                if wrapped:
                    rows = coverage(build, "consume")
                    require(any(row["pass"] == "constant-blind" and row["transformed"] > 0 for row in rows),
                            "consuming object lacks substantive constant-blind coverage")
                    self.ir_evidence(build, context)
                executable = build / ("native oracle" + EXE)
                self.run(build, "link", [context["driver"], *context["flags"], obj, "-o", executable])
                out, err = self.run(build, "runtime", [executable], capture=True)
                if os.name == "nt":
                    out = out.replace(b"\r\n", b"\n")
                require(out == context["config"]["expected"] and not err,
                        f"{producer} PCH/{consumer} object changed the explicit native oracle: {out!r} {err!r}")
        # A successful compile cannot be explained by a textual include or duplicate declarations.
        missing = directory / "missing PCH object.o"
        missing.write_bytes(SENTINEL)
        for wrapped in (False, True):
            label = "without-pch-" + ("lyra" if wrapped else "plain")
            _, err = self.run(directory, label,
                             [*(self.prefix(context) if wrapped else []), context["driver"],
                              *context["flags"], "-c", context["source"], "-o", missing],
                             capture=True, expected_codes=(1, 2))
            require(b"Pch" in err if language == "c" else b"pch_fixture" in err,
                    "missing-PCH control did not fail on its PCH-only declarations")
            if wrapped:
                require(missing.read_bytes() == SENTINEL, "missing-PCH failure replaced the native output")
            else:
                # Plain Clang may remove a pre-existing output on frontend failure.
                missing.write_bytes(SENTINEL)
        unchanged(context["inputs"] | protected, "positive PCH cases")

    def valid_pch(self, directory, context):
        pch = directory / "valid input with spaces.pch"
        self.run(directory, "prepare-valid-pch", self.create_args(context, pch))
        return pch

    def reject(self, directory, label, context, args, protected, *, unsupported=False):
        _, err = self.run(directory, label, [*self.prefix(context), *args],
                         capture=True, expected_codes=(1, 2))
        unchanged(protected, label)
        if unsupported:
            lowered = err.lower()
            require(b"unknown argument" not in lowered and b"unknown option" not in lowered,
                    f"{label} only tested an unrecognized Clang option")
        require(not any(row["transformed"] > 0 for row in coverage(directory, label)),
                f"{label} claimed positive transformation coverage for a rejected job")
        return err

    def failures(self, directory, language):
        context = self.prepare(directory, language)
        pch = self.valid_pch(directory, context)
        output = directory / "preserved output.o"
        output.write_bytes(SENTINEL)
        protected = context["inputs"] | snapshot([pch, output])
        malformed = directory / "malformed input.pch"
        malformed.write_bytes(b"not a serialized Clang AST\x00\xff")
        nonregular = directory / "directory input.pch"
        nonregular.mkdir()
        for label, input_pch in (("malformed-pch", malformed), ("nonregular-pch", nonregular),
                                 ("missing-pch", directory / "absent input.pch")):
            extra = snapshot([input_pch]) if input_pch.is_file() else {}
            self.reject(directory, label, context, self.consume_args(context, input_pch, output),
                        protected | extra)
        err = self.reject(directory, "malformed-header", context,
                          self.create_args(context, output, header=context["root"] / "malformed header.h"),
                          protected)
        require(b"intentional malformed PCH header" in err, "malformed header did not reach Clang diagnostics")
        self.reject(directory, "missing-diagnostic-value", context,
                    self.create_args(context, output) + ["--serialize-diagnostics"], protected)
        # A size-changing dependency edit deterministically invalidates PCH even on coarse-mtime filesystems.
        nested = context["root"] / "nested values.h"
        original = nested.read_bytes()
        try:
            nested.write_bytes(original + b"\n#define STALE_PCH_REVISION 99999u\n")
            stale_protected = protected | snapshot([nested])
            err = self.reject(directory, "stale-pch", context,
                              self.consume_args(context, pch, output), stale_protected)
            require(b"modified" in err.lower() or b"out of date" in err.lower(),
                    "stale PCH did not fail Clang's input validation")
        finally:
            nested.write_bytes(original)
        unchanged(protected, "PCH failure cases")

    def aliases(self, directory, language):
        context = self.prepare(directory, language)
        pch = self.valid_pch(directory, context)
        output = directory / "preserved primary output"
        output.write_bytes(SENTINEL)
        protected = context["inputs"] | snapshot([pch, output])
        for action in ("create", "consume"):
            inputs = {"source": context["header"] if action == "create" else context["source"],
                      "profile": context["profile"]}
            if action == "consume":
                inputs["pch"] = pch
            def command(destination):
                return (self.create_args(context, destination) if action == "create"
                        else self.consume_args(context, pch, destination))
            for name, path in inputs.items():
                for form in ("direct", "late-parent", "hardlink"):
                    label = f"{action}-primary-{name}-{form}"
                    alias = path
                    if form == "late-parent":
                        alias = path.parent / (label + " new parent") / ".." / path.name
                    elif form == "hardlink":
                        alias = directory / (label + " alias")
                        os.link(path, alias)
                    self.reject(directory, label, context, command(alias), protected)
                    if form == "hardlink":
                        unchanged({alias: protected[path]}, label)
            for sink in ("dependency", "diagnostic"):
                for name, path in (inputs | {"output": output}).items():
                    for form in ("direct", "late-parent"):
                        label = f"{action}-{sink}-{name}-{form}"
                        alias = (path if form == "direct" else
                                 path.parent / (label + " new parent") / ".." / path.name)
                        options = (["-MMD", "-MF", alias] if sink == "dependency" else
                                   ["--serialize-diagnostics", alias])
                        self.reject(directory, label, context, [*command(output), *options], protected)
        # Two independently requested side outputs must not overwrite one another either.
        side = directory / "shared side output"
        side.write_bytes(SENTINEL)
        self.reject(directory, "dependency-diagnostic-alias", context,
                    [*self.consume_args(context, pch, output), "-MMD", "-MF", side,
                     "--serialize-diagnostics", side], protected | snapshot([side]))
        # Response expansion occurs before Clang's driver diagnostic consumer.
        # Keep the actual option in a nested response to exercise that boundary.
        for name, path in {"source": context["source"], "pch": pch,
                           "profile": context["profile"], "output": output}.items():
            inner = directory / (name + " diagnostic arguments.rsp")
            inner.write_text(response_text([*self.consume_args(context, pch, output)[1:],
                                            "--serialize-diagnostics", path]), encoding="utf-8")
            outer = directory / (name + " outer arguments.rsp")
            outer.write_text(response_text(["@" + str(inner)]), encoding="utf-8")
            self.reject(directory, "response-diagnostic-" + name, context,
                        [context["driver"], "--rsp-quoting=posix", "@" + str(outer)], protected)
        configuration = directory / "driver diagnostic config.cfg"
        configuration.write_text(response_text(["--serialize-diagnostics", context["source"]]),
                                 encoding="utf-8")
        self.reject(directory, "config-diagnostic-source", context,
                    self.consume_args(context, pch, output) + ["--config=" + str(configuration)], protected)
        self.run(directory, "diagnostic-version-probe", [*self.prefix(context), context["driver"],
                 "--serialize-diagnostics", context["source"], "--version"])
        unchanged(protected, "diagnostic version probe")

    def unsupported(self, directory, language):
        context = self.prepare(directory, language)
        pch = self.valid_pch(directory, context)
        second = directory / "second input.pch"
        shutil.copy2(pch, second)
        output = directory / "preserved unsupported output"
        output.write_bytes(SENTINEL)
        protected = context["inputs"] | snapshot([pch, second, output])
        modes = [
            ("chained-generation", self.create_args(context, output) + ["-include-pch", pch]),
            ("modules", self.consume_args(context, pch, output) + ["-fmodules"]),
            ("through-header", self.consume_args(context, pch, output) +
             ["-Xclang", "-pch-through-header=" + context["header"].name]),
            ("hdrstop", self.consume_args(context, pch, output) + ["-Xclang", "-pch-through-hdrstop-use"]),
            ("pch-codegen", self.create_args(context, output) + ["-fpch-codegen"]),
            ("pch-debug-sidecar", self.create_args(context, output) + ["-fpch-debuginfo"]),
            ("multiple-input-pch", self.consume_args(context, pch, output) + ["-include-pch", second]),
        ]
        for label, args in modes:
            # Retain the real driver plan as diagnostic evidence, not as a positive PCH qualification.
            self.run(directory, label + "-plan", [*args, "-###"])
            self.reject(directory, label, context, args, protected, unsupported=True)
        unchanged(protected, "unsupported PCH modes")


def run_suite(runner):
    suite = PchSuite(runner)
    previous = runner.env.get("LYRA_COVERAGE")
    runner.env["LYRA_COVERAGE"] = "1"
    old_error_mode = None
    if os.name == "nt":
        import ctypes
        set_error_mode = ctypes.WinDLL("kernel32", use_last_error=True).SetErrorMode
        set_error_mode.argtypes = [ctypes.c_uint]
        set_error_mode.restype = ctypes.c_uint
        old_error_mode = set_error_mode(0x0001 | 0x0002 | 0x8000)
    try:
        if not runner.case("pch/native/preflight", suite.preflight):
            return
        for language in LANGUAGES:
            for name, action in (("creation-consumption", suite.positive), ("failure-preservation", suite.failures),
                                 ("aliases", suite.aliases), ("unsupported", suite.unsupported)):
                runner.case(f"pch/native/{language}/{name}",
                            lambda directory, action=action, language=language: action(directory, language))
    finally:
        if old_error_mode is not None:
            set_error_mode(old_error_mode)
        if previous is None:
            runner.env.pop("LYRA_COVERAGE", None)
        else:
            runner.env["LYRA_COVERAGE"] = previous
