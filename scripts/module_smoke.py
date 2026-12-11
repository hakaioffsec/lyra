#!/usr/bin/env python3
# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Explicit two-phase named-module native oracles, invoked with the smoke Runner."""

import json
import os
from pathlib import Path
import re
import shutil
import sys

from function_policy_smoke import require
from pch_smoke import coverage, response_text, semantic_bodies, snapshot, unchanged

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/modules_native"
EXE = ".exe" if os.name == "nt" else ""
SENTINEL = b"existing module output must survive\x00\xff\n"
UNITS = (("fixture_base", "base.cppm"),
         ("fixture_sample:part", "partition.cppm"),
         ("fixture_sample", "sample.cppm"))
SELECTED = ("module_base_selected", "module_partition_selected", "module_selected",
            "module_consumer_selected", "module_mapped_selected")
PROFILES = {"no-passes": [], "constant": ["constant-blind"],
            "arithmetic-composed": ["mba-advanced", "constant-blind"],
            "cfg-composed": ["control-flow-flatten", "indirect-call", "constant-blind"],
            "whole-module-composed": ["mba-advanced", "indirect-call", "constant-blind"],
            "mapped-import": ["import-obfuscate", "constant-blind"]}
EXPECTED = (b"modules: base=41 sample=42 init=1/1 identity=78 abi=ok rtti=67 eh=16 "
            b"drops=2 tls=71/101/202 arithmetic=4973/26/23177/9358 mapped=73\n")


class ModuleSuite:
    def __init__(self, runner):
        self.runner = runner

    def run(self, directory, label, command, **kwargs):
        return self.runner.run(directory, label, command, cwd=directory, timeout=120, **kwargs)

    def preflight(self, directory):
        if not hasattr(self.runner, "target"):
            self.runner.preflight(directory)
        receipt_path = self.runner.llvm_bin.parent / ".lyra-llvm-sdk.json"
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        require(receipt.get("complete") is True, "the prepared LLVM SDK receipt is incomplete")
        shutil.copy2(receipt_path, directory / "sdk-receipt.json")
        versions = {}
        for name in ("clang++", "llc", "opt", "llvm-nm", "llvm-objdump", "llvm-readobj"):
            tool = self.runner.llvm_bin / (name + EXE)
            require(tool.is_file(), f"missing prepared SDK tool: {tool}")
            out, err = self.run(directory, name + "-version", [tool, "--version"], capture=True)
            text = (out + err).decode("utf-8", errors="replace")
            require(re.search(r"(?:LLVM|clang) version 23\.1\.6(?:\s|$)", text, re.I),
                    f"{tool} is not pinned LLVM 23.1.6")
            versions[name] = text
        self.runner.report["modules_native"] = {
            "target": self.runner.target, "versions": versions, "objects": [],
            "producer_coverage": "serialized AST only; no IR-pass coverage",
            "runtime_expected": EXPECTED.decode(),
        }

    def prepare(self, directory):
        source = directory / "source with spaces"
        shutil.copytree(FIXTURE, source)
        toolchain = self.runner.import_toolchain(directory)
        # The prepared Windows SDK deliberately does not impersonate lld-link.
        if os.name == "nt" and self.runner.target.endswith("-msvc"):
            toolchain += ["-fuse-ld=link"]
        flags = [*toolchain, "-std=c++20", "-O1", "-g", "-fexceptions", "-fcxx-exceptions",
                 *(["-fPIC", "-pthread"] if os.name != "nt" else [])]
        profiles = {}
        for name, passes in PROFILES.items():
            path = directory / (name + " profile with spaces.json")
            config = {"version": 1, "seed": 42, "passes": passes}
            if name != "whole-module-composed":
                config["include-functions"] = list(SELECTED)
            path.write_text(json.dumps(config) + "\n", encoding="utf-8")
            profiles[name] = path
        return {"source": source, "driver": self.runner.llvm_bin / ("clang++" + EXE),
                "flags": flags, "toolchain": toolchain, "profiles": profiles,
                "inputs": snapshot([*source.iterdir(), *profiles.values()])}

    def prefix(self, context, profile="constant"):
        extra = (["--import-map", "module_secret_value_7F23=module_provider_anchor"]
                 if profile == "mapped-import" else [])
        return [self.runner.lyra, "cc", "--profile", context["profiles"][profile],
                *extra, "--keep-temps", "--"]

    @staticmethod
    def bindings(pcms):
        return [f"-fmodule-file={name}={path}" for name, path in pcms.items()]

    def produce_args(self, context, source, output, pcms):
        return [context["driver"], *context["flags"], *self.bindings(pcms),
                "-x", "c++-module", "--precompile", source, "-o", output]

    def object_args(self, context, source, output, pcms, *, pcm=False):
        return [context["driver"], *context["flags"], *self.bindings(pcms),
                "-x", "pcm" if pcm else "c++", "-c", source, "-o", output]

    @staticmethod
    def dependencies(path, target, inputs):
        text = path.read_text(encoding="utf-8")
        require(text.startswith(target.replace(" ", "\\ ") + ":"),
                "module dependency target was replaced by a private intermediate")
        require(any(p.name.replace(" ", "\\ ") in text for p in inputs),
                "module dependencies lost the original input")
        require(not any(name in text for name in ("original.ll", "transformed.ll", ".lyra-")),
                "module dependency output leaked private intermediates")

    @staticmethod
    def diagnostics(path):
        content = path.read_bytes()
        require(content.startswith(b"DIAG") and b"lyra-module-diagnostic-probe" in content,
                "serialized module diagnostics lost the real compiler warning")

    def graph(self, directory, context, *, wrapped=False):
        pcms = {}
        for name, filename in UNITS:
            build = directory / filename
            build.mkdir(parents=True)
            output = build / (filename + " with spaces.cache")
            output.write_bytes(SENTINEL)
            dependencies = build / "requested dependencies.d"
            diagnostics = build / "requested diagnostics.dia"
            target = filename + " requested PCM target"
            self.run(build, "produce", [*(self.prefix(context) if wrapped else []),
                     *self.produce_args(context, context["source"] / filename, output, pcms),
                     "-MMD", "-MF", dependencies, "-MQ", target,
                     "--serialize-diagnostics", diagnostics, "-Wlyra-module-diagnostic-probe"])
            self.dependencies(dependencies, target, [context["source"] / filename])
            self.diagnostics(diagnostics)
            require(not any(row["transformed"] > 0 for row in coverage(build, "produce")),
                    "serialized module producer claimed IR transformation coverage")
            require(not list(build.rglob("original.ll")) and not list(build.rglob("transformed.ll")),
                    "serialized module producer ran the IR pipeline")
            # Metadata needs the explicit transitive bindings, including for a partition.
            self.run(build, "cache-info", [context["driver"], "-cc1", "-x", "pcm",
                     *self.bindings(pcms), "-module-file-info", output])
            info = (build / "cache-info.stdout.log").read_text(encoding="utf-8")
            require("Module format: raw" in info and f"'{name}'" in info,
                    "module output is not the requested raw named-interface cache")
            pcms[name] = output
        return pcms

    def ir_evidence(self, directory, source, witness, profile):
        originals = list(directory.rglob("original.ll"))
        transformed = list(directory.rglob("transformed.ll"))
        require(len(originals) == len(transformed) == 1, "missing module-object retained IR pair")
        before, after = (paths[0].read_text(encoding="utf-8") for paths in (originals, transformed))
        old, new = semantic_bodies(before), semantic_bodies(after)
        if profile == "no-passes":
            require(old == new, "no-pass module-object reference changed function bodies")
        elif witness:
            require(witness in old and witness in new and old[witness] != new[witness],
                    f"executed object witness did not transform: {witness}")
            require("!lyra.constant_blind" in after,
                    "requested constant profile has no substantive constant-site evidence")
        if profile == "whole-module-composed":
            # The unrestricted request must reach ordinary code beyond the focused witness list.
            # Startup/EH/RTTI/TLS eligibility is left entirely to the existing pass rules.
            if "module_control" in old:
                require("module_control" in new and old["module_control"] != new["module_control"],
                        "unrestricted module profile did not transform the ordinary control function")
        else:
            for control in ("module_control", "main"):
                if control in old:
                    require(control in new and old[control] == new[control],
                            f"profile-excluded module function changed: {control}")
        for text in (before, after):
            require("!DICompileUnit(" in text and source.name in text,
                    "module object lost source/debug identity")
        old_source = re.search(r"^source_filename = (.+)$", before, re.M)
        new_source = re.search(r"^source_filename = (.+)$", after, re.M)
        require(old_source and new_source and old_source[1] == new_source[1],
                "module transformation changed source_filename")
        self.run(directory, "verify-ir", [self.runner.llvm_bin / ("opt" + EXE),
                 "-passes=verify", "-disable-output", transformed[0]])

    def native_witness(self, directory, obj, symbol="module_selected"):
        symbol = "_" + symbol if sys.platform == "darwin" else symbol
        self.run(directory, "witness-code", [self.runner.llvm_bin / ("llvm-objdump" + EXE),
                 "--disassemble-symbols=" + symbol, obj])
        text = (directory / "witness-code.stdout.log").read_text(encoding="utf-8")
        instructions = re.findall(r"^\s*[0-9a-fA-F]+:\s+(.+)$", text, re.M)
        require(instructions, "native module witness has no disassembled instructions")
        self.run(directory, "debug-sections", [self.runner.llvm_bin / ("llvm-readobj" + EXE),
                 "--sections", obj])
        sections = (directory / "debug-sections.stdout.log").read_text(encoding="utf-8")
        require(re.search(r"(?:\.debug|__debug)", sections), "native module object lost debug sections")
        return instructions

    def build(self, directory, context, pcms, profile, provider):
        wrapped = profile != "plain"
        objects = []
        code = None
        jobs = [(filename, pcms[name], SELECTED[index], True)
                for index, (name, filename) in enumerate(UNITS)]
        jobs += [("peer.cpp", context["source"] / "peer.cpp", None, False),
                 ("consumer.cpp", context["source"] / "consumer.cpp", "module_consumer_selected", False)]
        for filename, source, witness, pcm in jobs:
            build = directory / filename
            build.mkdir(parents=True)
            obj = build / "native object.o"
            obj.write_bytes(SENTINEL)
            target = filename + " requested object target"
            depfile, diagnostics = build / "dependencies.d", build / "diagnostics.dia"
            command = [*self.object_args(context, source, obj, pcms, pcm=pcm),
                       "-MMD", "-MF", depfile, "-MQ", target,
                       "--serialize-diagnostics", diagnostics, "-Wlyra-module-diagnostic-probe"]
            if wrapped:
                # Response quoting must preserve both NAME=PATH and spaces in a cache filename.
                response = build / "object arguments.rsp"
                response.write_text(response_text(command[1:]), encoding="utf-8")
                command = [*self.prefix(context, profile), context["driver"],
                           "--rsp-quoting=posix", "@" + str(response)]
            self.run(build, "consume", command)
            if pcm:
                require(not depfile.exists(),
                        "direct PCM compilation changed Clang's ignored dependency-output behavior")
            else:
                self.dependencies(depfile, target, [source, context["source"] / filename])
            self.diagnostics(diagnostics)
            rows = coverage(build, "consume")
            if wrapped:
                self.ir_evidence(build, context["source"] / filename, witness, profile)
                if profile != "no-passes" and witness:
                    require(any(row["pass"] == "constant-blind" and row["transformed"] > 0 for row in rows),
                            f"{filename} has no positive consuming-object constant coverage")
                if profile == "mapped-import" and filename == "sample.cppm":
                    require(any(row["pass"] == "import-obfuscate" and row["transformed"] > 0
                                and row.get("calls_rewritten", 0) > 0 for row in rows),
                            "mapped module import did not rewrite a real provider call")
                self.runner.report["modules_native"]["objects"].append({
                    "object": str(obj.relative_to(self.runner.output)), "profile": profile,
                    "requested": PROFILES[profile],
                    "active": sorted({row["pass"] for row in rows if row["transformed"] > 0}),
                    "coverage": rows,
                })
            if filename == "sample.cppm":
                code = self.native_witness(build, obj)
                self.run(build, "undefined-imports", [self.runner.llvm_bin / ("llvm-nm" + EXE),
                         "--undefined-only", obj])
                names = (build / "undefined-imports.stdout.log").read_bytes()
                mapped = profile == "mapped-import"
                require((b"module_secret_value_7F23" not in names) == mapped,
                        "module object has incorrect direct provider import visibility")
                if mapped:
                    require(b"module_provider_anchor" in names
                            and (b"GetProcAddress" if os.name == "nt" else b"dlsym") in names,
                            "module object lost the real mapped provider/loader dependency")
            objects.append(obj)
        resident = directory / provider.name
        shutil.copy2(provider, resident)
        if os.name == "nt":
            shutil.copy2(provider.with_suffix(".lib"), resident.with_suffix(".lib"))
        executable = directory / ("module native oracle" + EXE)
        # Itanium ABI targets emit explicit C++20 module initializer calls, so
        # consumer-first link order catches accidental reliance on object ordering.
        # Clang 23.1.6 on MSVC emits ordinary .CRT$XCU entries without cross-module
        # initializer calls (observable on plain builds), so keep module interfaces
        # in dependency order while still placing peer/consumer objects first.
        link_order = (
            [*objects[3:], *objects[:3]]
            if self.runner.target.endswith("-msvc")
            else list(reversed(objects))
        )
        self.runner.import_link(directory, "link", link_order, executable,
                                context["toolchain"], provider=resident)
        out, err = self.run(directory, "runtime", [executable], capture=True)
        require(out.replace(b"\r\n", b"\n") == EXPECTED and not err,
                f"{profile} changed the independent native module oracle: {out!r} {err!r}")
        return code

    def positive(self, directory):
        context = self.prepare(directory)
        provider = directory / self.runner.import_shared_name("module_native_provider")
        self.runner.import_link(directory, "provider", [context["source"] / "provider.cpp"],
                                provider, context["flags"], shared=True)
        for producer in ("plain", "lyra"):
            pcms = self.graph(directory / (producer + " producer"), context, wrapped=producer == "lyra")
            protected = snapshot(pcms.values())
            reference = None
            profiles = ["plain", "no-passes", "constant"]
            if producer == "lyra":
                profiles += ["arithmetic-composed", "cfg-composed", "whole-module-composed", "mapped-import"]
            for profile in profiles:
                build = directory / (producer + " PCM to " + profile + " objects")
                build.mkdir()
                code = self.build(build, context, pcms, profile, provider)
                if profile == "no-passes":
                    reference = code
                elif profile not in ("plain", "no-passes"):
                    require(reference is not None and code != reference,
                            "positive coverage did not change executed native module witness code")
            unchanged(context["inputs"] | protected, producer + " producer interoperability")

    def reject(self, directory, label, context, args, protected, *, unsupported=False):
        _, err = self.run(directory, label, [*self.prefix(context), *args],
                         capture=True, expected_codes=(1, 2))
        unchanged(protected, label)
        require(not any(row["transformed"] > 0 for row in coverage(directory, label)),
                f"{label} claimed positive transformations for a rejected job")
        if unsupported:
            require(b"unknown argument" not in err.lower() and b"unknown option" not in err.lower(),
                    f"{label} only tested an unrecognized compiler option")
        return err

    def failures(self, directory):
        context = self.prepare(directory)
        pcms = self.graph(directory / "plain graph", context)
        output = directory / "preserved object.o"
        output.write_bytes(SENTINEL)
        protected = context["inputs"] | snapshot([*pcms.values(), output])
        consumer = context["source"] / "consumer.cpp"
        def command(bindings):
            return self.object_args(context, consumer, output, bindings)
        bad = directory / "malformed cache.pcm"
        bad.write_bytes(b"not a serialized Clang cache\x00\xff")
        nonregular = directory / "directory cache.pcm"
        nonregular.mkdir()
        for name, path in (("missing", directory / "missing.pcm"), ("malformed", bad),
                           ("nonregular", nonregular)):
            extra = snapshot([path]) if path.is_file() else {}
            bindings = pcms | {"fixture_sample": path}
            self.reject(directory, name + "-binding", context, command(bindings), protected | extra)
            self.reject(directory, name + "-pcm-input", context,
                        self.object_args(context, path, output, pcms, pcm=True), protected | extra)
        for name in pcms:
            self.reject(directory, "missing-binding-" + name.replace(":", "-"), context,
                        command({key: value for key, value in pcms.items() if key != name}), protected)
        self.reject(directory, "wrong-named-binding", context,
                    command(pcms | {"fixture_sample": pcms["fixture_base"]}), protected)
        self.reject(directory, "wrong-language-options", context,
                    command(pcms) + ["-std=c++23"], protected)
        self.reject(directory, "wrong-target-options", context,
                    command(pcms) + ["--target=wasm32-unknown-unknown"], protected)
        header = directory / "ordinary header.hpp"
        header.write_text("struct NotANamedModule { int value; };\n", encoding="utf-8")
        for kind, extra in (("pch", []), ("header-unit", ["-fmodule-header=user"])):
            cache = directory / (kind + ".pcm")
            self.run(directory, "prepare-" + kind,
                     [context["driver"], *context["flags"], "-x", "c++-header", "--precompile",
                      *extra, header, "-o", cache])
            guarded = protected | snapshot([header, cache])
            self.reject(directory, kind + "-binding", context,
                        command(pcms | {"fixture_sample": cache}), guarded)
            self.reject(directory, kind + "-pcm-input", context,
                        self.object_args(context, cache, output, pcms, pcm=True), guarded)
        implementation = directory / "implementation partition.cppm"
        implementation.write_text("module fixture_sample:implementation;\nint partition_value = 9;\n",
                                  encoding="utf-8")
        cache = directory / "implementation partition.pcm"
        self.run(directory, "prepare-implementation-partition",
                 self.produce_args(context, implementation, cache, {}))
        self.reject(directory, "implementation-partition-input", context,
                    self.object_args(context, cache, output, pcms, pcm=True),
                    protected | snapshot([implementation, cache]))
        self.reject(directory, "implementation-partition-binding", context,
                    command(pcms | {"fixture_sample:implementation": cache}),
                    protected | snapshot([implementation, cache]))
        broken = directory / "broken interface.cppm"
        broken.write_text("export module broken;\n#error intentional module producer failure\n",
                          encoding="utf-8")
        err = self.reject(directory, "failed-producer", context,
                          self.produce_args(context, broken, output, {}), protected | snapshot([broken]))
        require(b"intentional module producer failure" in err, "producer failure lost Clang diagnostics")
        # Named BMIs need not share PCH's source-freshness policy. The pinned compiler,
        # with identical flags, decides whether this size-changing edit invalidates a cache.
        base = context["source"] / "base.cppm"
        original = base.read_bytes()
        try:
            base.write_bytes(original + b"\n// changed serialized source dependency size\n")
            plain = directory / "stale plain object.o"
            self.run(directory, "plain-stale-source",
                     self.object_args(context, consumer, plain, pcms), expected_codes=(0, 1))
            status = json.loads((directory / "plain-stale-source.command.json").read_text(
                encoding="utf-8"))["returncode"]
            guarded = protected | snapshot([base])
            self.runner.report["modules_native"]["source_freshness"] = {
                "plain_returncode": status,
                "policy": "compiler-authoritative; dependency-driven rebuilds are a separate CMake oracle",
            }
            if status == 0:
                case = directory / "accepted stale source"
                case.mkdir()
                stale = case / "native object.o"
                self.run(case, "compiler-accepted-stale-source",
                         [*self.prefix(context, "no-passes"),
                          *self.object_args(context, consumer, stale, pcms)])
                self.ir_evidence(case, consumer, "module_consumer_selected", "no-passes")
                self.native_witness(case, stale, "module_consumer_selected")
                unchanged(guarded, "compiler-accepted stale source")
            else:
                self.reject(directory, "compiler-rejected-stale-source", context,
                            command(pcms), guarded)
        finally:
            base.write_bytes(original)
        unchanged(protected, "failed module jobs")

    def aliases(self, directory):
        context = self.prepare(directory)
        pcms = self.graph(directory / "plain graph", context)
        output = directory / "preserved primary output"
        output.write_bytes(SENTINEL)
        protected = context["inputs"] | snapshot([*pcms.values(), output])
        consumer = context["source"] / "consumer.cpp"
        commands = {
            "producer": lambda destination: self.produce_args(
                context, context["source"] / "sample.cppm", destination,
                {name: pcm for name, pcm in pcms.items() if name != "fixture_sample"}),
            "pcm-object": lambda destination: self.object_args(
                context, pcms["fixture_sample"], destination, pcms, pcm=True),
            "tu-object": lambda destination: self.object_args(context, consumer, destination, pcms),
        }
        for mode, command in commands.items():
            inputs = {"profile": context["profiles"]["constant"],
                      "base-pcm": pcms["fixture_base"], "partition-pcm": pcms["fixture_sample:part"]}
            if mode == "producer":
                inputs["source"] = context["source"] / "sample.cppm"
            else:
                inputs["sample-pcm"] = pcms["fixture_sample"]
                if mode == "tu-object":
                    inputs["source"] = consumer
            for sink in ("primary", "dependency", "diagnostic"):
                destinations = inputs if sink == "primary" else inputs | {"output": output}
                for name, path in destinations.items():
                    forms = ["direct", "late-parent", "hardlink"]
                    if os.name != "nt":
                        forms.append("symlink")
                    for form in forms:
                        label = f"{mode}-{sink}-{name}-{form}"
                        alias = path
                        if form == "late-parent":
                            alias = path.parent / (label + " absent parent") / ".." / path.name
                        elif form == "hardlink":
                            alias = directory / (label + " alias")
                            os.link(path, alias)
                        elif form == "symlink":
                            alias = directory / (label + " alias")
                            alias.symlink_to(path)
                        if sink == "primary":
                            args = command(alias)
                        else:
                            options = (["-MMD", "-MF", alias] if sink == "dependency" else
                                       ["--serialize-diagnostics", alias])
                            args = [*command(output), *options]
                        if mode == "pcm-object" and sink == "dependency":
                            # Clang drops -MMD/-MF for direct AST object inputs.
                            # The unused spelling must neither overwrite inputs
                            # nor make a real, otherwise valid compilation fail.
                            case = directory / label
                            case.mkdir()
                            obj = case / "native object.o"
                            self.run(case, "consume",
                                     [*self.prefix(context), *command(obj), "-MMD", "-MF", alias])
                            self.native_witness(case, obj)
                            unchanged(protected, label)
                        else:
                            self.reject(directory, label, context, args, protected)
                        if form in ("hardlink", "symlink"):
                            unchanged({alias: protected[path]}, label)
        side = directory / "shared side output"
        side.write_bytes(SENTINEL)
        self.reject(directory, "dependency-diagnostic-alias", context,
                    [*commands["tu-object"](output), "-MMD", "-MF", side,
                     "--serialize-diagnostics", side], protected | snapshot([side]))
        for name, path in pcms.items():
            label = name.replace(":", "-")
            inner = directory / (label + " inner.rsp")
            inner.write_text(response_text([*commands["tu-object"](output)[1:],
                                            "--serialize-diagnostics", path]), encoding="utf-8")
            outer = directory / (label + " outer.rsp")
            outer.write_text(response_text(["@" + str(inner)]), encoding="utf-8")
            self.reject(directory, "response-alias-" + label, context,
                        [context["driver"], "--rsp-quoting=posix", "@" + str(outer)], protected)
        config = directory / "driver configuration.cfg"
        config.write_text(response_text(["--serialize-diagnostics", pcms["fixture_base"]]), encoding="utf-8")
        self.reject(directory, "config-pcm-alias", context,
                    commands["tu-object"](output) + ["--config=" + str(config)], protected)
        for query in ("--version", "-###"):
            self.run(directory, "query-" + query.replace("-", "").replace("#", "plan"),
                     [*self.prefix(context), *commands["tu-object"](output),
                      "--serialize-diagnostics", pcms["fixture_base"], query])
            unchanged(protected, "non-mutating compiler query " + query)

    def options(self, directory):
        context = self.prepare(directory)
        pcms = self.graph(directory / "plain graph", context)
        output = directory / "preserved unsupported output"
        output.write_bytes(SENTINEL)
        protected = context["inputs"] | snapshot([*pcms.values(), output])
        consumer = context["source"] / "consumer.cpp"
        command = self.object_args(context, consumer, output, pcms)
        source = context["source"] / "sample.cppm"
        producer = self.produce_args(context, source, output, pcms)
        module_map = directory / "module.modulemap"
        module_map.write_text('module Unsupported { header "header.hpp" }\n', encoding="utf-8")
        header = directory / "header.hpp"
        header.write_text("struct HeaderOnly {};\n", encoding="utf-8")
        pch = directory / "ordinary.pch"
        self.run(directory, "prepare-pch", [context["driver"], *context["flags"],
                 "-x", "c++-header", "--precompile", header, "-o", pch])
        interface = [context["driver"], *context["flags"],
                     *self.bindings({name: pcm for name, pcm in pcms.items()
                                     if name != "fixture_sample"}),
                     "-c", source, "-o", output]
        modes = [
            ("one-phase-interface", interface),
            ("combined-bmi-object",
             interface + ["-fmodule-output=" + str(directory / "combined.pcm")]),
            ("implicit-modules", command + ["-fmodules", "-fimplicit-modules"]),
            ("implicit-module-maps", command + ["-fimplicit-module-maps"]),
            ("module-map", command + ["-fmodule-map-file=" + str(module_map)]),
            ("prebuilt-discovery", command + ["-fprebuilt-module-path=" + str(directory)]),
            ("unnamed-binding", command + ["-fmodule-file=" + str(pcms["fixture_base"])]),
            ("pch-mixture", command + ["-include-pch", pch]),
            ("lto", command + ["-flto"]),
            ("embedded-bitcode", command + ["-fembed-bitcode=all"]),
            ("offloading-frontend", command + ["-Xclang", "-fopenmp-is-target-device"]),
            ("object-ast-container", producer + ["-Xclang", "-fmodule-format=obj"]),
            ("header-unit-producer", [context["driver"], *context["flags"], "-x", "c++-header",
                                      "-fmodule-header=user", "--precompile", header, "-o", output]),
        ]
        for label, args in modes:
            self.run(directory, label + "-plan", [*args, "-###"])
            self.reject(directory, label, context, args,
                        protected | snapshot([module_map, header, pch]), unsupported=True)
        require(not (directory / "combined.pcm").exists(), "rejected one-phase job published a BMI")
        inactive = directory / "inactive module-output option"
        inactive.mkdir()
        ignored = inactive / "ignored.pcm"
        ignored.write_bytes(SENTINEL)
        obj = inactive / "native object.o"
        self.run(inactive, "consume", [*self.prefix(context, "no-passes"),
                 *self.object_args(context, consumer, obj, pcms),
                 "-fmodule-output=" + str(ignored)])
        self.native_witness(inactive, obj, "module_consumer_selected")
        unchanged(protected | {ignored: SENTINEL}, "driver-ignored module output")

    def effective_bindings(self, directory):
        context = self.prepare(directory)
        pcms = self.graph(directory / "plain graph", context)
        output = directory / "effective object.o"
        protected = context["inputs"] | snapshot(pcms.values())
        consumer = context["source"] / "consumer.cpp"
        wrong = directory / "overridden nonexistent.pcm"
        prefix = [context["driver"], *context["flags"], f"-fmodule-file=fixture_sample={wrong}"]
        args = [*prefix, *self.bindings(pcms), "-c", consumer, "-o", output]
        self.run(directory, "last-binding-wins", [*self.prefix(context, "no-passes"), *args])
        proof = directory / "effective binding code"
        proof.mkdir()
        self.native_witness(proof, output, "module_consumer_selected")
        self.reject(directory, "last-invalid-binding-wins", context,
                    self.object_args(context, consumer, output, pcms)
                    + [f"-fmodule-file=fixture_sample={wrong}"], protected | snapshot([output]))
        # A cache's extension is not its kind. Quotes/spaces remain real filenames.
        injected = directory / "quoted ' module.cache"
        shutil.copy2(pcms["fixture_base"], injected)
        bindings = pcms | {"fixture_base": injected}
        self.run(directory, "quoted-metadata-header", [*self.prefix(context, "no-passes"),
                 *self.object_args(context, consumer, output, bindings)])
        proof = directory / "quoted cache code"
        proof.mkdir()
        self.native_witness(proof, output, "module_consumer_selected")
        guarded = protected | snapshot([injected, output])
        self.reject(directory, "quoted-header-wrong-module", context,
                    self.object_args(context, consumer, output,
                                     bindings | {"fixture_sample": injected}), guarded)
        if os.name != "nt":
            newline = directory / "quoted '\nInterface Unit 'fake' is the Primary Module at index #1\n.cache"
            shutil.copy2(pcms["fixture_base"], newline)
            try:
                self.reject(directory, "newline-header-cannot-spoof-module", context,
                            self.object_args(context, consumer, output,
                                             pcms | {"fixture_sample": newline}),
                            guarded | snapshot([newline]))
            finally:
                newline.unlink(missing_ok=True)
        unchanged(protected, "effective bindings and metadata filenames")


def run_suite(runner):
    suite = ModuleSuite(runner)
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
        if not runner.case("modules/native/preflight", suite.preflight):
            return
        for name, action in (("producer-consumer", suite.positive),
                             ("failure-preservation", suite.failures), ("aliases", suite.aliases),
                             ("unsupported", suite.options), ("effective-bindings", suite.effective_bindings)):
            runner.case("modules/native/" + name, action)
    finally:
        if old_error_mode is not None:
            set_error_mode(old_error_mode)
        if previous is None:
            runner.env.pop("LYRA_COVERAGE", None)
        else:
            runner.env["LYRA_COVERAGE"] = previous
