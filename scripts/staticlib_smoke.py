# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Native staticlib delivery qualification, plus its independent archive recorder.

This recorder is test evidence, not a reference-code audit. Never replace a
publisher's configured audit hook with it.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import sys

from archive_oracle import compare, members

ROOT = Path(__file__).resolve().parents[1]
EXE = ".exe" if os.name == "nt" else ""
CRATE = "static_probe"
DEPENDENCY = "static_probe_dependency"
SIMILAR = "static_probe_dependency_extra"
MESSAGE = b"staticlib constructor string survives every ABI call"
DEPENDENCY_MESSAGE = b"staticlib selected dependency string lifetime"
IMPORT_FLAGS = ["--import-obfuscate", "--import-map", "static_provider_value=static_provider_anchor"]
PROFILES = {
    "no-passes": [],
    "string-constant": ["--string-enc", "--constant-blind"],
    "string-gep-basic": ["--string-enc", "--gep-offset", "--mba", "--constant-blind"],
    "string-gep-advanced": ["--string-enc", "--gep-offset", "--mba-advanced", "--constant-blind"],
    "string-vm": ["--string-enc", "--virtualize"],
    "import-constant": [*IMPORT_FLAGS, "--constant-blind"],
}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def cgu_member(data, ir):
    source = re.search(r'^source_filename = "([\w.\-]+)"$', ir, re.MULTILINE)
    require(source is not None, "missing emitted CGU source identity")
    suffix = "." + source[1] + ".rcgu."
    found = [m.name for m in members(data)
             if m.name.endswith((suffix + "o", suffix + "obj"))]
    require(len(found) == 1, f"expected exactly one emitted CGU member: {found}")
    return found[0]


def record(action, arguments):
    evidence = Path(os.environ["STATICLIB_EVIDENCE"])
    evidence.mkdir(parents=True, exist_ok=True)
    if action == "link":
        # Retain the original link inputs as well as the transformed archive
        # evidence; the real native consumer, not this callback, validates links.
        serial = len(list(evidence.glob("link-*.json")))
        (evidence / f"link-{serial}.json").write_text(json.dumps(arguments, indent=2) + "\n", encoding="utf-8")
        return
    require(action in ("archive-save", "archive-finish") and len(arguments) == 2,
            f"unexpected archive recorder action: {action}")
    crate, archive_name = arguments
    archive = Path(archive_name)
    key = crate + "--" + archive.name
    before = evidence / (key + ".before")
    if action == "archive-save":
        require(not before.exists(), "an archive was intercepted more than once")
        shutil.copy2(archive, before)
        return
    original, changed = before.read_bytes(), archive.read_bytes()
    obf = Path(os.environ["LYRA_OBF_DIR"])
    ir = (obf / (crate + ".obf.ll")).read_text(encoding="utf-8")
    member = cgu_member(original, ir)
    replacement = (obf / (crate + ".obf.o")).read_bytes()
    report = compare(original, changed, {member: replacement})
    original_member = next(m.payload for m in members(original) if m.name == member)
    require(original != changed or original_member == replacement, "selected archive was not replaced")
    shutil.copy2(archive, evidence / (key + ".after"))
    (evidence / (key + ".json")).write_text(
        json.dumps(report | {"crate": crate, "changed": original != changed}, indent=2) + "\n",
        encoding="utf-8",
    )


def native_libraries(log):
    found = re.findall(r"native-static-libs:\s*([^\r\n]+)", log)
    require(found, "rustc did not report downstream native-static-libs")
    # Cargo JSON diagnostics quote rendered messages; plain stderr is preferred.
    value = found[-1].split("\\n", 1)[0]
    flags = shlex.split(value, posix=os.name != "nt")
    require(flags and all(
        flag.startswith("-l")
        or flag.lower().endswith(".lib")
        or bool(re.fullmatch(r"/defaultlib:[A-Za-z0-9_.\-]+", flag, re.IGNORECASE))
        for flag in flags
    ), f"unexpected native-static-libs syntax: {flags}")
    return flags


def clang_link_libraries(libraries):
    forwarded = []
    if any(flag.lower() == "/defaultlib:msvcrt" for flag in libraries):
        forwarded += ["-fms-runtime-lib=dll", "-Wl,/nodefaultlib:libcmt"]
    for flag in libraries:
        if flag.lower().startswith("/defaultlib:") or flag.lower().endswith(".lib"):
            forwarded.append("-Wl," + flag)
        else:
            forwarded.append(flag)
    return forwarded


def hashes(paths):
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(paths)}


def coverage(directory, selected, flags):
    files = list((directory / "tmp").rglob("*.obf.ll"))
    require(sorted(p.name for p in files) == sorted(crate + ".obf.ll" for crate in selected),
            "host/unselected crate transformed, or selected crate missing/duplicated")
    texts = {p.name.removesuffix(".obf.ll"): p.read_text(encoding="utf-8") for p in files}
    output = (directory / "lyra.stdout.log").read_text(encoding="utf-8")
    rows = [json.loads(line.removeprefix("LYRA_COVERAGE ")) for line in output.splitlines()
            if line.startswith("LYRA_COVERAGE ")]
    enabled = {flag[2:] for flag in flags if flag.startswith("--") and flag != "--import-map"}
    require({row["pass"] for row in rows} == enabled, "coverage stages disagree with selected profile")
    for stage in enabled:
        matching = [row for row in rows if row["pass"] == stage]
        require(len(matching) == len(selected), f"{stage}: duplicate/missing transformation count")
        require(sum(row["transformed"] for row in matching) > 0,
                f"{stage}: no actual transformed-site coverage")
    for stage, pattern in (
        ("constant-blind", r"^\s*%[^\n=]+ = xor\b[^\n]*!lyra\.constant_blind !\d+"),
        ("gep-offset", r"^\s*%[^\n=]+ = getelementptr\b[^\n]*!lyra\.gep_offset !\d+"),
        ("virtualize", r'^@[^\n=]+\.lyra\.vm\.bytecode"? ='),
    ):
        actual = sum(len(re.findall(pattern, text, re.MULTILINE)) for text in texts.values())
        reported = sum(row["transformed"] for row in rows if row["pass"] == stage)
        require(actual == reported, f"{stage}: retained sites {actual} != coverage {reported}")
    if "constant-blind" in enabled:
        for crate, function in ((CRATE, "static_value"), (DEPENDENCY, "static_dependency_value")):
            if crate in selected:
                body = re.search(r"^define[^\n]*@" + function + r"\([^\n]*\n(.*?)^}",
                                 texts[crate], re.MULTILINE | re.DOTALL)
                require(body and "!lyra.constant_blind" in body[1],
                        f"{function}: executed integer witness was not transformed")
    if "gep-offset" in enabled and CRATE in selected:
        body = re.search(r"^define[^\n]*@static_field\([^\n]*\n(.*?)^}",
                         texts[CRATE], re.MULTILINE | re.DOTALL)
        require(body and len(re.findall(
                    r"^\s*%[^\n=]+ = getelementptr\b[^\n]*!lyra\.gep_offset !\d+",
                    body[1], re.MULTILINE)) == 1,
                "executed field-identity witness needs exactly one transformed GEP")
    if "virtualize" in enabled:
        for crate, function in ((CRATE, "static_value"), (DEPENDENCY, "static_dependency_value")):
            if crate in selected:
                require("@" + function + ".lyra.vm.bytecode" in texts[crate],
                        f"{function}: executed integer witness was not virtualized")
    if "import-obfuscate" in enabled:
        matching = [row for row in rows if row["pass"] == "import-obfuscate"]
        require(all(row["transformed"] == row["calls_rewritten"] == 1 for row in matching),
                "each selected import module must rewrite exactly its one configured ordinary call")
        for crate, function in ((CRATE, "static_import_value"), (DEPENDENCY, "static_dependency_import")):
            if crate in selected:
                body = re.search(r"^define[^\n]*@" + function + r"\([^\n]*\n(.*?)^}",
                                 texts[crate], re.MULTILINE | re.DOTALL)
                require(body and "@static_provider_value" not in body[1]
                        and len(re.findall(r"\bcall (?:noundef )?i32 %", body[1])) == 1,
                        "executed import witness did not retain exactly one indirect target call")
    return texts


def run_suite(runner, full=False, profile_names=None, seeds=None):
    require("LYRA_AUDIT_SCRIPT" not in os.environ,
            "staticlib qualification must not replace a configured publisher audit hook")
    clang = runner.llvm_bin / ("clang" + EXE)
    for layout in ("static-only", "mixed"):
        project = runner.output / "staticlib" / layout / "project with spaces"
        baseline_state = {}
        saved_env = runner.env.copy()

        def consumer(directory, archive, libraries, label="static"):
            executable = directory / (label + EXE)
            provider = baseline_state["provider"]
            runtime = [] if os.name == "nt" else ["-Wl,-rpath," + str(provider.parent)]
            if os.name == "nt":
                destination = directory / provider.name
                if provider.resolve() != destination.resolve():
                    shutil.copy2(provider, destination)
            runner.run(directory, label + "-link", [clang, project / "consumer.c", archive,
                       "-L" + str(provider.parent), *clang_link_libraries(libraries), *runtime,
                       "-o", executable])
            stdout, stderr = runner.run(directory, label + "-run", [executable], cwd=directory,
                                        timeout=30, capture=True)
            require(stdout.replace(b"\r\n", b"\n") ==
                    b"staticlib ABI, lifetime, identity and caught unwind passed\n" and not stderr,
                    "native C consumer ABI/lifetime/unwind mismatch")

        def baseline(directory):
            shutil.copytree(ROOT / "tests/staticlib_project", project,
                            ignore=shutil.ignore_patterns("target"))
            if layout == "static-only":
                manifest = project / "Cargo.toml"
                manifest.write_text(
                    manifest.read_text(encoding="utf-8").replace(
                        '["staticlib", "rlib", "cdylib"]', '["staticlib"]'
                    ),
                    encoding="utf-8",
                )
            provider_name = ("static_provider.dll" if os.name == "nt" else
                             "libstatic_provider.dylib" if sys.platform == "darwin" else "libstatic_provider.so")
            provider = directory / provider_name
            provider_flags = (["-dynamiclib", "-Wl,-install_name," + str(provider)]
                              if sys.platform == "darwin" else ["-shared"])
            if os.name == "nt":
                provider_flags += ["-Wl,/IMPLIB:" + str(directory / "static_provider.lib")]
            else:
                provider_flags += ["-fPIC"]
            runner.run(directory, "provider", [clang, *provider_flags, project / "provider.c", "-o", provider])
            baseline_state["provider"] = provider
            runner.env["STATIC_PROVIDER_DIR"] = str(directory)
            runner.run(directory, "cargo", ["cargo", "rustc", "--release", "--target", runner.target,
                       "--features", "imports", "--lib", "--", "--print=native-static-libs"], cwd=project)
            libraries = native_libraries((directory / "cargo.stderr.log").read_text(encoding="utf-8"))
            release = project / "target" / runner.target / "release"
            name = "static_probe.lib" if "windows-msvc" in runner.target else "libstatic_probe.a"
            baseline_state["archive_name"] = name
            archive = directory / name
            shutil.copy2(release / name, archive)
            baseline_state["archive"] = archive
            baseline_state["host"] = hashes((project / "target/release").rglob("libstatic_probe_dependency-*.rlib"))
            baseline_state["similar"] = hashes(release.rglob("libstatic_probe_dependency_extra-*.rlib"))
            require(baseline_state["host"] and baseline_state["similar"], "missing host/unselected dependency baseline")
            consumer(directory, archive, libraries)

        try:
            if not runner.case(f"staticlib/{layout}/baseline", baseline):
                continue
            profiles = PROFILES if full else {name: PROFILES[name] for name in
                                             ("no-passes", "string-constant", "import-constant")}
            cases = [(name, flags, [CRATE, DEPENDENCY]) for name, flags in profiles.items()]
            cases.append(("dependency-only", PROFILES["string-constant"], [DEPENDENCY]))
            cases.append(("import-dependency-only", PROFILES["import-constant"], [DEPENDENCY]))
            if profile_names:
                require(set(profile_names) <= {name for name, _, _ in cases},
                        "requested staticlib profile is not in this suite")
                cases = [case for case in cases if case[0] in profile_names]
            for profile, flags, selected in cases:
                for seed in (seeds if seeds is not None else [0, 1, 42] if full and flags else [0]):
                    def transformed(directory):
                        archive = directory / baseline_state["archive_name"]
                        evidence = directory / "archive-evidence"
                        runner.env.update(LYRA_COVERAGE="1", LYRA_AUDIT_SCRIPT=str(Path(__file__).resolve()),
                                          LYRA_AUDIT_PYTHON=sys.executable, STATICLIB_EVIDENCE=str(evidence))
                        command = [runner.lyra, "--project", project, "--crate-type", "staticlib",
                                   "--output", archive, "--target", runner.target, "--features", "imports",
                                   "--seed", str(seed), "--keep-temps", *flags]
                        for crate in selected:
                            command += ["--obfuscate-crate", crate]
                        runner.run(directory, "lyra", command, cwd=project)
                        texts = coverage(directory, selected, flags)
                        release = project / "target" / runner.target / "release"
                        require(hashes((project / "target/release").rglob("libstatic_probe_dependency-*.rlib"))
                                == baseline_state["host"], "host build dependency archive bytes changed")
                        require(hashes(release.rglob("libstatic_probe_dependency_extra-*.rlib"))
                                == baseline_state["similar"], "unselected similarly named dependency archive changed")
                        reports = [json.loads(p.read_text(encoding="utf-8")) for p in evidence.glob("*.json")
                                   if not p.name.startswith("link-")]
                        expected = {DEPENDENCY: 1}
                        if CRATE in selected:
                            expected[CRATE] = 2 if layout == "mixed" else 1
                        require({crate: sum(row["crate"] == crate for row in reports) for crate in selected}
                                == expected and len(reports) == sum(expected.values()),
                                "missing/duplicate archive replacements or host interception")
                        if flags:
                            require(all(row["changed"] for row in reports),
                                    "transformed archive bytes did not change")
                        final_members = members(archive.read_bytes())
                        for crate in selected:
                            generated = next((directory / "tmp").rglob(crate + ".obf.o")).read_bytes()
                            name = cgu_member(archive.read_bytes(), texts[crate])
                            require(next(m.payload for m in final_members if m.name == name) == generated,
                                    f"{crate}: delivered staticlib does not contain the shared generated object")
                        if CRATE not in selected:
                            old = [m for m in members(baseline_state["archive"].read_bytes())
                                   if re.search(r"\.static_probe\.[a-f0-9]+-cgu\.0\.rcgu\.(?:o|obj)$", m.name)]
                            require(len(old) == 1, "plain build has no unique root CGU")
                            # `cargo rustc --print` and `cargo build` have different
                            # extra-filename fingerprints. Match the unchanged
                            # emitted CGU identity, then require byte-identical code.
                            identity = old[0].name[old[0].name.index(".static_probe."):]
                            current = [m for m in final_members if m.name.endswith(identity)]
                            require(len(current) == 1 and current[0].payload == old[0].payload
                                    and current[0].metadata == old[0].metadata,
                                    "unselected root CGU bytes or metadata changed")
                        if "--string-enc" in flags:
                            for crate, canary in ((CRATE, MESSAGE), (DEPENDENCY, DEPENDENCY_MESSAGE)):
                                if crate in selected:
                                    generated = next((directory / "tmp").rglob(crate + ".obf.o")).read_bytes()
                                    require(canary not in generated, f"{crate}: executed string remained plaintext")
                        libraries = native_libraries((directory / "lyra.stderr.log").read_text(encoding="utf-8"))
                        if "--import-obfuscate" in flags:
                            loader = "kernel32.lib" if os.name == "nt" else "-lSystem" if sys.platform == "darwin" else "-ldl"
                            require(loader.lower() in {flag.lower() for flag in libraries},
                                    "required target loader library missing from compiler diagnostics")
                        consumer(directory, archive, libraries)
                        if layout == "mixed":
                            # Link against the very rlib delivered by the same rustc
                            # invocation, rather than accidentally rebuilding it.
                            rust_source = directory / "rlib_consumer.rs"
                            rust_source.write_text('fn main() { assert_eq!(static_probe::static_value(42), '
                                                   '(42u32 ^ 0x12345678).wrapping_mul(3).wrapping_add(11)); '
                                                   'assert_eq!(static_probe::static_caught_unwind(), 7); }\n',
                                                   encoding="utf-8")
                            executable = directory / ("rlib-consumer" + EXE)
                            runner.run(directory, "rlib-link", ["rustc", rust_source, "--edition=2024", "--target", runner.target,
                                       "--extern", "static_probe=" + str(release / "libstatic_probe.rlib"),
                                       *["-Ldependency=" + str(path) for path in
                                         sorted({path.parent for path in release.rglob("*.rlib")})],
                                       "-Lnative=" + str(baseline_state["provider"].parent), "-o", executable])
                            if os.name != "nt":
                                key = "DYLD_LIBRARY_PATH" if sys.platform == "darwin" else "LD_LIBRARY_PATH"
                                runner.env[key] = str(baseline_state["provider"].parent)
                            runner.run(directory, "rlib-run", [executable], cwd=directory, timeout=30)
                            shared_name = ("static_probe.dll" if os.name == "nt" else
                                           "libstatic_probe.dylib" if sys.platform == "darwin" else "libstatic_probe.so")
                            shared = directory / shared_name
                            shutil.copy2(release / shared_name, shared)
                            link_input = shared
                            if os.name == "nt":
                                link_input = directory / "static_probe.dll.lib"
                                shutil.copy2(release / link_input.name, link_input)
                            consumer(directory, link_input, [], label="shared")
                        (directory / "qualification.json").write_text(json.dumps(
                            {"layout": layout, "seed": seed, "selected": selected,
                             "native_libraries": libraries, "archives": reports,
                             "host_archives": baseline_state["host"], "unselected_archives": baseline_state["similar"]},
                            indent=2) + "\n", encoding="utf-8")
                    runner.case(f"staticlib/{layout}/{profile}/seed-{seed}", transformed)
        finally:
            runner.env.clear()
            runner.env.update(saved_env)


if __name__ == "__main__":
    arguments = sys.stdin.buffer.read().split(b"\0")
    require(arguments[-1] == b"", "unterminated archive recorder arguments")
    record(sys.argv[1], [argument.decode("utf-8") for argument in arguments[:-1]])
