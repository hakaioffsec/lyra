#!/usr/bin/env python3
# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build and exercise public samples using the patched LLVM 23 SDK and Rust host."""

import argparse
import concurrent.futures
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import statistics
import sys
import threading
import time
import traceback
import xml.etree.ElementTree as ET

from build_llvm import _filesystem_path
import clang_toolchain
from pe_oracle import (check_section_report, check_section_size_report, compare_section_names,
                       compare_section_sizes, compare_stripped, pe_machine, pe_sections,
                       section_size_budget)


ROOT = Path(__file__).resolve().parents[1]
EXE = ".exe" if os.name == "nt" else ""
NATIVE_FLAGS = ["--string-enc", "--function-clone", "--block-outline", "--opaque-predicates", "--control-flow-flatten", "--shuffle-blocks", "--indirect-branch", "--indirect-call", "--mba"]
NATIVE_ADVANCED_FLAGS = [flag if flag != "--mba" else "--mba-advanced" for flag in NATIVE_FLAGS]
TEN_FLAGS = [NATIVE_FLAGS[0], "--virtualize", *NATIVE_FLAGS[1:]]
TEN_ADVANCED_FLAGS = [flag if flag != "--mba" else "--mba-advanced" for flag in TEN_FLAGS]
FLAGS = [*TEN_FLAGS, "--constant-blind"]
ADVANCED_FLAGS = [*TEN_ADVANCED_FLAGS, "--constant-blind"]
SWITCH_PROFILES = {"indirect-branch": ["--indirect-branch"],
                   "branch-mba": ["--indirect-branch", "--mba"],
                   "branch-mba-advanced": ["--indirect-branch", "--mba-advanced"],
                   "branch-constant": ["--indirect-branch", "--constant-blind"],
                   "all-eleven": FLAGS, "all-eleven-advanced": ADVANCED_FLAGS}
VM_SWITCH_PROFILES = {"virtualize": ["--virtualize"],
                      "vm-branch-call": ["--virtualize", "--indirect-branch", "--indirect-call"],
                      "vm-basic": ["--virtualize", "--mba"],
                      "vm-advanced": ["--virtualize", "--mba-advanced"],
                      "vm-constant": ["--virtualize", "--constant-blind"],
                      "all-ten": TEN_FLAGS, "all-ten-advanced": TEN_ADVANCED_FLAGS,
                      "all-eleven": FLAGS, "all-eleven-advanced": ADVANCED_FLAGS}
VM_SWITCH_FUNCTIONS = ("vm_switch_widths", "vm_switch_sparse", "vm_switch_loop", "vm_switch_effects")
IMPORT_TARGETS = ("lyra_secret_scalar_7C9A", "lyra_secret_aggregate_7C9A",
                  "lyra_secret_error_7C9A", "lyra_secret_throw_7C9A")
IMPORT_EXCLUSIONS = tuple("lyra_excluded_" + name for name in
                          ("startup", "pure", "const", "address", "weak", "data", "variadic"))


def import_flags(targets=IMPORT_TARGETS):
    return ["--import-obfuscate", *[arg for name in targets
                                  for arg in ("--import-map", name + "=lyra_provider_anchor")]]


IMPORT_PROFILES = {"import-only": import_flags(),
                   "import-constant": [*import_flags(), "--constant-blind"],
                   "all-twelve": [*import_flags(), *FLAGS],
                   "all-twelve-advanced": [*import_flags(), *ADVANCED_FLAGS]}

# Keep the native9/10/11 and mapped all12 baselines unchanged.
GEP_FLAGS = [*TEN_FLAGS[:-1], "--gep-offset", TEN_FLAGS[-1], "--constant-blind"]
GEP_ADVANCED_FLAGS = [flag if flag != "--mba" else "--mba-advanced" for flag in GEP_FLAGS]
GEP_PROFILES = {"plain": None, "no-passes": [],
                "gep-offset": ["--gep-offset"],
                "gep-basic": ["--gep-offset", "--mba"],
                "gep-advanced": ["--gep-offset", "--mba-advanced"],
                "gep-constant": ["--gep-offset", "--constant-blind"],
                "gep-cfg": ["--control-flow-flatten", "--indirect-branch", "--indirect-call", "--gep-offset"],
                "gep-vm": ["--virtualize", "--gep-offset"],
                "all-twelve-gep": GEP_FLAGS, "all-twelve-gep-advanced": GEP_ADVANCED_FLAGS}
IMPORT_GEP_PROFILES = {"all-thirteen": [*import_flags(), *GEP_FLAGS],
                       "all-thirteen-advanced": [*import_flags(), *GEP_ADVANCED_FLAGS]}
GEP_FUNCTION_SITES = {"gep_padded": 1, "gep_packed": 1, "gep_nested": 1,
                      "gep_negative": 1, "gep_onepast": 1, "gep_wide_index": 1,
                      "gep_effects": 2, "gep_timed": 1, "gep_cfg": 1,
                      "gep_vm_candidate": 1}
GEP_UNCHANGED_FUNCTIONS = ("gep_dynamic", "gep_vector", "gep_zero", "gep_weak", "gep_nondefault")
GLOBAL_FLAGS = [flag for old in GEP_FLAGS for flag in
                (["--indirect-global", old] if old == "--indirect-call" else [old])]
GLOBAL_ADVANCED_FLAGS = [flag if flag != "--mba" else "--mba-advanced" for flag in GLOBAL_FLAGS]
GLOBAL_PROFILES = {"plain": None, "no-passes": [],
                   "indirect-global": ["--indirect-global"],
                   "global-gep": ["--indirect-global", "--gep-offset"],
                   "global-basic": ["--indirect-global", "--mba"],
                   "global-advanced": ["--indirect-global", "--mba-advanced"],
                   "global-constant": ["--indirect-global", "--constant-blind"],
                   "global-cfg": ["--control-flow-flatten", "--indirect-branch", "--indirect-call", "--indirect-global"],
                   "global-vm": ["--virtualize", "--indirect-global"],
                   "all-thirteen-global": GLOBAL_FLAGS,
                   "all-thirteen-global-advanced": GLOBAL_ADVANCED_FLAGS}
IMPORT_GLOBAL_PROFILES = {"all-fourteen": [*import_flags(), *GLOBAL_FLAGS],
                          "all-fourteen-advanced": [*import_flags(), *GLOBAL_ADVANCED_FLAGS]}
GLOBAL_FUNCTION_SITES = {"global_identity": 1, "global_timed": 1, "global_read": 1,
                         "global_write": 1, "global_effects": 4, "global_field": 1,
                         "global_gep": 1, "global_select": 2, "global_compare": 1,
                         "global_call": 1, "global_cfg": 1}
GLOBAL_EXCLUDED_FUNCTIONS = {
    "global_startup_leaf": "global_startup_value", "global_dtor": "global_startup_value",
    "global_startup_read": "global_startup_value", "global_sensitive": "global_sensitive_value",
    "global_sensitive_read": "global_sensitive_value", "global_tls": "global_tls_value",
    "global_weak": "global_weak_value", "global_external": "global_external_value"}
ARRAY_FLAGS = ["--array-encode", *GLOBAL_FLAGS]
ARRAY_ADVANCED_FLAGS = ["--array-encode", *GLOBAL_ADVANCED_FLAGS]
ARRAY_PROFILES = {"plain": None, "no-passes": [],
                  "array-encode": ["--array-encode"],
                  "array-string": ["--array-encode", "--string-enc"],
                  "array-global-gep": ["--array-encode", "--indirect-global", "--gep-offset"],
                  "array-basic": ["--array-encode", "--mba"],
                  "array-advanced": ["--array-encode", "--mba-advanced"],
                  "array-constant": ["--array-encode", "--constant-blind"],
                  "array-cfg": ["--array-encode", "--control-flow-flatten", "--indirect-branch", "--indirect-call"],
                  "array-vm": ["--array-encode", "--virtualize"],
                  "all-fourteen-array": ARRAY_FLAGS,
                  "all-fourteen-array-advanced": ARRAY_ADVANCED_FLAGS}
IMPORT_ARRAY_PROFILES = {"all-fifteen": [*import_flags(), *ARRAY_FLAGS],
                         "all-fifteen-advanced": [*import_flags(), *ARRAY_ADVANCED_FLAGS]}
IMPORT_ARRAY_PROFILES.update({name + "-super": [*flags, "--vm-superinstructions"]
                              for name, flags in IMPORT_ARRAY_PROFILES.items()})
VM_SUPER_PROFILES = {
    "vm-super": ["--virtualize", "--vm-superinstructions"],
    **{name + "-super": [*flags, "--vm-superinstructions"]
       for name, flags in VM_SWITCH_PROFILES.items() if name != "virtualize"},
    "all-twelve-gep-super": [*GEP_FLAGS, "--vm-superinstructions"],
    "all-twelve-gep-advanced-super": [*GEP_ADVANCED_FLAGS, "--vm-superinstructions"],
    "all-thirteen-global-super": [*GLOBAL_FLAGS, "--vm-superinstructions"],
    "all-thirteen-global-advanced-super": [*GLOBAL_ADVANCED_FLAGS, "--vm-superinstructions"],
    "all-fourteen-array-super": [*ARRAY_FLAGS, "--vm-superinstructions"],
    "all-fourteen-array-advanced-super": [*ARRAY_ADVANCED_FLAGS, "--vm-superinstructions"],
}
VM_SWITCH_PROFILES.update(VM_SUPER_PROFILES)
VM_SUPER_FUNCTIONS = ("vm_super_timed", "vm_super_effects", "vm_super_calls", "vm_super_switch")
ARRAY_GLOBALS = ("array_bytes", "array_halves", "array_words", "array_longs",
                 "array_nested", "array_rust", "array_copies", "array_memorynone")
ARRAY_READERS = ("array_timed", "array_read16", "array_read32", "array_read64",
                 "array_half", "array_word", "array_long", "array_nested_read",
                 "array_rust_read", "array_none", "array_cfg")
ARRAY_COPIES = {"array_copy_full": 8, "array_copy_partial": 3,
                "array_copy_tail": 10, "array_copy_inline": 2}
ARRAY_EXCLUDED = ("array_unknown", "array_escape", "array_volatile", "array_atomic",
                  "array_startup", "array_tls", "array_sensitive", "array_select",
                  "array_range", "array_badcopy")
ARRAY_PAYLOADS = (b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!?",
                  b"Copy payload: readonly source never becomes a plaintext cache!!$",
                  b"RustByteBacked!?")
STDOUT = (
    "This is a secret message that should be encrypted.\n"
    "Calculation result: 7\n"
    "Value is large!\n"
    "And it's even.\n"
    "Check passed!\n"
    "FFT bin[0] = (9.0, 0.0)\n"
    "FFT bin[1] = (1.0, 0.0)\n"
).encode()
CANARIES = {
    "test_project": STDOUT.splitlines()[0],
    "test_dll_project": b"lyra-dll: secret message that must be decrypted at DLL_PROCESS_ATTACH time",
}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)

def coverage_passes(flags):
    return {flag[2:] for flag in flags
            if flag not in ("--array-encode-indexed", "--vm-superinstructions", "--vm-handler-diversify", "--vm-handler-nonlinear", "--vm-keyed-bytecode", "--vm-opaque-dispatch", "--function-merge-heterogeneous", "--arg-pack", "--gep-dynamic", "--string-lazy", "--string-stack", "--opaque-predicates-coupled", "--flatten-keyed", "--flatten-distributed", "--indirect-global-extended", "--shuffle-layout", "--constant-blind-fp", "--constant-blind-icmp")}
def validate_vm_stats(row, enabled, diversify_enabled=False):
    count = row["transformed"]
    for key, bound in (("bytecode_records", 512), ("register_slots", 256),
                       ("handlers", 512), ("instructions_added", 4096),
                       ("superinstructions", 16), ("superinstruction_handlers", 8),
                       ("diversified_handlers", 8)):
        require(type(row[key]) is int and 0 <= row[key] <= bound * count,
                f"VM exceeded {key} successful-function budget: {row}")
    require(row["superinstruction_handlers"] <= row["superinstructions"]
            and row["superinstruction_handlers"] <= row["handlers"]
            and type(row["unfused_bytecode_records"]) is int
            and row["unfused_bytecode_records"] == row["bytecode_records"] + row["superinstructions"],
            f"invalid VM fusion accounting: {row}")
    if not enabled:
        require(row["superinstructions"] == row["superinstruction_handlers"] == 0,
                f"legacy VM unexpectedly fused source operations: {row}")
    require(type(row["diversified_variants"]) is int
            and type(row["diversified_sites"]) is int
            and 0 <= row["diversified_variants"] * 2 <= row["diversified_handlers"]
            and row["diversified_handlers"] <= row["handlers"]
            and 0 <= row["diversified_sites"] <= row["bytecode_records"]
            and (row["diversified_handlers"] == 0) == (row["diversified_sites"] == 0),
            f"invalid VM handler-diversification accounting: {row}")
    if not diversify_enabled:
        require(row["diversified_handlers"] == row["diversified_variants"] == row["diversified_sites"] == 0,
                f"legacy VM unexpectedly diversified handlers: {row}")
    intrinsic_fields = ("bswap_calls", "bitreverse_calls", "ctpop_calls",
                        "funnel_shift_calls", "minmax_calls", "abs_calls")
    require(all(type(row[key]) is int and row[key] >= 0 for key in intrinsic_fields)
            and sum(row[key] for key in intrinsic_fields) <= row["bytecode_records"],
            f"invalid successful-source intrinsic accounting: {row}")


def clean_environment(llvm_bin):
    # Do not let a developer's target directory, rustflags, wrappers or prior
    # Lyra invocation bypass interception or clean anything outside the copy.
    env = {key: value for key, value in os.environ.items()
           if not key.upper().startswith(("LYRA_", "CARGO_TARGET_", "CARGO_PROFILE_"))
           and key.upper() not in {"RUSTFLAGS", "RUSTDOCFLAGS", "CARGO_ENCODED_RUSTFLAGS",
                                   "CARGO_ENCODED_RUSTDOCFLAGS", "RUSTC_WRAPPER",
                                   "RUSTC_WORKSPACE_WRAPPER", "CARGO_BUILD_TARGET",
                                   "CARGO_BUILD_RUSTFLAGS", "CARGO_BUILD_RUSTC_WRAPPER",
                                   "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER", "CARGO_BUILD_TARGET_DIR"}}
    env.update(LYRA_LLVM_BIN=str(llvm_bin), CARGO_PROFILE_RELEASE_LTO="off",
               CARGO_PROFILE_RELEASE_CODEGEN_UNITS="1", CARGO_NET_OFFLINE="true",
               CARGO_TERM_COLOR="never")
    return env


def remove_tree(path, *, ignore_errors=False):
    """Remove an owned fixture tree without Windows MAX_PATH truncation."""
    shutil.rmtree(_filesystem_path(path), ignore_errors=ignore_errors)


class Runner:
    _PRUNE_KEEP_SUFFIXES = frozenset({
        ".log", ".json", ".xml", ".txt", ".d", ".rsp", ".md", ".csv",
        ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".rs",
        ".toml", ".cmake", ".sh", ".cmd", ".bat", ".ini", ".py",
    })
    _PRUNE_DROP_SUFFIXES = frozenset({
        ".o", ".obj", ".ll", ".bc", ".ir", ".s", ".asm", ".a", ".lib", ".so",
        ".dylib", ".dll", ".exe", ".pdb", ".ilk", ".exp", ".pch", ".pcm",
        ".rlib", ".rmeta", ".dwo", ".tbd", ".map", ".before", ".after",
        ".bin", ".out", ".cache",
    })

    def __init__(self, output, llvm_bin, lyra, *, clang_toolchain=None,
                 jobs=1, prune_passed=False, save_every=25, print_lock=None):
        self.output, self.llvm_bin, self.lyra = output, llvm_bin, lyra
        self.env = clean_environment(llvm_bin)
        self.clang_toolchain = clang_toolchain
        if clang_toolchain is not None:
            self.env["PATH"] = str(clang_toolchain.prefix / "bin") + os.pathsep + self.env["PATH"]
        self.report = {"schema_version": 1, "versions": {"rustc": None, "llvm": {}, "target": None},
                       "results": []}
        self.jobs = max(1, int(jobs))
        self.prune_passed = bool(prune_passed)
        self._save_every = save_every
        self._cases_since_save = 0
        self._print_lock = print_lock or threading.Lock()
        self._is_child = False

    def fork(self):
        child = Runner(
            self.output,
            self.llvm_bin,
            self.lyra,
            clang_toolchain=self.clang_toolchain,
            jobs=1,
            prune_passed=False,
            save_every=0,
            print_lock=self._print_lock,
        )
        child.env = dict(self.env)
        if hasattr(self, "target"):
            child.target = self.target
        child.report = {
            "schema_version": self.report["schema_version"],
            "versions": dict(self.report["versions"]),
            "results": [],
        }
        child._is_child = True
        return child

    def _merge_child(self, child):
        self.report["results"].extend(child.report["results"])
        for key, value in child.report.items():
            if key in ("schema_version", "versions", "results"):
                continue
            if key not in self.report:
                self.report[key] = value
            elif isinstance(self.report[key], list) and isinstance(value, list):
                self.report[key].extend(value)
            elif (
                isinstance(self.report[key], dict)
                and isinstance(value, dict)
                and isinstance(self.report[key].get("cases"), list)
                and isinstance(value.get("cases"), list)
            ):
                self.report[key]["cases"].extend(value["cases"])

    def run_tasks(self, tasks, *, priority=None):
        """Run independent suite/case callables `fn(runner)`, merging deterministically.

        When `self.jobs > 1`, each task runs in an isolated forked `Runner` on a
        worker thread with its own `env` and `report`. Results and extra report
        sections are merged back into `self.report` in the exact registration
        order of `tasks`. Optional `priority` maps task index -> numeric weight
        (higher weights are submitted first to avoid tail stragglers).
        """
        if self.jobs <= 1 or len(tasks) <= 1:
            for fn in tasks:
                fn(self)
            return
        children = [self.fork() for _ in tasks]
        order = list(range(len(tasks)))
        if priority is not None:
            order.sort(key=lambda idx: -priority(idx))
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.jobs) as pool:
            futures = {pool.submit(tasks[idx], children[idx]): idx for idx in order}
            first_error = None
            for future in concurrent.futures.as_completed(futures):
                exc = future.exception()
                if exc is not None and first_error is None:
                    first_error = exc
        for child in children:
            self._merge_child(child)
        self.save_report()
        if first_error is not None:
            raise first_error

    def save_report(self):
        if self._is_child:
            return
        results = self.report["results"]
        (self.output / "report.json").write_text(json.dumps(self.report, indent=2) + "\n", encoding="utf-8")
        suite = ET.Element("testsuite", name="lyra-native", tests=str(len(results)),
                           failures=str(sum(r["status"] == "failed" for r in results)),
                           time=f"{sum(r['seconds'] for r in results):.6f}")
        for result in results:
            case = ET.SubElement(suite, "testcase", name=result["name"], time=f"{result['seconds']:.6f}")
            if result["status"] == "failed":
                ET.SubElement(case, "failure", message=result["error"]).text = result["error"]
            ET.SubElement(case, "system-out").text = result["artifacts"]
        ET.ElementTree(suite).write(self.output / "junit.xml", encoding="utf-8", xml_declaration=True)

    def prune_passed_intermediates(self):
        """Remove heavy compiled/binary intermediates from passing cases only.

        Keeps report.json, junit.xml, all logs/JSON/XML/depfiles, and 100% of
        every artifact belonging to any failed case.
        """
        if not self.prune_passed:
            return
        failed_dirs = {
            Path(r["artifacts"]).resolve()
            for r in self.report["results"]
            if r["status"] != "passed"
        }

        def is_protected(path):
            resolved = path.resolve()
            return any(
                resolved == fd or fd in resolved.parents or resolved in fd.parents
                for fd in failed_dirs
            )

        def is_binary_file(path):
            suffix = path.suffix.lower()
            if suffix in self._PRUNE_KEEP_SUFFIXES:
                return False
            if suffix in self._PRUNE_DROP_SUFFIXES:
                return True
            if suffix == "":
                try:
                    with path.open("rb") as stream:
                        magic = stream.read(4)
                except OSError:
                    return False
                return (
                    magic.startswith(b"\x7fELF")
                    or magic.startswith(b"MZ")
                    or magic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe", b"!<ar")
                )
            return False

        for result in self.report["results"]:
            if result["status"] != "passed":
                continue
            artifact_dir = Path(result["artifacts"])
            if not artifact_dir.is_dir() or is_protected(artifact_dir):
                continue
            for root, dirs, files in os.walk(artifact_dir, topdown=False):
                root_path = Path(root)
                for dirname in dirs:
                    sub = root_path / dirname
                    if dirname in ("target", "tmp", "CMakeFiles") or dirname.endswith(".dSYM"):
                        if not is_protected(sub):
                            remove_tree(sub, ignore_errors=True)
                for filename in files:
                    fpath = root_path / filename
                    if is_binary_file(fpath):
                        try:
                            fpath.unlink()
                        except OSError:
                            pass
        # Also prune shared Cargo `project with spaces/target` trees if no case
        # under that fixture root failed.
        for candidate in self.output.glob("**/project with spaces/target"):
            if candidate.is_dir() and not is_protected(candidate.parent.parent):
                remove_tree(candidate, ignore_errors=True)

    def case(self, name, action):
        directory = self.output / name
        directory.mkdir(parents=True)
        started = time.monotonic()
        result = {"name": name, "status": "passed", "artifacts": str(directory)}
        try:
            action(directory)
        except Exception as error:
            result.update(status="failed", error=f"{type(error).__name__}: {error}")
            (directory / "failure.log").write_text(traceback.format_exc(), encoding="utf-8")
        finally:
            result["seconds"] = time.monotonic() - started
            self.report["results"].append(result)
            if not self._is_child:
                self._cases_since_save += 1
                if (
                    result["status"] != "passed"
                    or (self._save_every > 0 and self._cases_since_save >= self._save_every)
                ):
                    self.save_report()
                    self._cases_since_save = 0
        with self._print_lock:
            print(f"{result['status'].upper()}: {name}", flush=True)
        return result["status"] == "passed"

    def run(self, directory, label, argv, cwd=ROOT, timeout=600, capture=False, expected_codes=(0,)):
        temporary = directory / "tmp"
        temporary.mkdir(exist_ok=True)
        overrides = {key: str(temporary) for key in ("TMPDIR", "TEMP", "TMP")}
        env = self.env | overrides
        # Only log harness-controlled variables; never serialize the host environment.
        relevant = {key: env[key] for key in ("LYRA_LLVM_BIN", "CARGO_PROFILE_RELEASE_LTO",
                    "CARGO_PROFILE_RELEASE_CODEGEN_UNITS", "CARGO_NET_OFFLINE", "TMPDIR", "TEMP", "TMP")}
        relevant.update({key: env[key] for key in ("RUSTUP_TOOLCHAIN", "LYRA_COVERAGE", "LYRA_SEED",
                                                  "CARGO_ENCODED_RUSTFLAGS") if key in env})
        argv = [str(arg) for arg in argv]
        metadata = {"argv": argv, "cwd": str(cwd), "env": relevant, "timeout_seconds": timeout}
        command_log = directory / f"{label}.command.json"
        command_log.write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
        stdout, stderr = directory / f"{label}.stdout.log", directory / f"{label}.stderr.log"
        with stdout.open("wb") as out, stderr.open("wb") as err:
            started = time.perf_counter()
            captured = None
            process = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                       stdout=subprocess.PIPE if capture else out,
                                       stderr=subprocess.PIPE if capture else err,
                                       start_new_session=os.name != "nt")
            try:
                if capture:
                    # Pipe readiness avoids timeout wait()'s polling granularity
                    # when measuring short native/version commands.
                    captured = process.communicate(timeout=timeout)
                else:
                    process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                if os.name == "nt":
                    subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                                   stdout=err, stderr=err, timeout=30, check=False)
                else:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass  # The entire process group already exited.
                if capture:
                    captured = process.communicate(timeout=30)
                else:
                    process.wait(timeout=30)
                metadata["timed_out"] = True
            finally:
                metadata["seconds"] = time.perf_counter() - started
                metadata["returncode"] = process.poll()
                command_log.write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
            if captured is not None:
                out.write(captured[0])
                err.write(captured[1])
        # Keep both ends of unusually noisy compiler output, not unlimited logs.
        for path in (stdout, stderr):
            if path.stat().st_size > 8 * 1024 * 1024:
                with path.open("rb") as stream:
                    beginning = stream.read(4 * 1024 * 1024)
                    stream.seek(-4 * 1024 * 1024, os.SEEK_END)
                    ending = stream.read()
                path.write_bytes(beginning + b"\n[log truncated]\n" + ending)
        require(not metadata.get("timed_out"), f"{label} exceeded {timeout}s; see {command_log}")
        require(process.returncode in expected_codes, f"{label} exited {process.returncode}; expected {expected_codes}; see {stderr}")
        if capture:
            require(stdout.stat().st_size <= 65536 and stderr.stat().st_size <= 65536,
                    f"{label} produced unexpectedly large runtime/version output")
            return stdout.read_bytes(), stderr.read_bytes()

    def preflight(self, directory):
        if self.clang_toolchain is not None:
            self.clang_toolchain.preflight(self, directory)
            return
        rustc, _ = self.run(directory, "rustc-version", ["rustc", "-vV"], timeout=30, capture=True)
        rustc = rustc.decode("utf-8")
        versions = self.report["versions"]
        versions["rustc"] = rustc
        host = re.search(r"^host: (\S+)$", rustc, re.MULTILINE)
        require(host is not None, "rustc -vV did not report its host target")
        self.target = versions["target"] = host.group(1)
        rust_llvm = re.search(r"^LLVM version: (\d+)\.", rustc, re.MULTILINE)
        require(rust_llvm is not None and rust_llvm.group(1) == "23", "rustc must emit LLVM 23 IR")
        machine = {"arm64": "aarch64", "amd64": "x86_64"}.get(platform.machine().lower(), platform.machine().lower())
        system = {"Linux": "unknown-linux-gnu", "Darwin": "apple-darwin", "Windows": "pc-windows-msvc"}
        require(platform.system() in system and self.target == f"{machine}-{system[platform.system()]}",
                f"rustc host {self.target} is not the native supported target for {platform.system()}/{machine}")
        for name in ("llc", "clang", "llvm-ar", "opt"):
            tool = self.llvm_bin / (name + EXE)
            require(tool.is_file(), f"missing LLVM tool: {tool}")
            text, _ = self.run(directory, f"{name}-version", [tool, "--version"], timeout=30, capture=True)
            versions["llvm"][name] = text.decode("utf-8", errors="replace")
            match = re.search(r"(?:LLVM|clang) version (\d+)\.", versions["llvm"][name], re.IGNORECASE)
            require(match is not None and match.group(1) == "23", f"{tool} must be LLVM 23")
        for binary in (self.lyra, self.lyra.with_name("lyra_wrapper" + EXE), self.lyra.with_name("lyra_linker" + EXE)):
            require(binary.is_file(), f"missing native binary: {binary}; build cargo --bins first")

    def execute(self, directory, artifact, fixture, *, label="runtime", array_probe=False, vm_super_probe=False):
        command = [artifact] if fixture == "test_project" else [
            sys.executable, ROOT / "scripts/probe_cdylib.py", artifact,
            *(["--array-probe"] if array_probe else []),
            *(["--vm-super-probe"] if vm_super_probe else [])]
        actual, stderr = self.run(directory, label, command, cwd=directory, timeout=30, capture=True)
        expected = STDOUT if fixture == "test_project" else b"cdylib ABI and loader-time greeting passed\n"
        # Windows Python writes CRLF; accept only that platform's newline encoding.
        if os.name == "nt":
            actual = actual.replace(b"\r\n", b"\n")
        require(stderr == b"", f"runtime wrote unexpected stderr: {stderr!r}")
        require(actual == expected, f"runtime stdout mismatch: expected {expected!r}, got {actual!r}")
        return actual

    def fixture(self, fixture, suite):
        project = self.output / fixture / "project with spaces"
        is_bin = fixture == "test_project"
        artifact_name = "test_project" + EXE if is_bin else (
            "test_dll.dll" if os.name == "nt" else "libtest_dll.dylib" if sys.platform == "darwin" else "libtest_dll.so")
        baseline_stdout = None

        def baseline(directory):
            nonlocal baseline_stdout
            shutil.copytree(ROOT / "tests" / fixture, project, ignore=shutil.ignore_patterns("target", ".git"))
            self.run(directory, "cargo-baseline", ["cargo", "build", "--locked", "--release", "--target", self.target,
                     *( ["--bin", "test_project"] if is_bin else ["--lib"])], cwd=project)
            artifact = directory / artifact_name
            shutil.copy2(project / "target" / self.target / "release" / artifact_name, artifact)
            require(CANARIES[fixture] in artifact.read_bytes(), "baseline artifact lacks the full plaintext canary")
            baseline_stdout = self.execute(directory, artifact, fixture)

        try:
            if not self.case(f"{fixture}/baseline/seed-0", baseline):
                return

            def array_baseline(directory):
                self.run(directory, "cargo-array-baseline", ["cargo", "build", "--locked", "--release",
                         "--target", self.target, "--features", "array-probe",
                         *(["--bin", "test_project"] if is_bin else ["--lib"])], cwd=project)
                artifact = directory / artifact_name
                shutil.copy2(project / "target" / self.target / "release" / artifact_name, artifact)
                require(self.execute(directory, artifact, fixture, array_probe=True) == baseline_stdout,
                        "feature-enabled array baseline changed public output")

            if not self.case(f"{fixture}/array-baseline/seed-0", array_baseline):
                return
            def super_baseline(directory):
                for array in (False, True):
                    features = "vm-super-probe,array-probe" if array else "vm-super-probe"
                    self.run(directory, f"cargo-super-baseline-{array}",
                             ["cargo", "build", "--locked", "--release", "--target", self.target,
                              "--features", features, *(["--bin", "test_project"] if is_bin else ["--lib"])],
                             cwd=project)
                    artifact = directory / artifact_name
                    shutil.copy2(project / "target" / self.target / "release" / artifact_name, artifact)
                    require(self.execute(directory, artifact, fixture, label=f"runtime-{array}",
                                         array_probe=array, vm_super_probe=True) == baseline_stdout,
                            "feature-enabled VM super baseline changed public output")

            if not self.case(f"{fixture}/vm-super-baseline/seed-0", super_baseline):
                return
            profiles = [("no-passes", [])]
            if suite == "full":
                profiles += [(flag[2:], [flag]) for flag in FLAGS]
                profiles.append(("mba-advanced", ["--mba-advanced"]))
            profiles += [("all-native", NATIVE_FLAGS), ("all-native-advanced", NATIVE_ADVANCED_FLAGS),
                         ("all-ten", TEN_FLAGS), ("all-ten-advanced", TEN_ADVANCED_FLAGS),
                         ("all-eleven", FLAGS), ("all-eleven-advanced", ADVANCED_FLAGS),
                         ("gep-offset", ["--gep-offset"]), ("all-twelve-gep", GEP_FLAGS),
                         ("all-twelve-gep-advanced", GEP_ADVANCED_FLAGS),
                         ("indirect-global", ["--indirect-global"]),
                         ("global-gep", ["--indirect-global", "--gep-offset"]),
                         ("all-thirteen-global", GLOBAL_FLAGS),
                         ("all-thirteen-global-advanced", GLOBAL_ADVANCED_FLAGS),
                         *[(name, flags) for name, flags in ARRAY_PROFILES.items()
                           if name not in ("plain", "no-passes")]]
            profiles += list(VM_SUPER_PROFILES.items())
            for profile, flags in profiles:
                for seed in ([0] if suite == "smoke" else [0, 1, 42]):
                    def transformed(directory):
                        artifact = directory / artifact_name
                        command = [self.lyra, "--project", project, "--output", artifact, "--target", self.target,
                                   "--crate-type", "bin" if is_bin else "cdylib", "--seed", str(seed), "--keep-temps", *flags]
                        if is_bin:
                            command += ["--bin", "test_project"]
                        features = (["array-probe"] if "--array-encode" in flags else [])
                        if "--vm-superinstructions" in flags:
                            features.append("vm-super-probe")
                        if features:
                            command += ["--features", ",".join(features)]
                        previous = self.env.get("LYRA_COVERAGE")
                        if any(flag in flags for flag in ("--gep-offset", "--indirect-global", "--array-encode",
                                                          "--vm-superinstructions")):
                            self.env["LYRA_COVERAGE"] = "1"
                        try:
                            self.run(directory, "lyra", command, cwd=project)
                        finally:
                            if previous is None:
                                self.env.pop("LYRA_COVERAGE", None)
                            else:
                                self.env["LYRA_COVERAGE"] = previous
                        ir_files = sorted((directory / "tmp").rglob("*.obf.ll"))
                        require(bool(ir_files), "no intercepted obfuscated IR was produced")
                        if "--gep-offset" in flags:
                            records = [json.loads(line.removeprefix("LYRA_COVERAGE ")) for line in
                                       (directory / "lyra.stdout.log").read_text(encoding="utf-8").splitlines()
                                       if line.startswith("LYRA_COVERAGE ")]
                            rows = [row for row in records if row["pass"] == "gep-offset"]
                            actual_sites = sum(self.gep_marked_sites(ir.read_text(encoding="utf-8"))
                                               for ir in ir_files)
                            require(bool(rows) and all(row["unit"] == "gep_instructions" for row in rows)
                                    and sum(row["transformed"] for row in rows) == actual_sites
                                    and actual_sites > 0,
                                    "Cargo GEP coverage must match actual retained transformed target sites")
                        if "--indirect-global" in flags:
                            records = [json.loads(line.removeprefix("LYRA_COVERAGE ")) for line in
                                       (directory / "lyra.stdout.log").read_text(encoding="utf-8").splitlines()
                                       if line.startswith("LYRA_COVERAGE ")]
                            rows = [row for row in records if row["pass"] == "indirect-global"]
                            actual_sites = sum(self.global_marked_sites(ir.read_text(encoding="utf-8"))
                                               for ir in ir_files)
                            require(bool(rows) and all(row["unit"] == "global_operand_sites" for row in rows)
                                    and sum(row["transformed"] for row in rows) == actual_sites
                                    and actual_sites > 0,
                                    "Cargo global coverage must match retained target pointer loads")
                        if "--array-encode" in flags:
                            records = [json.loads(line.removeprefix("LYRA_COVERAGE ")) for line in
                                       (directory / "lyra.stdout.log").read_text(encoding="utf-8").splitlines()
                                       if line.startswith("LYRA_COVERAGE ")]
                            self.array_cargo_coverage(ir_files, records)
                        if "--vm-superinstructions" in flags:
                            records = [json.loads(line.removeprefix("LYRA_COVERAGE ")) for line in
                                       (directory / "lyra.stdout.log").read_text(encoding="utf-8").splitlines()
                                       if line.startswith("LYRA_COVERAGE ")]
                            self.vm_super_cargo_coverage(ir_files, records)
                        for index, ir in enumerate(ir_files):
                            self.run(directory, f"opt-verify-{index}", [self.llvm_bin / ("opt" + EXE),
                                     "--non-global-value-max-name-size=-1", "-passes=verify", "-disable-output", ir], timeout=60)
                        actual = self.execute(directory, artifact, fixture, array_probe="--array-encode" in flags,
                                              vm_super_probe="--vm-superinstructions" in flags)
                        require(actual == baseline_stdout, "transformed runtime differs from baseline")
                        if "--string-enc" in flags:
                            require(CANARIES[fixture] not in artifact.read_bytes(), "encrypted artifact retains the full plaintext canary")
                        # Successful cases retain logs; failed cases retain their binary and IR.
                        remove_tree(directory / "tmp")
                        artifact.unlink()
                    self.case(f"{fixture}/{profile}/seed-{seed}", transformed)
        finally:
            # Cargo cleans only this disposable copy. Never upload its target cache.
            target = project / "target"
            if target.exists():
                remove_tree(target)

    def pe_rejection(self, directory, target, kind, flags):
        sentinel = b"untouched PE rejection sentinel\n"
        project = directory / "project with spaces"
        output = directory / "uncreated output" / "artifact"
        command = [self.lyra, "--project", project, "--output", output, "--target", target,
                   "--crate-type", kind, *flags]
        reason = b"staticlib" if kind == "staticlib" else b"windows"
        # A nonexistent project proves validation precedes metadata/Cargo access;
        # a populated target cache and destination prove rejection is non-destructive.
        for state in ("missing", "existing"):
            if state == "existing":
                (project / "target").mkdir(parents=True)
                (project / "Cargo.toml").write_bytes(sentinel)
                (project / "target" / "preserve").write_bytes(sentinel)
                output.parent.mkdir()
                output.write_bytes(sentinel)
            stdout, stderr = self.run(directory, state, command, cwd=directory, timeout=30,
                                      capture=True, expected_codes=(1, 2))
            diagnostic = (stdout + stderr).lower()
            require(any(flag.encode() in diagnostic for flag in flags) and reason in diagnostic,
                    f"expected early PE configuration rejection, got {diagnostic!r}")
            require(b"unknown flag" not in diagnostic and b"unexpected argument" not in diagnostic,
                    "public PE flag was not recognized")
            if state == "missing":
                require(not project.exists() and not output.parent.exists(),
                        "invalid PE configuration created a project or output directory")
            else:
                contents = {path.relative_to(project).as_posix(): path.read_bytes()
                            for path in project.rglob("*") if path.is_file()}
                require(contents == {"Cargo.toml": sentinel, "target/preserve": sentinel}
                        and output.read_bytes() == sentinel,
                        "invalid PE configuration mutated the project, Cargo cache or output")

    def pe_ir_rejection(self, directory, flags):
        original = directory / "original.ll"
        output = directory / "output.ll"
        source = b"define i32 @main() { ret i32 0 }\n"
        sentinel = b"untouched IR output\n"
        original.write_bytes(source)
        output.write_bytes(sentinel)
        stdout, stderr = self.run(directory, "reject-ir", [self.lyra, "__obfuscate-ir", original,
                                 output, *flags], timeout=30, capture=True,
                                 expected_codes=(1, 2))
        diagnostic = (stdout + stderr).lower()
        require(any(flag.encode() in diagnostic for flag in flags),
                f"post-link flag was not rejected as an IR flag: {diagnostic!r}")
        require(original.read_bytes() == source and output.read_bytes() == sentinel,
                "rejected post-link IR flag mutated its input or output")

    def rich_header_fixture(self, fixture):
        project = self.output / "rich-header" / fixture / "project with spaces"
        is_bin = fixture == "test_project"
        artifact_name = "test_project.exe" if is_bin else "test_dll.dll"
        baseline_stdout = None

        def baseline(directory):
            nonlocal baseline_stdout
            shutil.copytree(ROOT / "tests" / fixture, project, ignore=shutil.ignore_patterns("target", ".git"))
            self.run(directory, "cargo-baseline", ["cargo", "build", "--locked", "--release",
                     "--target", self.target, *(["--bin", "test_project"] if is_bin else ["--lib"])],
                     cwd=project)
            artifact = directory / artifact_name
            shutil.copy2(project / "target" / self.target / "release" / artifact_name, artifact)
            require(CANARIES[fixture] in artifact.read_bytes(), "baseline lacks its plaintext canary")
            baseline_stdout = self.execute(directory, artifact, fixture)

        try:
            if not self.case(f"rich-header/{fixture}/baseline", baseline):
                return
            profiles = (("strip-only", [], False),
                        ("strip-string-constant-checksum", ["--string-enc", "--constant-blind"], True))
            for profile, flags, checksum_required in profiles:
                def transformed(directory):
                    artifact = directory / artifact_name
                    command = [self.lyra, "--project", project, "--output", artifact,
                               "--target", self.target, "--crate-type", "bin" if is_bin else "cdylib",
                               "--seed", "0", "--keep-temps", "--strip-rich-header", *flags]
                    if is_bin:
                        command += ["--bin", "test_project"]
                    # MSVC /RELEASE asks the actual linker to emit a nonzero PE checksum;
                    # no binary patching or private transformation entrypoint is involved.
                    previous = self.env.get("CARGO_ENCODED_RUSTFLAGS")
                    if checksum_required:
                        self.env["CARGO_ENCODED_RUSTFLAGS"] = "-Clink-arg=/RELEASE"
                    try:
                        self.run(directory, "lyra", command, cwd=project)
                    finally:
                        if previous is None:
                            self.env.pop("CARGO_ENCODED_RUSTFLAGS", None)
                        else:
                            self.env["CARGO_ENCODED_RUSTFLAGS"] = previous
                    cargo_source = project / "target" / self.target / "release" / artifact_name
                    reference = directory / "cargo-source"
                    reference.mkdir()
                    shutil.copy2(cargo_source, reference / artifact_name)
                    source, delivered = cargo_source.read_bytes(), artifact.read_bytes()
                    require(not cargo_source.samefile(artifact), "delivery aliases the Cargo source")
                    evidence = compare_stripped(source, delivered, checksum_required=checksum_required)
                    summary = ((directory / "lyra.stderr.log").read_text(encoding="utf-8")
                               + "\n" + (directory / "lyra.stdout.log").read_text(encoding="utf-8"))
                    outcome = re.search(r"(?i)rich header: stripped (\d+) bytes at file offset 0x([0-9a-f]+)"
                                        r" \(pe checksum updated: (true|false)\)", summary)
                    require(outcome is not None
                            and int(outcome[1]) == evidence["rich_bytes"]
                            and int(outcome[2], 16) == evidence["rich_offset"]
                            and (outcome[3] == "true") == checksum_required,
                            "public CLI did not accurately report the actual Rich transformation")
                    require((CANARIES[fixture] not in source) == ("--string-enc" in flags),
                            "combined/strip-only profile did not preserve the requested IR behavior")
                    if not is_bin:
                        import_source = cargo_source.with_suffix(".dll.lib")
                        import_output = artifact.with_suffix(".dll.lib")
                        require(import_source.is_file() and import_output.is_file(),
                                "MSVC DLL profile did not retain and deliver its import library")
                        import_bytes = import_source.read_bytes()
                        require(import_output.read_bytes() == import_bytes,
                                "delivered DLL import library differs from Cargo's original")
                        shutil.copy2(import_source, reference / import_source.name)
                        evidence["import_library_bytes"] = len(import_bytes)
                    original_stdout = self.execute(directory, cargo_source, fixture, label="cargo-source-runtime")
                    stripped_stdout = self.execute(directory, artifact, fixture, label="stripped-runtime")
                    require(original_stdout == stripped_stdout == baseline_stdout,
                            "Rich stripping or combined IR passes changed native runtime results")
                    require(cargo_source.read_bytes() == source,
                            "the original Rich-bearing Cargo image was not preserved")
                    if not is_bin:
                        require(import_source.read_bytes() == import_bytes,
                                "the original Cargo import library was not preserved")
                    ir_files = sorted((directory / "tmp").rglob("*.obf.ll"))
                    require(bool(ir_files), "Rich profile did not exercise the public Cargo pipeline")
                    for index, ir in enumerate(ir_files):
                        self.run(directory, f"opt-verify-{index}", [self.llvm_bin / ("opt" + EXE),
                                 "--non-global-value-max-name-size=-1", "-passes=verify", "-disable-output", ir],
                                 timeout=60)
                    evidence.update(source=str(reference / artifact_name), delivered=str(artifact),
                                    profile=profile, native_target=self.target)
                    (directory / "rich-header.json").write_text(
                        json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
                    remove_tree(directory / "tmp")
                self.case(f"rich-header/{fixture}/{profile}/seed-0", transformed)
        finally:
            # Retain source snapshots and delivered binaries in each case, not the build cache.
            target = project / "target"
            if target.exists():
                remove_tree(target)

    def rich_header(self):
        for kind in ("bin", "cdylib", "dylib"):
            self.case(f"rich-header/reject-non-windows-{kind}",
                      lambda directory: self.pe_rejection(directory, "x86_64-unknown-linux-gnu",
                                                          kind, ["--strip-rich-header"]))
        self.case("rich-header/reject-staticlib",
                  lambda directory: self.pe_rejection(directory, "x86_64-pc-windows-msvc",
                                                      "staticlib", ["--strip-rich-header"]))
        self.case("rich-header/reject-ir",
                  lambda directory: self.pe_ir_rejection(directory, ["--strip-rich-header"]))
        if os.name == "nt":
            for fixture in CANARIES:
                self.rich_header_fixture(fixture)

    def execute_pe(self, directory, artifact, kind, *, label):
        command = ([artifact] if kind == "bin" else
                   [sys.executable, ROOT / "scripts/probe_pe.py", artifact])
        actual, stderr = self.run(directory, label, command, cwd=directory, timeout=30, capture=True)
        expected = b"PE section probe: resources, TLS, unwind and pointers passed\n"
        require(stderr == b"", f"PE runtime wrote unexpected stderr: {stderr!r}")
        require(actual.replace(b"\r\n", b"\n") == expected,
                f"PE runtime stdout mismatch: {actual!r}")
        return actual

    def pe_section_fixture(self, kind, *, sizes=False):
        suite = "pe-section-sizes" if sizes else "pe-section-names"
        prefix = f"{suite}/{kind}"
        project = self.output / prefix / "project with spaces"
        artifact_name = "pe-section-probe.exe" if kind == "bin" else "pe_section_probe.dll"
        baseline_stdout = None
        seeded = {}
        all_passed = True

        def baseline(directory):
            nonlocal baseline_stdout
            shutil.copytree(ROOT / "tests" / "test_pe_project", project,
                            ignore=shutil.ignore_patterns("target", ".git"))
            self.run(directory, "cargo-baseline", ["cargo", "build", "--locked", "--release",
                     "--target", self.target, *(["--bin", "pe-section-probe"] if kind == "bin" else ["--lib"])],
                     cwd=project)
            artifact = directory / artifact_name
            shutil.copy2(project / "target" / self.target / "release" / artifact_name, artifact)
            artifact_bytes = artifact.read_bytes()
            expected_machine = 0xAA64 if self.target.startswith("aarch64-") else 0x8664
            actual_machine = pe_machine(artifact_bytes)
            require(actual_machine == expected_machine,
                    f"PE baseline machine mismatch for {self.target}: expected {expected_machine:#06x}, got {actual_machine:#06x}")
            _, names = pe_sections(artifact_bytes)
            expected = {name.ljust(8, b"\0") for name in
                        (b".text", b".rdata", b".pdata", b".reloc", b".rsrc")}
            require(expected <= set(names), "real PE baseline lacks required native sections")
            if sizes:
                section_size_budget(artifact_bytes)
            baseline_stdout = self.execute_pe(directory, artifact, kind, label="baseline-runtime")
            (directory / "baseline.json").write_text(json.dumps(
                {"native_target": self.target, "pe_machine": f"{actual_machine:#06x}",
                 "names": [name.hex() for name in names]},
                indent=2) + "\n", encoding="utf-8")

        if not self.case(f"{prefix}/baseline", baseline):
            return  # Preserve even an incomplete Cargo build on failure.
        profiles = (("seed-0", 0, False), ("seed-1", 1, False), ("seed-42", 42, False),
                    ("repeat-seed-0", 0, False), ("unseeded", None, False),
                    ("rich-names-sizes-release-seed-0" if sizes else "rich-names-release-seed-0",
                     0, True))
        for profile, seed, combined in profiles:
            def transformed(directory):
                artifact = directory / artifact_name
                command = [self.lyra, "--project", project, "--output", artifact,
                           "--target", self.target, "--crate-type", kind, "--keep-temps",
                           "--jitter-section-sizes" if sizes else "--randomize-section-names"]
                if kind == "bin":
                    command += ["--bin", "pe-section-probe"]
                if seed is not None:
                    command += ["--seed", str(seed)]
                if combined:
                    command += ["--strip-rich-header"]
                    if sizes:
                        command += ["--randomize-section-names"]
                previous = self.env.get("CARGO_ENCODED_RUSTFLAGS")
                if combined:
                    self.env["CARGO_ENCODED_RUSTFLAGS"] = "-Clink-arg=/RELEASE"
                try:
                    self.run(directory, "lyra", command, cwd=project)
                finally:
                    if previous is None:
                        self.env.pop("CARGO_ENCODED_RUSTFLAGS", None)
                    else:
                        self.env["CARGO_ENCODED_RUSTFLAGS"] = previous
                cargo_source = project / "target" / self.target / "release" / artifact_name
                reference = directory / "cargo-source"
                reference.mkdir()
                shutil.copy2(cargo_source, reference / artifact_name)
                source, delivered = cargo_source.read_bytes(), artifact.read_bytes()
                expected_machine = 0xAA64 if self.target.startswith("aarch64-") else 0x8664
                require(pe_machine(delivered) == expected_machine,
                        f"delivered PE machine mismatch for {self.target}: expected {expected_machine:#06x}, got {pe_machine(delivered):#06x}")
                require(not cargo_source.samefile(artifact), "delivery aliases the Cargo source")
                if sizes:
                    evidence = compare_section_sizes(source, delivered, randomize_names=combined,
                                                     strip_rich=combined, checksum_required=combined)
                else:
                    evidence = compare_section_names(source, delivered, strip_rich=combined,
                                                     checksum_required=combined)
                # Write structural evidence before later checks/runtime can fail.
                evidence.update(source=str(reference / artifact_name), delivered=str(artifact),
                                profile=profile, seed=seed, native_target=self.target)
                evidence_path = directory / f"{suite}.json"
                evidence_path.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
                summary = ((directory / "lyra.stderr.log").read_text(encoding="utf-8")
                           + "\n" + (directory / "lyra.stdout.log").read_text(encoding="utf-8"))
                if sizes:
                    require(evidence["bytes_added"] > 0, "no-op size processing is not native coverage")
                    check_section_size_report(summary, evidence, randomize_names=combined,
                                              strip_rich=combined)
                else:
                    require(evidence["renamed"] > 0, "no-op section processing is not native coverage")
                    check_section_report(summary, evidence, strip_rich=combined)
                if combined:
                    require(evidence["rich_bytes"] > 0,
                            "combined MSVC fixture did not exercise actual Rich removal")
                # /RELEASE is a different rustc flag set and may change codegen
                # layout. Compare repeatability only within the fixed-input,
                # single-option cohort; same-image composition is unit-tested.
                if seed is not None and not combined:
                    if seeded:
                        first = next(iter(seeded.values()))
                        require(evidence["original_section_table"] == first["original_section_table"],
                                "seed profiles did not use the same original section-table layout")
                    if seed in seeded:
                        field = "bytes_added" if sizes else "names"
                        require(evidence[field] == seeded[seed][field],
                                "same seed/table changed the selected PE transformation")
                    else:
                        if not sizes:
                            require(all(evidence["names"] != prior["names"] for prior in seeded.values()),
                                    "fixed native seed samples did not produce distinct names")
                        seeded[seed] = evidence
                if kind == "cdylib":
                    import_source = cargo_source.with_suffix(".dll.lib")
                    import_output = artifact.with_suffix(".dll.lib")
                    require(import_source.is_file() and import_output.is_file(),
                            "MSVC DLL profile did not retain and deliver its import library")
                    import_bytes = import_source.read_bytes()
                    shutil.copy2(import_source, reference / import_source.name)
                    require(import_output.read_bytes() == import_bytes,
                            "delivered DLL import library differs from Cargo's original")
                    evidence["import_library_bytes"] = len(import_bytes)
                original_stdout = self.execute_pe(directory, cargo_source, kind, label="cargo-source-runtime")
                processed_stdout = self.execute_pe(directory, artifact, kind, label="processed-runtime")
                require(original_stdout == processed_stdout == baseline_stdout,
                        "PE processing changed resource/TLS/unwind/relocation probe results")
                require(cargo_source.read_bytes() == source, "the original Cargo image was not preserved")
                if kind == "cdylib":
                    require(import_source.read_bytes() == import_bytes,
                            "the original Cargo import library was not preserved")
                evidence_path.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
                remove_tree(directory / "tmp")
            passed = self.case(f"{prefix}/{profile}", transformed)
            all_passed = passed and all_passed
            if not passed:
                # A later public build cleans its Cargo target. Preserve it first.
                target = project / "target"
                if target.exists():
                    shutil.move(str(target), self.output / prefix / profile / "failed-cargo-target")
        if all_passed:
            remove_tree(project / "target")

    def pe_section_names(self):
        for profile, flags in (("names", ["--randomize-section-names"]),
                               ("combined", ["--randomize-section-names", "--strip-rich-header"])):
            for kind in ("bin", "cdylib", "dylib"):
                self.case(f"pe-section-names/{profile}/reject-non-windows-{kind}",
                          lambda directory: self.pe_rejection(
                              directory, "x86_64-unknown-linux-gnu", kind, flags))
            self.case(f"pe-section-names/{profile}/reject-staticlib",
                      lambda directory: self.pe_rejection(
                          directory, "x86_64-pc-windows-msvc", "staticlib", flags))
            self.case(f"pe-section-names/{profile}/reject-ir",
                      lambda directory: self.pe_ir_rejection(directory, flags))
        if os.name == "nt":
            for kind in ("bin", "cdylib"):
                self.pe_section_fixture(kind)

    def pe_section_sizes(self):
        for profile, flags in (
                ("sizes", ["--jitter-section-sizes"]),
                ("combined", ["--jitter-section-sizes", "--randomize-section-names", "--strip-rich-header"])):
            for kind in ("bin", "cdylib", "dylib"):
                self.case(f"pe-section-sizes/{profile}/reject-non-windows-{kind}",
                          lambda directory: self.pe_rejection(
                              directory, "x86_64-unknown-linux-gnu", kind, flags))
            self.case(f"pe-section-sizes/{profile}/reject-staticlib",
                      lambda directory: self.pe_rejection(
                          directory, "x86_64-pc-windows-msvc", "staticlib", flags))
            self.case(f"pe-section-sizes/{profile}/reject-ir",
                      lambda directory: self.pe_ir_rejection(directory, flags))
        if os.name == "nt":
            for kind in ("bin", "cdylib"):
                self.pe_section_fixture(kind, sizes=True)

    def pe_cli(self):
        def reject_case(name, extra_args, *, expect_text, source_bytes=b"\x7fELFnot-a-pe"):
            def check(directory):
                source = directory / "input.bin"
                output = directory / "output.exe"
                sentinel = b"untouched pe cli output\n"
                source.write_bytes(source_bytes)
                output.write_bytes(sentinel)
                stdout, stderr = self.run(
                    directory, name,
                    [self.lyra, "pe", "--input", source, "--output", output, *extra_args],
                    timeout=30, capture=True, expected_codes=(1, 2),
                )
                diagnostic = (stdout + stderr).decode("utf-8", errors="replace").lower()
                require(expect_text in diagnostic,
                        f"unexpected lyra pe diagnostic for {name}: {diagnostic!r}")
                require(source.read_bytes() == source_bytes and output.read_bytes() == sentinel,
                        f"rejected lyra pe ({name}) mutated its input or output")
            self.case(f"pe-cli/{name}", check)

        reject_case("reject-no-operations", [], expect_text="at least one pe operation")
        reject_case("reject-ir-flag", ["--strip-rich-header", "--string-enc"],
                    expect_text="--string-enc")
        reject_case("reject-non-pe", ["--strip-rich-header"], expect_text="invalid pe")

        if os.name != "nt":
            return

        for kind in ("bin", "cdylib"):
            artifact_name = "pe-section-probe.exe" if kind == "bin" else "pe_section_probe.dll"
            def native_probe(directory, kind=kind, artifact_name=artifact_name):
                project = directory / "project with spaces"
                shutil.copytree(ROOT / "tests" / "test_pe_project", project,
                                ignore=shutil.ignore_patterns("target", ".git"))
                previous = self.env.get("CARGO_ENCODED_RUSTFLAGS")
                self.env["CARGO_ENCODED_RUSTFLAGS"] = "-Clink-arg=/RELEASE"
                try:
                    self.run(directory, "cargo-build", [
                        "cargo", "build", "--locked", "--release", "--target", self.target,
                        *(["--bin", "pe-section-probe"] if kind == "bin" else ["--lib"]),
                    ], cwd=project)
                finally:
                    if previous is None:
                        self.env.pop("CARGO_ENCODED_RUSTFLAGS", None)
                    else:
                        self.env["CARGO_ENCODED_RUSTFLAGS"] = previous
                source_path = directory / ("source-" + artifact_name)
                shutil.copy2(project / "target" / self.target / "release" / artifact_name, source_path)
                remove_tree(project / "target")
                source_bytes = source_path.read_bytes()
                baseline_stdout = self.execute_pe(directory, source_path, kind, label="baseline-runtime")

                out_a = directory / ("out-a-" + artifact_name)
                out_b = directory / ("out-b-" + artifact_name)
                flags = ["--strip-rich-header", "--randomize-section-names",
                         "--jitter-section-sizes", "--seed", "0"]
                self.run(directory, "lyra-pe-a", [self.lyra, "pe", "--input", source_path,
                         "--output", out_a, *flags], cwd=directory, timeout=30)
                self.run(directory, "lyra-pe-b", [self.lyra, "pe", "--input", source_path,
                         "--output", out_b, *flags], cwd=directory, timeout=30)
                delivered = out_a.read_bytes()
                require(delivered == out_b.read_bytes(),
                        "repeat lyra pe with same seed produced differing bytes")
                require(source_path.read_bytes() == source_bytes,
                        "lyra pe mutated its source PE")
                evidence = compare_section_sizes(source_bytes, delivered, randomize_names=True,
                                                 strip_rich=True, checksum_required=True)
                require(evidence["bytes_added"] > 0 and evidence["renamed"] > 0 and evidence["rich_bytes"] > 0,
                        f"lyra pe did not exercise all three PE edits: {evidence}")
                summary = ((directory / "lyra-pe-a.stderr.log").read_text(encoding="utf-8")
                           + "\n" + (directory / "lyra-pe-a.stdout.log").read_text(encoding="utf-8"))
                check_section_size_report(summary, evidence, randomize_names=True, strip_rich=True)
                # Verify alias rejection preserves source.
                self.run(directory, "lyra-pe-alias", [self.lyra, "pe", "--input", source_path,
                         "--output", source_path, "--strip-rich-header"],
                         cwd=directory, timeout=30, expected_codes=(1, 2))
                require(source_path.read_bytes() == source_bytes,
                        "alias rejection mutated source PE")
                processed_stdout = self.execute_pe(directory, out_a, kind, label="processed-runtime")
                require(processed_stdout == baseline_stdout,
                        "lyra pe changed PE probe runtime output")
            self.case(f"pe-cli/native-{kind}", native_probe)

        def native_cpp_exe(directory):
            src = directory / "app.cpp"
            obj = directory / "app.obj"
            raw_exe = directory / "app-raw.exe"
            pe_exe = directory / "app-pe.exe"
            src.write_text(
                '#include <cstdio>\n'
                'static const char kCanary[] = "LYRA_PE_CPP_CANARY_42";\n'
                'static int compute(int x) { return (x ^ 0x5A) + 17; }\n'
                'int main() {\n'
                '  volatile int v = 19;\n'
                '  std::printf("%s:%d\\n", kCanary, compute(v));\n'
                '  return 0;\n'
                '}\n',
                encoding="utf-8",
            )
            clang_cl = self.llvm_bin / "clang-cl.exe"
            self.run(directory, "lyra-cc", [
                self.lyra, "cc", "--string-enc", "--constant-blind", "--seed", "42", "--",
                clang_cl, "/nologo", "/O2", "/EHsc", "/c", src, f"/Fo{obj}",
            ], cwd=directory, timeout=120)
            self.run(directory, "clang-cl-link", [
                clang_cl, "/nologo", obj, f"/Fe{raw_exe}", "/link", "/RELEASE",
            ], cwd=directory, timeout=120)
            raw_bytes = raw_exe.read_bytes()
            require(b"LYRA_PE_CPP_CANARY_42" not in raw_bytes,
                    "lyra cc did not encrypt C++ string canary")
            self.run(directory, "lyra-pe-cpp", [
                self.lyra, "pe", "--input", raw_exe, "--output", pe_exe,
                "--strip-rich-header", "--randomize-section-names", "--jitter-section-sizes",
                "--seed", "42",
            ], cwd=directory, timeout=30)
            pe_bytes = pe_exe.read_bytes()
            require(raw_exe.read_bytes() == raw_bytes, "lyra pe mutated raw C++ EXE")
            require(pe_bytes != raw_bytes, "lyra pe produced unchanged C++ EXE")
            if len(pe_bytes) > len(raw_bytes):
                evidence = compare_section_sizes(raw_bytes, pe_bytes, randomize_names=True,
                                                 strip_rich=True, checksum_required=True)
            else:
                evidence = compare_section_names(raw_bytes, pe_bytes, strip_rich=True,
                                                 checksum_required=True)
            require(evidence["renamed"] > 0, f"lyra pe renamed 0 sections on C++ EXE: {evidence}")
            actual, stderr = self.run(directory, "cpp-runtime", [pe_exe], cwd=directory,
                                      timeout=30, capture=True)
            require(stderr == b"", f"C++ PE runtime wrote stderr: {stderr!r}")
            require(actual.replace(b"\r\n", b"\n") == b"LYRA_PE_CPP_CANARY_42:90\n",
                    f"C++ PE runtime mismatch: {actual!r}")
        self.case("pe-cli/native-cpp-exe", native_cpp_exe)

    def hyphenated_workspace(self):
        project = self.output / "hyphenated-workspace" / "project with spaces"
        artifact_name = "hyphen-app" + EXE
        canaries = {"hyphen_app": b"LYRA_HYPHEN_BINARY_CANARY",
                    "hyphen_lib": b"LYRA_HYPHEN_LIBRARY_CANARY"}
        expected = b"LYRA_HYPHEN_BINARY_CANARY\nLYRA_HYPHEN_LIBRARY_CANARY\n40\n"

        def check_artifact(directory, artifact, selected):
            actual, stderr = self.run(directory, "runtime", [artifact], cwd=directory, timeout=30, capture=True)
            if os.name == "nt":
                actual = actual.replace(b"\r\n", b"\n")
            require(stderr == b"", f"workspace wrote unexpected stderr: {stderr!r}")
            require(actual == expected, f"workspace runtime mismatch: {actual!r}")
            binary = artifact.read_bytes()
            for crate, canary in canaries.items():
                require((canary not in binary) == (crate in selected),
                        f"{crate}: plaintext canary does not match the selected encryption scope")

        def baseline(directory):
            shutil.copytree(ROOT / "tests" / "test_workspace_project", project, ignore=shutil.ignore_patterns("target", ".git"))
            self.run(directory, "cargo-baseline", ["cargo", "build", "--locked", "--release",
                     "--target", self.target, "--bin", "hyphen-app"], cwd=project)
            artifact = directory / artifact_name
            shutil.copy2(project / "target" / self.target / "release" / artifact_name, artifact)
            check_artifact(directory, artifact, set())

        try:
            if not self.case("hyphenated-workspace/baseline/seed-0", baseline):
                return

            def array_baseline(directory):
                self.run(directory, "cargo-array-baseline", ["cargo", "build", "--locked", "--release",
                         "--target", self.target, "--bin", "hyphen-app", "--features", "array-probe"], cwd=project)
                artifact = directory / artifact_name
                shutil.copy2(project / "target" / self.target / "release" / artifact_name, artifact)
                check_artifact(directory, artifact, set())

            if not self.case("hyphenated-workspace/array-baseline/seed-0", array_baseline):
                return
            profiles = [
                ("default-bin", [], {"hyphen_app"}, ["--string-enc"]),
                ("hyphenated-crates", ["hyphen-app", "hyphen-lib"], {"hyphen_app", "hyphen_lib"}, ["--string-enc"]),
                ("normalized-crates", ["hyphen_app", "hyphen_lib"], {"hyphen_app", "hyphen_lib"}, ["--string-enc"]),
                ("library-only", ["hyphen-lib"], {"hyphen_lib"}, ["--string-enc"]),
                ("library-vm", ["hyphen-lib"], set(), ["--virtualize"]),
                ("library-vm-super", ["hyphen-lib"], set(), ["--virtualize", "--vm-superinstructions"]),
                ("library-constant-blind", ["hyphen-lib"], set(), ["--constant-blind"]),
                ("library-gep-offset", ["hyphen-lib"], set(), ["--gep-offset"]),
                ("library-indirect-global", ["hyphen-lib"], set(), ["--indirect-global"]),
                ("library-array-encode", ["hyphen-lib"], set(), ["--array-encode"]),
            ]
            for profile, crates, selected, flags in profiles:
                def transformed(directory):
                    artifact = directory / artifact_name
                    command = [self.lyra, "--project", project, "--output", artifact, "--target", self.target,
                               "--bin", "hyphen-app", "--seed", "0", "--keep-temps", *flags]
                    if "--array-encode" in flags:
                        command += ["--features", "array-probe"]
                    for crate in crates:
                        command += ["--obfuscate-crate", crate]
                    previous = self.env.get("LYRA_COVERAGE")
                    self.env["LYRA_COVERAGE"] = "1"
                    try:
                        self.run(directory, "lyra", command, cwd=project)
                    finally:
                        if previous is None:
                            self.env.pop("LYRA_COVERAGE")
                        else:
                            self.env["LYRA_COVERAGE"] = previous
                    if any(flag in flags for flag in ("--virtualize", "--constant-blind", "--gep-offset",
                                                       "--indirect-global", "--array-encode")):
                        records = [json.loads(line.removeprefix("LYRA_COVERAGE "))
                                   for line in (directory / "lyra.stdout.log").read_text(encoding="utf-8").splitlines()
                                   if line.startswith("LYRA_COVERAGE ")]
                        if "--virtualize" in flags:
                            virtualized = [row for row in records if row["pass"] == "virtualize"]
                            require(len(virtualized) == 1 and virtualized[0]["transformed"] == 1,
                                    "VM must transform the selected target library, not its host build dependency")
                            validate_vm_stats(virtualized[0], "--vm-superinstructions" in flags,
                                              "--vm-handler-diversify" in flags)
                            require(virtualized[0]["superinstructions"]
                                    == virtualized[0]["superinstruction_handlers"]
                                    == (1 if "--vm-superinstructions" in flags else 0),
                                    "selected library's three-ALU vm_probe must yield exactly one pair/handler")
                        if "--constant-blind" in flags:
                            blinded = [row for row in records if row["pass"] == "constant-blind"]
                            require(len(blinded) == 1 and blinded[0]["transformed"] == 5,
                                    "constant blinding must transform five target-library literals, not its host build dependency")
                        if "--gep-offset" in flags:
                            rows = [row for row in records if row["pass"] == "gep-offset"]
                            ir_files = sorted((directory / "tmp").rglob("*.obf.ll"))
                            require(len(rows) == 1 and rows[0]["unit"] == "gep_instructions"
                                    and rows[0]["transformed"] == 1
                                    and sum(self.gep_marked_sites(ir.read_text(encoding="utf-8"))
                                            for ir in ir_files) == 1,
                                    "GEP offset must transform exactly one selected target-library field, not its host dependency")
                        if "--indirect-global" in flags:
                            rows = [row for row in records if row["pass"] == "indirect-global"]
                            ir_files = sorted((directory / "tmp").rglob("*.obf.ll"))
                            text = "\n".join(ir.read_text(encoding="utf-8") for ir in ir_files)
                            tables = self.global_tables(text)
                            require(len(rows) == 1 and rows[0]["unit"] == "global_operand_sites"
                                    and rows[0]["transformed"] == self.global_marked_sites(text) == 3
                                    and len(tables) == 1 and tables[0]["entries"] == 2,
                                    "global indirection must rewrite three target-library operands, not the host dependency")
                        if "--array-encode" in flags:
                            ir_files = sorted((directory / "tmp").rglob("*.obf.ll"))
                            totals = self.array_cargo_coverage(ir_files, records)
                            require(totals == {"globals": 1, "encoded_bytes": 32, "scalar_loads": 1,
                                               "copies": 0, "copy_chunks": 0},
                                    f"array encoding must select only the target-library lookup: {totals}")
                    check_artifact(directory, artifact, selected)
                    for index, ir in enumerate(sorted((directory / "tmp").rglob("*.obf.ll"))):
                        self.run(directory, f"opt-verify-{index}", [self.llvm_bin / ("opt" + EXE),
                                 "--non-global-value-max-name-size=-1", "-passes=verify", "-disable-output", ir], timeout=60)
                    remove_tree(directory / "tmp")
                    artifact.unlink()
                self.case(f"hyphenated-workspace/{profile}/seed-0", transformed)

            def cargo_thinlto_profile(directory):
                manifest = project / "Cargo.toml"
                original = manifest.read_text(encoding="utf-8")
                manifest.write_text(
                    original.rstrip() + "\n\n[profile.release]\nlto = \"thin\"\ncodegen-units = 16\n",
                    encoding="utf-8",
                )
                artifact = directory / artifact_name
                command = [
                    self.lyra, "--project", project, "--output", artifact,
                    "--target", self.target, "--bin", "hyphen-app",
                    "--obfuscate-crate", "hyphen-app", "--obfuscate-crate", "hyphen-lib",
                    "--preset", "balanced-vm", "--seed", "0", "--keep-temps",
                ]
                previous = self.env.get("LYRA_COVERAGE")
                self.env["LYRA_COVERAGE"] = "1"
                try:
                    self.run(directory, "lyra", command, cwd=project)
                finally:
                    manifest.write_text(original, encoding="utf-8")
                    if previous is None:
                        self.env.pop("LYRA_COVERAGE")
                    else:
                        self.env["LYRA_COVERAGE"] = previous
                records = [json.loads(line.removeprefix("LYRA_COVERAGE "))
                           for line in (directory / "lyra.stdout.log").read_text(encoding="utf-8").splitlines()
                           if line.startswith("LYRA_COVERAGE ")]
                require(any(row["pass"] == "string-enc" and row["transformed"] > 0 for row in records),
                        "Cargo [profile.release] lto='thin' build must still encrypt strings across selected crates")
                check_artifact(directory, artifact, {"hyphen_app", "hyphen_lib"})
                for index, ir in enumerate(sorted((directory / "tmp").rglob("*.obf.ll"))):
                    self.run(directory, f"opt-verify-{index}", [self.llvm_bin / ("opt" + EXE),
                             "--non-global-value-max-name-size=-1", "-passes=verify", "-disable-output", ir], timeout=60)
                remove_tree(directory / "tmp")
                artifact.unlink()

            self.case("hyphenated-workspace/cargo-thinlto-profile/seed-0", cargo_thinlto_profile)

            def reject_rustflags_thinlto(directory):
                for tag, flag, needle in (
                    ("thinlto", "-C lto=thin", "unsupported rustc codegen option -C lto=thin"),
                    ("multi-cgu", "-C codegen-units=4", "unsupported rustc codegen option -C codegen-units=4"),
                ):
                    artifact = directory / f"{tag}-{artifact_name}"
                    command = [
                        self.lyra, "--project", project, "--output", artifact,
                        "--target", self.target, "--bin", "hyphen-app",
                        "--obfuscate-crate", "hyphen-app", "--string-enc", "--seed", "0",
                    ]
                    previous = self.env.get("RUSTFLAGS")
                    previous_encoded = self.env.pop("CARGO_ENCODED_RUSTFLAGS", None)
                    self.env["RUSTFLAGS"] = flag
                    try:
                        proc = subprocess.run(
                            command,
                            cwd=project,
                            env=self.env,
                            capture_output=True,
                            text=True,
                            encoding="utf-8",
                            errors="replace",
                            timeout=180,
                        )
                    finally:
                        if previous is None:
                            self.env.pop("RUSTFLAGS", None)
                        else:
                            self.env["RUSTFLAGS"] = previous
                        if previous_encoded is not None:
                            self.env["CARGO_ENCODED_RUSTFLAGS"] = previous_encoded
                    (directory / f"lyra-{tag}.stdout.log").write_text(proc.stdout, encoding="utf-8")
                    (directory / f"lyra-{tag}.stderr.log").write_text(proc.stderr, encoding="utf-8")
                    combined = proc.stdout + "\n" + proc.stderr
                    require(proc.returncode != 0, f"expected non-zero exit for RUSTFLAGS={flag!r}")
                    require(needle in combined,
                            f"expected {needle!r} in output for RUSTFLAGS={flag!r}; got:\n{combined[-1200:]}")
                    require(not artifact.exists(), f"rejected RUSTFLAGS={flag!r} must not produce output artifact")

            self.case("hyphenated-workspace/reject-rustflags-thinlto/seed-0", reject_rustflags_thinlto)
        finally:
            target = project / "target"
            if target.exists():
                remove_tree(target)

    def native_transform(self, directory, original, flags, seed):
        output = directory / "transformed.ll"
        previous = {key: self.env.get(key) for key in ("LYRA_SEED", "LYRA_COVERAGE")}
        self.env.update(LYRA_SEED=str(seed), LYRA_COVERAGE="1")
        try:
            stdout, _ = self.run(directory, "lyra", [self.lyra, "__obfuscate-ir", original, output, *flags], capture=True)
        finally:
            for key, value in previous.items():
                if value is None:
                    self.env.pop(key)
                else:
                    self.env[key] = value
        records = [json.loads(line.removeprefix("LYRA_COVERAGE "))
                   for line in stdout.decode().splitlines() if line.startswith("LYRA_COVERAGE ")]
        for row in records:
            if row["pass"] == "virtualize":
                validate_vm_stats(row, "--vm-superinstructions" in flags,
                                  "--vm-handler-diversify" in flags)
        (directory / "coverage.json").write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
        return output, records

    def native_build(self, directory, ir, support_source=None, *, optimize=False,
                     support_objects=(), toolchain=None):
        self.run(directory, "verify", [self.llvm_bin / ("opt" + EXE),
                 "--non-global-value-max-name-size=-1", "-passes=verify", "-disable-output", ir])
        if optimize:
            optimized = directory / "optimized.ll"
            self.run(directory, "opt-o2", [self.llvm_bin / ("opt" + EXE),
                     "--non-global-value-max-name-size=-1", f"-mtriple={self.target}",
                     "-passes=default<O2>,verify", "-S", ir, "-o", optimized])
            ir = optimized
        object_file = directory / "native.o"
        self.run(directory, "llc", [self.llvm_bin / ("llc" + EXE),
                 "--non-global-value-max-name-size=-1", f"-mtriple={self.target}",
                 "--relocation-model=pic", "-filetype=obj", ir, "-o", object_file])
        executable = directory / ("native" + EXE)
        driver = "clang++" if support_source else "clang"
        support = ["-fexceptions", "-fcxx-exceptions", support_source] if support_source else []
        self.run(directory, "link", [self.llvm_bin / (driver + EXE),
                 *(toolchain if toolchain is not None else [f"--target={self.target}"]),
                 *support, object_file, *support_objects, "-o", executable])
        return executable

    def native_ir(self, directory, source, flags, seed, expected_transformed=None, support_source=None,
                  *, optimize=False, retain=False, require_switches=False, expected_extra=None):
        original = directory / "original.ll"
        original.write_text(source, encoding="utf-8")
        output, records = self.native_transform(directory, original, flags, seed)
        for name, expected in (expected_transformed or {}).items():
            matching = [row for row in records if row["pass"] == name]
            require(len(matching) == 1 and matching[0]["transformed"] == expected,
                    f"native regression did not exercise the required {name} sites: {matching}")
        for name, fields in (expected_extra or {}).items():
            matching = [row for row in records if row["pass"] == name]
            require(len(matching) == 1 and all(matching[0].get(key) == value
                                             for key, value in fields.items()),
                    f"native regression expected {name} coverage {fields}: {matching}")
        if require_switches:
            self.switch_coverage(output, records)
        executable = self.native_build(directory, output, support_source, optimize=optimize)
        # Each fixture's main returns zero only after checking explicit native results.
        self.run(directory, "native-oracle", [executable], timeout=30)
        if not retain:
            remove_tree(directory / "tmp")
            for path in (original, output, directory / "native.o", executable):
                path.unlink()
            if optimize:
                (directory / "optimized.ll").unlink()

    def switch_coverage(self, ir, records, *, expected=None, functions=None):
        rows = [row for row in records if row["pass"] == "indirect-branch"]
        require(len(rows) == 1, f"expected exactly one indirect-branch coverage record: {rows}")
        row = rows[0]
        require(row["schema_version"] == 1 and row.get("complete", True)
                and row["unit"] == "branch_terminators", f"invalid branch coverage schema: {row}")
        counters = ("switches_considered", "switches_transformed", "switch_cases",
                    "switch_instructions_added", "switch_table_entries")
        require(all(type(row[key]) is int and row[key] >= 0 for key in counters),
                f"invalid switch coverage counters: {row}")
        transformed = row["switches_transformed"]
        require(0 < transformed <= row["switches_considered"] <= row["considered"]
                and transformed <= row["transformed"] <= row["eligible"] <= row["considered"]
                and row["considered"] == row["transformed"] + row["skipped"],
                f"missing switch rewrites or invalid branch coverage totals: {row}")
        require(transformed <= 32 and row["switch_cases"] <= 16 * transformed
                and row["switch_instructions_added"] <= 38 * transformed
                and row["switch_table_entries"] == row["switch_cases"] + transformed,
                f"switch rewrite exceeded its bounded instruction/table budget: {row}")
        for key, value in (expected or {}).items():
            require(row[key] == value, f"expected {key}={value}, got {row[key]}: {row}")
        text = ir.read_text(encoding="utf-8")
        marker = r"^\s*indirectbr\b[^\n]*!lyra\.ib\.switch !\d+"
        require(len(re.findall(marker, text, re.MULTILINE)) == transformed,
                "reported switch transformations do not match retained marked indirectbr instructions")
        for name, rewritten in (functions or {}).items():
            match = re.search(r"^define\b[^\n]*@" + re.escape(name)
                              + r"\([^\n]*\n(.*?)^}", text, re.MULTILINE | re.DOTALL)
            require(match is not None, f"switch fixture lost exported function {name}")
            body = match.group(1)
            markers = len(re.findall(marker, body, re.MULTILINE))
            switches = len(re.findall(r"^\s*switch\b", body, re.MULTILINE))
            require((markers, switches) == ((1, 0) if rewritten else (0, 1)),
                    f"{name}: expected {'rewritten' if rewritten else 'preserved'} switch, "
                    f"found {markers} marked indirectbr and {switches} switch instructions")
        return row

    def switch_prepare(self, directory, fixture="indirect_switch"):
        original = directory / "original.ll"
        driver = directory / "driver.c"
        shutil.copy2(ROOT / f"tests/{fixture}.ir", original)
        shutil.copy2(ROOT / f"tests/{fixture}_driver.c", driver)
        toolchain = self.import_toolchain(directory)
        obj = directory / "driver.o"
        self.run(directory, "driver-object", [self.llvm_bin / ("clang" + EXE), *toolchain,
                 "-O2", "-std=c11", *(["-fPIC"] if os.name != "nt" else []), "-c", driver, "-o", obj])
        return {"original": original, "driver": obj, "toolchain": toolchain}

    def switch_probe(self, directory, prepared, flags, seed, *, cost_runs=0):
        original = directory / "original.ll"
        shutil.copy2(prepared["original"], original)
        ir, records = original, []
        coverage = None
        if flags is not None:
            ir, records = self.native_transform(directory, original, flags, seed)
            require(len(records) == len(coverage_passes(flags)) and {row["pass"] for row in records}
                    == coverage_passes(flags), "missing or unexpected switch profile coverage records")
            functions = {name: True for name in ("switch_sparse", "switch_duplicates", "switch_loop",
                         "switch_wide", "switch_i1", "switch_empty", "switch_i16", "switch_max")}
            functions.update(switch_wide128=False, switch_overlimit=False)
            if "--virtualize" in flags:
                virtualized = ("switch_sparse", "switch_duplicates", "switch_loop", "switch_wide")
                self.vm_coverage(ir, records, virtualized, switches=4, cases=14)
                for name in virtualized:
                    del functions[name]
                # The four interpreter opcode switches are considered but excluded.
                expected = {"switches_considered": 10, "switches_transformed": 4, "switch_cases": 21}
            else:
                expected = {"switches_considered": 10, "switches_transformed": 8, "switch_cases": 35}
            coverage = self.switch_coverage(ir, records, functions=functions, expected=expected)
        artifact = self.native_build(directory, ir, optimize=True, support_objects=[prepared["driver"]],
                                     toolchain=prepared["toolchain"])
        # The C oracle checks explicit return values, memory effects and callback counts.
        stdout, stderr = self.run(directory, "native-oracle", [artifact], cwd=directory,
                                  timeout=30, capture=True)
        actual = stdout.replace(b"\r\n", b"\n") if os.name == "nt" else stdout
        require(actual == b"indirect switches ok\n" and not stderr,
                f"unexpected switch oracle output: stdout={stdout!r}, stderr={stderr!r}")
        samples = []
        for repeat in range(cost_runs):
            stdout, stderr = self.run(directory, f"switch-max-cost-{repeat}", [artifact, "cost"],
                                      cwd=directory, timeout=30, capture=True)
            sample = json.loads(stdout)
            require(not stderr and sample["calls"] == 1000000
                    and type(sample["ticks"]) is int and sample["ticks"] >= 0
                    and type(sample["clocks_per_second"]) is int and sample["clocks_per_second"] > 0
                    and sample["checksum"] == 626600000, "invalid switch_max cost oracle")
            samples.append(sample)
        seconds = [sample["ticks"] / sample["clocks_per_second"] for sample in samples]
        return {"coverage": records, "switch_coverage": coverage, "samples": samples,
                "calls_per_sample": 1000000, "median_seconds": statistics.median(seconds) if seconds else None,
                "includes": "clock() CPU time for switch_max calls and the input/checksum loop; excludes process startup",
                "artifact": str(artifact.relative_to(self.output)), "file_bytes": artifact.stat().st_size}

    def indirect_switches(self, *, cost_runs=0):
        state, measurements = {}, {}
        self.report["switch_probe"] = {"profiles": SWITCH_PROFILES, "seeds": [0, 1, 42],
                                      "measurements": measurements, "native_target": self.target}
        if not self.case("switch-native/setup", lambda directory: state.update(self.switch_prepare(directory))):
            return
        self.case("switch-native/baseline", lambda directory: measurements.update(
            baseline=self.switch_probe(directory, state, None, 0, cost_runs=cost_runs)))
        for profile, flags in SWITCH_PROFILES.items():
            for seed in (0, 1, 42):
                self.case(f"switch-native/{profile}/seed-{seed}", lambda directory: measurements.update(
                    {f"{profile}/seed-{seed}": self.switch_probe(directory, state, flags, seed, cost_runs=cost_runs)}))

    def vm_coverage(self, ir, records, functions, *, switches, cases):
        rows = [row for row in records if row["pass"] == "virtualize"]
        require(len(rows) == 1, f"expected exactly one VM coverage record: {rows}")
        row = rows[0]
        require(row["schema_version"] == 1 and row.get("complete") is True
                and row["unit"] == "functions", f"invalid VM coverage schema: {row}")
        require(row["transformed"] == len(functions)
                and row["switches"] == switches and row["switch_cases"] == cases,
                f"wrong actual VM function/source-switch/case counts: {row}")
        require(row["transformed"] <= row["eligible"] <= row["considered"]
                and row["considered"] == row["transformed"] + row["skipped"]
                and sum(row["skip_reasons"].values()) == row["skipped"],
                f"invalid VM coverage partition: {row}")
        for key, bound in (("bytecode_records", 512), ("register_slots", 256),
                           ("handlers", 512), ("instructions_added", 4096)):
            require(type(row[key]) is int and 0 < row[key] <= bound * len(functions),
                    f"VM exceeded its {key} budget: {row}")
        text = ir.read_text(encoding="utf-8")
        attributes = dict(re.findall(r"^attributes #(\d+) = \{(.*?)\}$", text, re.MULTILINE))
        marked = set()
        for match in re.finditer(r"^(define\b[^\n]*@(\w+)\([^\n]*\{)\n(.*?)^}",
                                 text, re.MULTILINE | re.DOTALL):
            header, name, body = match.groups()
            attrs = header + " ".join(attributes[number] for number in re.findall(r"#(\d+)", header))
            if '"lyra.vm"' not in attrs:
                continue
            marked.add(name)
            require("noinline" in attrs and f"@{name}.lyra.vm.bytecode" in body,
                    f"{name}: missing VM marker contract or instruction bytecode reference")
            require(re.search(r"^\s*indirectbr\b", body, re.MULTILINE) is None,
                    f"{name}: a later native branch pass rewrote a VM body")
            # A single seeded interpreter opcode switch is not a retained source switch.
            require(len(re.findall(r"^\s*switch\b", body, re.MULTILINE)) == 1,
                    f"{name}: expected only the interpreter opcode dispatch")
        bytecode = re.findall(r"^@(\w+)\.lyra\.vm\.bytecode = [^\n]*constant\b", text, re.MULTILINE)
        require(marked == set(functions) and len(bytecode) == len(functions) and set(bytecode) == marked,
                f"wrong marked VM bodies or bytecode globals: bodies={marked}, bytecode={bytecode}")
        return row

    def vm_switch_prepare(self, directory):
        prepared = self.switch_prepare(directory, "vm_switch")
        canonical = directory / "canonical.ll"
        self.run(directory, "canonical-ir", [self.llvm_bin / ("opt" + EXE),
                 "-passes=verify", "-S", prepared["original"], "-o", canonical])
        prepared["original"] = canonical
        return prepared

    def vm_switch_probe(self, directory, prepared, flags, seed):
        original = directory / "original.ll"
        shutil.copy2(prepared["original"], original)
        ir, records, coverage = original, [], None
        if flags is not None:
            ir, records = self.native_transform(directory, original, flags, seed)
            require(len(records) == len(coverage_passes(flags)) and {row["pass"] for row in records}
                    == coverage_passes(flags), "missing or unexpected VM switch profile coverage records")
            coverage = self.vm_coverage(ir, records, VM_SWITCH_FUNCTIONS, switches=8, cases=31)
            if flags == ["--virtualize"]:
                require(coverage["considered"] == 6 and coverage["skipped"] == 2
                        and coverage["skip_reasons"] == {"switch_case_budget": 1, "unsupported_type": 1},
                        f"unsupported switch witnesses were not rejected for their actual bounds: {coverage}")
                before, after = original.read_text(encoding="utf-8"), ir.read_text(encoding="utf-8")
                for name in ("vm_switch_overlimit", "vm_switch_wide128"):
                    pattern = r"^define\b[^\n]*@" + name + r"\([^\n]*\n(.*?)^}"
                    old = re.search(pattern, before, re.MULTILINE | re.DOTALL)
                    new = re.search(pattern, after, re.MULTILINE | re.DOTALL)
                    require(old is not None and new is not None and old.group(1) == new.group(1),
                            f"{name}: unsupported switch body changed under standalone virtualization")
        artifact = self.native_build(directory, ir, optimize=True, support_objects=[prepared["driver"]],
                                     toolchain=prepared["toolchain"])
        stdout, stderr = self.run(directory, "native-oracle", [artifact], cwd=directory,
                                  timeout=30, capture=True)
        actual = stdout.replace(b"\r\n", b"\n") if os.name == "nt" else stdout
        require(actual == b"VM switches ok\n" and not stderr,
                f"unexpected VM switch oracle output: stdout={stdout!r}, stderr={stderr!r}")
        return {"coverage": records, "vm_coverage": coverage,
                "artifact": str(artifact.relative_to(self.output)), "file_bytes": artifact.stat().st_size}

    def virtualization_switches(self):
        state, measurements = {}, {}
        self.report["vm_switch_probe"] = {"profiles": VM_SWITCH_PROFILES, "seeds": [0, 1, 42],
                                         "measurements": measurements, "native_target": self.target}
        if not self.case("vm-switches/setup", lambda directory: state.update(self.vm_switch_prepare(directory))):
            return
        self.case("vm-switches/baseline", lambda directory: measurements.update(
            baseline=self.vm_switch_probe(directory, state, None, 0)))
        for profile, flags in VM_SWITCH_PROFILES.items():
            for seed in (0, 1, 42):
                self.case(f"vm-switches/{profile}/seed-{seed}", lambda directory: measurements.update(
                    {f"{profile}/seed-{seed}": self.vm_switch_probe(directory, state, flags, seed)}))
        for profile, flags in (
            ("dense-threaded-vm-hardened", ["--preset", "vm-hardened"]),
            ("dense-threaded-max-nonlinear", ["--preset", "max-nonlinear"]),
        ):
            for seed in (0, 1, 42):
                self.case(
                    f"vm-switches/{profile}/seed-{seed}",
                    lambda directory, f=flags, s=seed: measurements.update(
                        {f"{profile}/seed-{s}": self.vm_dense_threaded_probe(directory, f, s)}
                    ),
                )

    def vm_dense_threaded_probe(self, directory, flags, seed):
        # Standalone native regression for SwitchDense under direct-threaded VM
        # dispatch (v1.1.0 SIGILL root cause: SwitchDense executed after a
        # preceding load/op so CurPhysSlot != vm.dispatch's stale PhysSlot).
        source = directory / "vm_dense_threaded.c"
        source.write_text(
            """\
#include <stdint.h>
#include <stdio.h>

typedef struct {
  uint8_t tag;
  uint64_t payload;
} EnumBox;

__attribute__((noinline))
static uint64_t arm_helper(uint64_t acc, uint64_t tag, uint64_t payload) {
  return acc + (payload ^ (tag * 131ULL));
}

__attribute__((noinline))
uint64_t drop_enum_tag(const EnumBox *box, uint64_t init) {
  uint8_t tag = box->tag;
  uint64_t pay = box->payload;
  switch (tag) {
    case 0: return arm_helper(init, 10, pay);
    case 1: return arm_helper(init, 20, pay);
    case 2: return arm_helper(init, 30, pay);
    case 3: return arm_helper(init, 40, pay);
    case 4: return arm_helper(init, 50, pay);
    case 5: return arm_helper(init, 60, pay);
    default: return init ^ pay;
  }
}

__attribute__((noinline))
uint64_t loop_dense_switch(uint64_t start) {
  uint64_t acc = start;
  for (uint32_t i = 0; i < 12U; ++i) {
    uint32_t sel = (i + 1U) & 7U;
    switch (sel) {
      case 1: acc += 11ULL; break;
      case 2: acc += 23ULL; break;
      case 3: acc ^= 37ULL; break;
      case 4: acc -= 19ULL; break;
      case 5: acc *= 3ULL; break;
      case 6: acc += 71ULL; break;
      default: acc ^= 101ULL; break;
    }
  }
  return acc;
}

int main(void) {
  uint64_t acc = 0x1122334455667788ULL;
  const uint8_t tags[] = {0, 1, 2, 3, 4, 5, 6, 42, 255};
  for (size_t i = 0; i < sizeof(tags); ++i) {
    EnumBox b = {tags[i], 0xDEADBEEF12340000ULL ^ (uint64_t)tags[i]};
    acc ^= drop_enum_tag(&b, acc);
  }
  acc ^= loop_dense_switch(0x13572468ULL);
  printf("dense=%016llx\\n", (unsigned long long)acc);
  return 0;
}
""",
            encoding="utf-8",
        )
        toolchain = self.import_toolchain(directory)
        plain_exe = directory / ("plain" + EXE)
        plain_ir = directory / "plain.ll"
        obf_ir = directory / "obf.ll"
        clang = self.llvm_bin / ("clang" + EXE)
        cc_args = [*toolchain, "-O1", "-std=c11", *(["-fPIC"] if os.name != "nt" else [])]
        self.run(directory, "plain-build", [clang, *cc_args, source, "-o", plain_exe])
        plain_out, plain_err = self.run(directory, "plain-run", [plain_exe], cwd=directory, timeout=30, capture=True)
        require(plain_out.startswith(b"dense=") and not plain_err,
                f"unexpected plain dense-switch output: {plain_out!r} {plain_err!r}")
        self.run(directory, "emit-ir", [clang, *cc_args, "-S", "-emit-llvm", source, "-o", plain_ir])
        previous = self.env.get("LYRA_COVERAGE")
        self.env["LYRA_COVERAGE"] = "1"
        try:
            stdout, _ = self.run(
                directory,
                "lyra-ir",
                [self.lyra, "ir", "--input", plain_ir, "--output", obf_ir,
                 *flags, "--seed", str(seed), "--vm-max-functions", "4"],
                capture=True,
            )
        finally:
            if previous is None:
                self.env.pop("LYRA_COVERAGE", None)
            else:
                self.env["LYRA_COVERAGE"] = previous
        records = [json.loads(line.removeprefix("LYRA_COVERAGE "))
                   for line in stdout.decode().splitlines() if line.startswith("LYRA_COVERAGE ")]
        vm_rows = [row for row in records if row["pass"] == "virtualize"]
        require(len(vm_rows) == 1 and vm_rows[0].get("threaded_dispatch_sites", 0) > 0
                and vm_rows[0].get("switches", 0) >= 2,
                f"expected threaded VM switch coverage in dense-threaded regression: {vm_rows}")
        text = obf_ir.read_text(encoding="utf-8")
        require("vm.swd.ptr" in text and "vm.th.phys.ld" in text,
                "expected SwitchDense + direct-threaded dispatch in dense-threaded regression IR")
        artifact = self.native_build(directory, obf_ir, optimize=True, toolchain=toolchain)
        obf_out, obf_err = self.run(directory, "obf-run", [artifact], cwd=directory, timeout=30, capture=True)
        require(obf_out == plain_out and not obf_err,
                f"dense-threaded mismatch: got {obf_out!r} err={obf_err!r}, expected {plain_out!r}")
        return {"coverage": records, "stdout": obf_out.decode("utf-8", "replace").strip()}

    def vm_super_cargo_coverage(self, ir_files, records):
        rows = [row for row in records if row["pass"] == "virtualize"]
        require(bool(rows), "feature-enabled Cargo profile emitted no VM coverage")
        for row in rows:
            validate_vm_stats(row, True)
        require(sum(row["superinstructions"] for row in rows) > 0,
                "feature-enabled Cargo profile did not fuse any actual source operations")
        found = False
        for ir in ir_files:
            text = ir.read_text(encoding="utf-8")
            for match in re.finditer(r"^define\b[^\n]*@([^\n(]*vm_super_probe[^\n(]*)\([^\n]*\n(.*?)^}",
                                     text, re.MULTILINE | re.DOTALL):
                if "vm.super.binary" in match[2] and ".lyra.vm.bytecode" in match[2]:
                    found = True
        require(found, "feature-enabled Cargo probe itself must retain a paired VM handler")

    def vm_super_prepare(self, directory):
        prepared = self.switch_prepare(directory, "vm_superinstructions")
        if os.name != "nt":
            prepared["toolchain"] = [*prepared["toolchain"], "-pthread"]
        return prepared

    def vm_super_probe(self, directory, prepared, flags, seed, *, cost_runs=0):
        original = directory / "original.ll"
        shutil.copy2(prepared["original"], original)
        ir, records, coverage = original, [], None
        enabled = "--vm-superinstructions" in (flags or [])
        if flags is not None:
            ir, records = self.native_transform(directory, original, flags, seed)
            require(len(records) == len(coverage_passes(flags))
                    and {row["pass"] for row in records} == coverage_passes(flags),
                    "VM super modifier must not produce a separate coverage stage")
            coverage = self.vm_coverage(ir, records, VM_SUPER_FUNCTIONS, switches=1, cases=3)
            require(coverage["superinstructions"] == (22 if enabled else 0)
                    and coverage["superinstruction_handlers"] == (7 if enabled else 0),
                    f"wrong exact source-order capped pair/shared-shape counts: {coverage}")
            text = ir.read_text(encoding="utf-8")
            register_slots = {}
            for name, expected in zip(VM_SUPER_FUNCTIONS, (1, 2, 2, 2)):
                body = self.gep_function(text, name)
                handlers = len(re.findall(r"^vm\.super\.(?:binary|branch)[\w.]*:", body, re.MULTILINE))
                require(handlers == (expected if enabled else 0),
                        f"{name}: expected shared handlers, not per-site native growth: {handlers}")
                register_slots[name] = sum(int(count) for count in re.findall(
                    r"%vm\.registers[\w.]* = alloca \[(\d+) x (?:i\d+|ptr)\]", body))
            require(sum(register_slots.values()) == coverage["register_slots"],
                    "actual typed-register arrays differ from VM slot coverage")
        artifact = self.native_build(directory, ir, optimize=True, support_objects=[prepared["driver"]],
                                     toolchain=prepared["toolchain"])
        stdout, stderr = self.run(directory, "native-oracle", [artifact], cwd=directory,
                                  timeout=30, capture=True)
        actual = stdout.replace(b"\r\n", b"\n") if os.name == "nt" else stdout
        require(actual == b"VM superinstructions ok\n" and not stderr,
                f"VM super optimized ABI/effect/reentry/concurrency oracle failed: {stdout!r}, {stderr!r}")
        optimized = (directory / "optimized.ll").read_text(encoding="utf-8")
        timed = self.gep_function(optimized, "vm_super_timed")
        interpreter = ".lyra.vm.bytecode" in timed and bool(re.search(r"\bswitch i32\b", timed))
        paired = bool(re.search(r"^vm\.super\.binary[\w.]*:", timed, re.MULTILINE))
        if flags is not None:
            require(interpreter and paired == enabled,
                    "actual timed function lost its optimized interpreter or paired handler")
        if enabled:
            pair = re.search(r"^vm\.super\.binary[\w.]*:[^\n]*\n(.*?)(?=^\S|\Z)",
                             timed, re.MULTILINE | re.DOTALL)
            require(pair is not None and re.search(r"\badd i32\b", pair[1])
                    and re.search(r"\bxor i32\b", pair[1]),
                    "timed optimized paired handler must retain both original ALU operations")
        disassembly, _ = self.run(directory, "native-disassembly",
                                 [self.llvm_bin / ("llvm-objdump" + EXE), "--disassemble", "--show-all-symbols",
                                  directory / "native.o"], timeout=30, capture=True)
        machine = re.search(r"^([0-9a-f]+) <_?vm_super_timed>:\n"
                            r"(?:\n*\1 <[^>]+>:\n)*(.*?)(?=^[0-9a-f]+ <|\Z)",
                            disassembly.decode(), re.MULTILINE | re.DOTALL)
        require(machine is not None, "native disassembly lost the actual timed function")
        encoded = re.findall(r"^\s*[0-9a-f]+:\s+((?:(?:[0-9a-f]{8}|[0-9a-f]{2})\s+)+)",
                             machine[2], re.MULTILINE)
        timed_code_bytes = sum(len("".join(raw.split())) // 2 for raw in encoded)
        require(timed_code_bytes > 0, "timed native disassembly has no instruction-byte evidence")
        size_text, _ = self.run(directory, "native-sections",
                                [self.llvm_bin / ("llvm-size" + EXE), "--format=sysv", "--radix=10",
                                 directory / "native.o"], timeout=30, capture=True)
        sections = {}
        for line in size_text.decode().splitlines():
            fields = line.split()
            if len(fields) == 3 and fields[1].isdigit() and fields[2].isdigit():
                sections[fields[0]] = int(fields[1])
        require(bool(sections), "missing native object section-size evidence")
        bytecode = {}
        for name, count in re.findall(r"^@(\w+)\.lyra\.vm\.bytecode\s*=\s*[^\n]*?\[(\d+) x \[16 x i32\]\]",
                                      ir.read_text(encoding="utf-8"), re.MULTILINE):
            bytecode[name] = int(count) * 64
        if coverage:
            require(set(bytecode) == set(VM_SUPER_FUNCTIONS)
                    and sum(bytecode.values()) == coverage["bytecode_records"] * 64,
                    "emitted bytecode data must match actual coverage records")
        samples = []
        for repeat in range(cost_runs):
            output, err = self.run(directory, f"timed-{repeat}", [artifact, "--bench"],
                                   cwd=directory, timeout=10, capture=True)
            sample = json.loads(output)
            require(not err and sample["calls"] == 2000 and sample["rounds"] == 4
                    and type(sample["work_ns"]) is int and sample["work_ns"] > 0,
                    "invalid timed function microbenchmark")
            samples.append(sample)
        return {"coverage": records, "vm_coverage": coverage, "oracle_stdout": actual.decode(),
                "timed_function": "vm_super_timed", "optimized_interpreter": interpreter,
                "optimized_paired_handler": paired, "bytecode_bytes_by_function": bytecode,
                "register_slots": coverage["register_slots"] if coverage else 0,
                "register_slots_by_function": register_slots if coverage else {},
                "timed_native_instruction_bytes_including_padding": timed_code_bytes,
                "section_bytes": sections, "file_bytes": artifact.stat().st_size,
                "native_work_samples": samples, "disassembly": str((directory / "native-disassembly.stdout.log")
                                                                   .relative_to(self.output)),
                "optimized_ir": str((directory / "optimized.ll").relative_to(self.output))}

    def virtualization_superinstructions(self, *, seeds=(0, 1, 42), profiles=None, cost_runs=0):
        profiles = profiles if profiles is not None else {"plain": None, "vm": ["--virtualize"],
                                                          **VM_SUPER_PROFILES}
        state, measurements = {}, {}
        self.report["vm_super_probe"] = {"profiles": profiles, "seeds": list(seeds),
                                        "measurements": measurements, "native_target": self.target,
                                        "timing_scope": "2000 direct vm_super_timed calls, four rounds each; no speedup claim"}
        if not self.case("vm-superinstructions/setup", lambda directory: state.update(self.vm_super_prepare(directory))):
            return
        for profile, flags in profiles.items():
            for seed in ((0,) if flags is None else seeds):
                def probe(directory):
                    result = self.vm_super_probe(directory, state, flags, seed, cost_runs=cost_runs)
                    baseline = measurements.get("plain/seed-0")
                    if baseline:
                        require(result["oracle_stdout"] == baseline["oracle_stdout"],
                                "VM super oracle differs from plain optimized execution")
                    legacy = measurements.get(f"vm/seed-{seed}")
                    if legacy and "--vm-superinstructions" in (flags or []):
                        before, after = legacy["vm_coverage"], result["vm_coverage"]
                        require(before["bytecode_records"] - after["bytecode_records"] == 22
                                and before["register_slots"] - after["register_slots"] == 22
                                and before["bytecode_records"] == after["unfused_bytecode_records"],
                                "fusion must eliminate exactly one register and record per selected pair")
                        for name, saved in zip(VM_SUPER_FUNCTIONS, (16, 2, 2, 2)):
                            require(legacy["register_slots_by_function"][name]
                                    - result["register_slots_by_function"][name] == saved
                                    and legacy["bytecode_bytes_by_function"][name]
                                    - result["bytecode_bytes_by_function"][name] == saved * 64,
                                    f"{name}: incorrect per-function intermediate-slot/bytecode savings")
                    measurements[f"{profile}/seed-{seed}"] = result
                self.case(f"vm-superinstructions/{profile}/seed-{seed}", probe)

    def ir_name_boundary(self):
        source = (ROOT / "tests/long_names.ir.in").read_text().replace("__LONG_LABEL__", "L" * 1024)
        for profile, flags in (("no-passes", []), ("all-native", NATIVE_FLAGS),
                               ("all-ten", TEN_FLAGS), ("all-eleven", FLAGS)):
            self.case(f"long-ir-names/{profile}/seed-0",
                      lambda directory: self.native_ir(directory, source, flags, 0))

    def indirect_call_abi(self):
        source = (ROOT / "tests/indirect_calls.ir").read_text()
        profiles = [("no-passes", []), ("indirect-call", ["--indirect-call"]),
                    ("call-mba", ["--indirect-call", "--mba"]), ("all-native", NATIVE_FLAGS)]
        for profile, flags in profiles:
            for seed in ([0, 1, 42] if flags else [0]):
                self.case(f"indirect-call-abi/{profile}/seed-{seed}",
                          lambda directory: self.native_ir(directory, source, flags, seed,
                                                           {"indirect-call": 5} if "--indirect-call" in flags else None))

    def advanced_mba(self):
        source = (ROOT / "tests/advanced_mba.ir").read_text()
        profiles = [("no-passes", []), ("basic-mba", ["--mba"]),
                    ("mba-advanced", ["--mba-advanced"]),
                    ("call-advanced", ["--indirect-call", "--mba-advanced"]),
                    ("all-native-advanced", NATIVE_ADVANCED_FLAGS)]
        for profile, flags in profiles:
            for seed in ([0, 1, 42] if flags else [0]):
                expected = {"mba-advanced": 5} if "--mba-advanced" in flags else {}
                if "--indirect-call" in flags:
                    expected["indirect-call"] = 1
                self.case(f"advanced-mba/{profile}/seed-{seed}",
                          lambda directory: self.native_ir(directory, source, flags, seed,
                                                           expected))

    def mba_dataflow(self):
        source = (ROOT / "tests/mba_dataflow.ir").read_text()
        profiles = {"no-passes": [], "mba": ["--mba"],
                    "mba-advanced": ["--mba-advanced"],
                    "function-clone": ["--function-clone"],
                    "clone-mba": ["--function-clone", "--mba"],
                    "clone-advanced": ["--function-clone", "--mba-advanced"],
                    "shuffle-mba": ["--shuffle-blocks", "--mba"],
                    "shuffle-advanced": ["--shuffle-blocks", "--mba-advanced"]}
        measurements = {}
        self.report["mba_dataflow"] = {"profiles": profiles, "seeds": [0, 1, 42],
                                       "native_target": self.target,
                                       "measurements": measurements}
        for profile, flags in profiles.items():
            totals = {name: 0 for name in coverage_passes(flags)}
            for seed in ((0, 1, 42) if flags else (0,)):
                def probe(directory):
                    original = directory / "original.ll"
                    original.write_text(source, encoding="utf-8")
                    output, records = self.native_transform(directory, original, flags, seed)
                    measurements[f"{profile}/seed-{seed}"] = {"coverage": records}
                    for name in totals:
                        rows = [row for row in records if row["pass"] == name]
                        require(len(rows) == 1, f"expected one {name} coverage record: {rows}")
                        # A seeded block permutation can legitimately be the identity.
                        # Require actual movement across the fixed seed set below.
                        require(rows[0]["transformed"] > 0 or name == "shuffle-blocks",
                                f"dataflow regression did not transform {name}: {rows}")
                        if name in ("mba", "mba-advanced") and "--function-clone" not in flags:
                            eligible = (rows[0]["rounds"][0]["eligible"] if name == "mba"
                                        else rows[0]["eligible"])
                            require(eligible == 5,
                                    f"dataflow proof missed a source candidate: {rows}")
                    executable = self.native_build(directory, output, optimize=True)
                    stdout, stderr = self.run(directory, "native-oracle", [executable],
                                              timeout=30, capture=True)
                    require(stdout == stderr == b"", "dataflow oracle wrote unexpected output")
                    for name in totals:
                        totals[name] += next(row["transformed"] for row in records
                                             if row["pass"] == name)
                    measurements[f"{profile}/seed-{seed}"]["oracle_exit_code"] = 0
                    # Retain original/transformed/optimized IR, binary and command logs.
                self.case(f"mba-dataflow/{profile}/seed-{seed}", probe)
            if flags:
                def coverage(directory):
                    (directory / "coverage.json").write_text(
                        json.dumps(totals, indent=2) + "\n", encoding="utf-8")
                    require(all(count > 0 for count in totals.values()),
                            f"dataflow profile lacks successful native transformation coverage: {totals}")
                self.case(f"mba-dataflow/{profile}/coverage", coverage)

    def block_outlining(self):
        source = (ROOT / "tests/block_outlining.ir").read_text()
        profiles = [("no-passes", []), ("block-outline", ["--block-outline"]),
                    ("outline-call", ["--block-outline", "--indirect-call"]), ("all-native", NATIVE_FLAGS)]
        for profile, flags in profiles:
            for seed in ([0, 1, 42] if flags else [0]):
                expected = {"block-outline": 5} if flags else {}
                if "--indirect-call" in flags:
                    expected["indirect-call"] = 5
                self.case(f"block-outlining/{profile}/seed-{seed}",
                          lambda directory: self.native_ir(directory, source, flags, seed,
                                                           expected))

    def function_cloning(self):
        source = (ROOT / "tests/function_cloning.ir").read_text()
        profiles = [("no-passes", []), ("function-clone", ["--function-clone"]),
                    ("clone-outline", ["--function-clone", "--block-outline"]),
                    ("clone-call-mba", ["--function-clone", "--indirect-call", "--mba"]),
                    ("all-native", NATIVE_FLAGS), ("all-native-advanced", NATIVE_ADVANCED_FLAGS)]
        for profile, flags in profiles:
            for seed in (0, 1, 42):
                expected = {"function-clone": 1} if "--function-clone" in flags else None
                self.case(f"function-cloning/{profile}/seed-{seed}",
                          lambda directory: self.native_ir(directory, source, flags, seed,
                                                           expected))

    def opaque_predicates(self):
        source = (ROOT / "tests/opaque_predicates.ir").read_text()
        profiles = [("no-passes", []), ("opaque-predicates", ["--opaque-predicates"]),
                    ("opaque-branch", ["--opaque-predicates", "--indirect-branch"]),
                    ("opaque-mba", ["--opaque-predicates", "--mba"]),
                    ("opaque-advanced", ["--opaque-predicates", "--mba-advanced"]),
                    ("all-native", NATIVE_FLAGS), ("all-native-advanced", NATIVE_ADVANCED_FLAGS)]
        for profile, flags in profiles:
            for seed in ([0, 1, 42] if flags else [0]):
                expected = {"opaque-predicates": 4} if flags else {}
                if "--indirect-call" in flags:
                    expected["indirect-call"] = 8
                self.case(f"opaque-predicates/{profile}/seed-{seed}",
                          lambda directory: self.native_ir(directory, source, flags, seed,
                                                           expected))

    def control_flow_flattening(self, *, switches_only=False):
        source = (ROOT / "tests/control_flow_flattening.ir").read_text()
        profiles = [("no-passes", []), ("control-flow-flatten", ["--control-flow-flatten"]),
                    ("flatten-branch", ["--control-flow-flatten", "--indirect-branch"]),
                    ("flatten-branch-mba", ["--control-flow-flatten", "--indirect-branch", "--mba"]),
                    ("flatten-branch-advanced", ["--control-flow-flatten", "--indirect-branch", "--mba-advanced"]),
                    ("flatten-branch-constant", ["--control-flow-flatten", "--indirect-branch", "--constant-blind"]),
                    ("flatten-call-mba", ["--control-flow-flatten", "--indirect-call", "--mba"]),
                    ("opaque-flatten", ["--opaque-predicates", "--control-flow-flatten"]),
                    ("opaque-flatten-advanced", ["--opaque-predicates", "--control-flow-flatten",
                                                 "--indirect-branch", "--indirect-call", "--mba-advanced"]),
                    ("all-native", NATIVE_FLAGS), ("all-native-advanced", NATIVE_ADVANCED_FLAGS)]
        if switches_only:
            profiles = [(profile, flags) for profile, flags in profiles if profile in
                        ("no-passes", "flatten-branch", "flatten-branch-mba",
                         "flatten-branch-advanced", "flatten-branch-constant")]
        for profile, flags in profiles:
            for seed in ([0, 1, 42] if flags else [0]):
                expected = {"control-flow-flatten": 3} if flags else {}
                if "--opaque-predicates" in flags:
                    # This fixture has no noundef scalar integer parameters.
                    expected["opaque-predicates"] = 0
                self.case(f"control-flow-flattening/{profile}/seed-{seed}",
                          lambda directory: self.native_ir(directory, source, flags, seed,
                                                           expected, optimize=True, retain=True,
                                                           require_switches="--indirect-branch" in flags))

    def control_flow_flattening_switches(self):
        source = (ROOT / "tests/control_flow_flattening_switch.ir").read_text()
        profiles = [("no-passes", []), ("control-flow-flatten", ["--control-flow-flatten"]),
                    ("flatten-branch", ["--control-flow-flatten", "--indirect-branch"]),
                    ("flatten-branch-mba", ["--control-flow-flatten", "--indirect-branch", "--mba"]),
                    ("flatten-branch-advanced", ["--control-flow-flatten", "--indirect-branch", "--mba-advanced"]),
                    ("flatten-branch-constant", ["--control-flow-flatten", "--indirect-branch", "--constant-blind"]),
                    ("opaque-flatten", ["--opaque-predicates", "--control-flow-flatten"]),
                    ("all-native", NATIVE_FLAGS), ("all-native-advanced", NATIVE_ADVANCED_FLAGS)]
        for profile, flags in profiles:
            for seed in ([0, 1, 42] if flags else [0]):
                expected = {"control-flow-flatten": 4} if flags else {}
                if "--opaque-predicates" in flags:
                    expected["opaque-predicates"] = 1
                extra = {"control-flow-flatten": {
                    "complete": True, "unit": "functions",
                    "source_switches": 6, "source_switch_cases": 26,
                }} if flags else {}
                self.case(f"flatten-switches/{profile}/seed-{seed}",
                          lambda directory: self.native_ir(directory, source, flags, seed,
                                                           expected, optimize=True, retain=True,
                                                           require_switches="--indirect-branch" in flags,
                                                           expected_extra=extra))

    def virtualization(self):
        source = (ROOT / "tests/vm_virtualization.ir").read_text()
        profiles = [("no-passes", []), ("virtualize", ["--virtualize"]),
                    ("vm-branch-call", ["--virtualize", "--indirect-branch", "--indirect-call"]),
                    ("vm-basic", ["--virtualize", "--mba"]),
                    ("vm-advanced", ["--virtualize", "--mba-advanced"]),
                    ("vm-constant", ["--virtualize", "--constant-blind"]),
                    ("all-ten", TEN_FLAGS), ("all-ten-advanced", TEN_ADVANCED_FLAGS),
                    ("all-eleven", FLAGS), ("all-eleven-advanced", ADVANCED_FLAGS)]
        profiles += list(VM_SUPER_PROFILES.items())
        for profile, flags in profiles:
            for seed in ([0, 1, 42] if flags else [0]):
                expected = {"virtualize": 4} if flags else None
                self.case(f"vm-virtualization/{profile}/seed-{seed}",
                          lambda directory: self.native_ir(directory, source, flags, seed,
                                                           expected, optimize="--vm-superinstructions" in flags))

    def virtualization_unwind(self):
        source = (ROOT / "tests/vm_unwind.ir").read_text()
        source = f'target triple = "{self.target}"\n' + source
        support = ROOT / "tests/vm_unwind.cpp"
        profiles = [("no-passes", []), ("constant-blind", ["--constant-blind"]),
                    ("virtualize", ["--virtualize"]),
                    ("all-ten", TEN_FLAGS), ("all-ten-advanced", TEN_ADVANCED_FLAGS),
                    ("all-eleven", FLAGS), ("all-eleven-advanced", ADVANCED_FLAGS)]
        profiles += list(VM_SUPER_PROFILES.items())
        for profile, flags in profiles:
            for seed in ([0, 1, 42] if flags else [0]):
                expected = {}
                if "--virtualize" in flags:
                    expected["virtualize"] = 1
                if "--constant-blind" in flags:
                    expected["constant-blind"] = 0 if "--virtualize" in flags else 2
                self.case(f"vm-unwind/{profile}/seed-{seed}",
                          lambda directory: self.native_ir(directory, source, flags, seed,
                                                           expected, support, optimize="--vm-superinstructions" in flags))

    def constant_blinding(self):
        source = (ROOT / "tests/constant_blinding.ir").read_text(encoding="utf-8")
        source = source.replace("__LYRA_TARGET__", self.target)
        profiles = [("no-passes", []), ("constant-blind", ["--constant-blind"]),
                    ("constant-basic", ["--mba", "--constant-blind"]),
                    ("constant-advanced", ["--mba-advanced", "--constant-blind"]),
                    ("constant-vm", ["--virtualize", "--constant-blind"]),
                    ("all-eleven", FLAGS), ("all-eleven-advanced", ADVANCED_FLAGS)]
        for profile, flags in profiles:
            for seed in ([0, 1, 42] if flags else [0]):
                expected, extra = {}, {}
                if "--constant-blind" in flags:
                    # Byte-swap and ctlz consumers now qualify for VM selection.
                    # The still-native floating-point witness retains three literal sites.
                    expected["constant-blind"] = 3 if "--virtualize" in flags else 25
                if "--virtualize" in flags:
                    expected["virtualize"] = 4
                    extra["virtualize"] = {
                        "bswap_calls": 2, "bitreverse_calls": 0, "ctpop_calls": 0,
                        "bit_scan_calls": 1, "sat_arith_calls": 0,
                    }
                self.case(f"constant-blinding/{profile}/seed-{seed}",
                          lambda directory: self.native_ir(directory, source, flags, seed,
                                                           expected, expected_extra=extra, optimize=True))

    @staticmethod
    def gep_marked_sites(text):
        return len(re.findall(r"^\s*%[^\n=]+ = getelementptr\b[^\n]*!lyra\.gep_offset !\d+",
                              text, re.MULTILINE))

    @staticmethod
    def gep_function(text, name):
        match = re.search(r"^define\b[^\n]*@" + re.escape(name)
                          + r"\([^\n]*\n(.*?)^}", text, re.MULTILINE | re.DOTALL)
        require(match is not None, f"native fixture lost exported function {name}")
        return match.group(1)

    def gep_coverage(self, ir, records, flags, *, mapped=False):
        text = ir.read_text(encoding="utf-8")
        rows = [row for row in records if row["pass"] == "gep-offset"]
        actual = self.gep_marked_sites(text)
        enabled = "--gep-offset" in (flags or [])
        if enabled:
            require(len(rows) == 1, f"expected one GEP coverage record: {rows}")
            row = rows[0]
            require(row["schema_version"] == 1 and row.get("complete", True)
                    and row["unit"] == "gep_instructions"
                    and row["transformed"] == actual
                    and 0 <= actual <= row["eligible"] <= row["considered"]
                    and row["considered"] == actual + row["skipped"]
                    and sum(row["skip_reasons"].values()) == row["skipped"],
                    f"GEP coverage does not match actual retained sites: {row}, actual={actual}")
            require(row["considered"] == len(re.findall(r" = getelementptr\b", text)),
                    "GEP coverage did not account for every actual input GEP instruction")
        else:
            require(not rows and actual == 0, "disabled GEP profile rewrote a site or reported coverage")
        if mapped:
            require(actual == 1
                    and self.gep_marked_sites(self.gep_function(text, "import_gep_probe")) == 1,
                    "all13 must transform exactly the one executed mapped-import field witness")
            return rows[0]
        virtualized = "--virtualize" in (flags or [])
        expected = (10 if virtualized else 11) if enabled else 0
        require(actual == expected, f"expected exactly {expected} transformed GEPs, found {actual}")
        if flags == ["--gep-offset"]:
            require({key: rows[0][key] for key in ("considered", "eligible", "transformed", "skipped")}
                    == {"considered": 16, "eligible": 11, "transformed": 11, "skipped": 5},
                    f"standalone GEP fixture coverage changed: {rows[0]}")
        for name, count in GEP_FUNCTION_SITES.items():
            body = self.gep_function(text, name)
            wanted = count if enabled and not (virtualized and name == "gep_vm_candidate") else 0
            require(self.gep_marked_sites(body) == wanted,
                    f"{name}: expected exactly {wanted} retained transformed GEPs")
        for name in GEP_UNCHANGED_FUNCTIONS:
            body = self.gep_function(text, name)
            require(self.gep_marked_sites(body) == 0
                    and len(re.findall(r" = getelementptr\b", body)) == 1,
                    f"{name}: unsupported/zero GEP must remain untouched")
        if virtualized:
            self.vm_coverage(ir, records, ("gep_vm_candidate",), switches=0, cases=0)
        for flag, expected_count in (("--control-flow-flatten", 1), ("--indirect-call", 2),
                                     ("--opaque-predicates", 1)):
            if flag in (flags or []):
                matching = [row for row in records if row["pass"] == flag[2:]]
                require(len(matching) == 1 and matching[0]["transformed"] == expected_count,
                        f"{flag}: composition did not transform its executed CFG/call witness: {matching}")
        # Check effects on the actual transformed body, before O2 can reorder them.
        effects = self.gep_function(text, "gep_effects")
        for pattern in (r"load volatile i32,[^\n]*align 4",
                        r"store volatile i32[^\n]*align 4",
                        r"atomicrmw add [^\n]*seq_cst[^\n]*align 4",
                        r"load atomic i32[^\n]*seq_cst[^\n]*align 4"):
            require(len(re.findall(pattern, effects)) == 1,
                    "GEP composition lost an original volatile/atomic effect or alignment")
        return rows[0] if rows else None

    def gep_prepare(self, directory, fixture="gep_offset"):
        prepared = self.switch_prepare(directory, fixture)
        # Query clang's real deployment DataLayout instead of guessing padding,
        # native symbol mangling, or the pointer index width in the harness.
        layout_ir = directory / "driver.ll"
        self.run(directory, "native-layout", [self.llvm_bin / ("clang" + EXE),
                 *prepared["toolchain"], "-std=c11", "-S", "-emit-llvm",
                 directory / "driver.c", "-o", layout_ir])
        match = re.search(r'^target datalayout = "([^"]+)"', layout_ir.read_text(encoding="utf-8"), re.MULTILINE)
        require(match is not None, "clang did not emit an explicit native DataLayout")
        original = prepared["original"]
        original.write_text(original.read_text(encoding="utf-8")
                            .replace("__LYRA_DATALAYOUT__", match[1])
                            .replace("__LYRA_TARGET__", self.target), encoding="utf-8")
        return prepared

    def gep_inspect(self, directory, flags):
        text = (directory / "optimized.ll").read_text(encoding="utf-8")
        body = self.gep_function(text, "gep_timed")
        enabled = "--gep-offset" in (flags or [])
        if enabled:
            require('asm "' in body and '"=r,0"' in body
                    and re.search(r"getelementptr\b[^\n]*i64 %", body),
                    "O2 erased the timed function's opaque native GEP decoder")
        self.run(directory, "native-disassembly", [self.llvm_bin / ("llvm-objdump" + EXE),
                 "-d", "--no-show-raw-insn", directory / "native.o"], timeout=30)
        disassembly = (directory / "native-disassembly.stdout.log").read_text(encoding="utf-8")
        match = re.search(r"^[0-9a-fA-F]+ <_?gep_timed>:\n(.*?)(?=^[0-9a-fA-F]+ <|\Z)",
                          disassembly, re.MULTILINE | re.DOTALL)
        require(match is not None, "llvm-objdump did not retain the timed native symbol")
        machine_body = match[1]
        require(not re.search(r"\b(?:callq?|bl|blr)\s", machine_body),
                "the GEP timed witness acquired a native call frame")
        if enabled and not any(flag in (flags or []) for flag in ("--mba", "--mba-advanced")):
            require(re.search(r"\b(?:xor[a-z]*|eor)\s", machine_body),
                    "optimized native GEP-only decoding has no integer XOR instruction")
        sizes, _ = self.run(directory, "native-sections", [self.llvm_bin / ("llvm-size" + EXE),
                            "--format=sysv", "--radix=10", directory / "native.o"],
                            timeout=30, capture=True)
        sections = {}
        for line in sizes.decode().splitlines():
            fields = line.split()
            if len(fields) == 3 and fields[1].isdigit() and fields[2].isdigit():
                sections[fields[0]] = int(fields[1])
        require(bool(sections), "llvm-size produced no recognizable native section sizes")
        return {"object_section_bytes": sections, "object_file_bytes": (directory / "native.o").stat().st_size,
                "timed_function": "gep_timed", "timed_gep_transformed": enabled,
                "disassembly": "native-disassembly.stdout.log"}

    def gep_probe(self, directory, prepared, flags, seed, *, cost_runs=0):
        original = directory / "original.ll"
        shutil.copy2(prepared["original"], original)
        ir, records = original, []
        if flags is not None:
            ir, records = self.native_transform(directory, original, flags, seed)
            require(len(records) == len(coverage_passes(flags)) and {row["pass"] for row in records}
                    == coverage_passes(flags), "missing or unexpected GEP profile coverage")
        coverage = self.gep_coverage(ir, records, flags)
        if flags == ["--gep-offset"]:
            before = len(re.findall(r"^  [^ ;\n]", original.read_text(encoding="utf-8"), re.MULTILINE))
            after = len(re.findall(r"^  [^ ;\n]", ir.read_text(encoding="utf-8"), re.MULTILINE))
            require(after - before == 22, "eleven standalone GEP rewrites must add exactly 22 IR instructions")
        artifact = self.native_build(directory, ir, optimize=True, support_objects=[prepared["driver"]],
                                     toolchain=prepared["toolchain"])
        stdout, stderr = self.run(directory, "native-oracle", [artifact], cwd=directory,
                                  timeout=30, capture=True)
        require(stdout.replace(b"\r\n", b"\n") == b"GEP offsets ok\n" and not stderr,
                f"unexpected GEP oracle output: stdout={stdout!r}, stderr={stderr!r}")
        size = self.gep_inspect(directory, flags)
        samples = []
        for repeat in range(cost_runs):
            stdout, stderr = self.run(directory, f"gep-timed-cost-{repeat}", [artifact, "cost"],
                                      cwd=directory, timeout=5, capture=True)
            sample = json.loads(stdout)
            require(not stderr and sample["calls"] == 1000000 and sample["checksum"] == 20000000
                    and type(sample["ticks"]) is int and sample["ticks"] >= 0
                    and type(sample["clocks_per_second"]) is int and sample["clocks_per_second"] > 0,
                    "invalid gep_timed cost oracle")
            samples.append(sample)
        seconds = [sample["ticks"] / sample["clocks_per_second"] for sample in samples]
        return {"coverage": records, "gep_coverage": coverage, "size": size,
                "runtime": {"samples": samples, "calls_per_sample": 1000000,
                            "median_seconds": statistics.median(seconds) if seconds else None,
                            "includes": "clock() CPU time for gep_timed calls, volatile loads and checksum loop; excludes process startup"},
                "artifact": str(artifact.relative_to(self.output)), "file_bytes": artifact.stat().st_size}

    def gep_offsets(self, *, seeds=(0, 1, 42), profiles=None, cost_runs=0):
        selected = GEP_PROFILES if profiles is None else profiles
        state, measurements = {}, {}
        self.report["gep_probe"] = {"profiles": selected, "seeds": list(seeds),
                                   "measurements": measurements, "native_target": self.target}
        if not self.case("gep-native/setup", lambda directory: state.update(self.gep_prepare(directory))):
            return
        for profile, flags in selected.items():
            for seed in seeds:
                self.case(f"gep-native/{profile}/seed-{seed}", lambda directory: measurements.update(
                    {f"{profile}/seed-{seed}": self.gep_probe(directory, state, flags, seed, cost_runs=cost_runs)}))

    @staticmethod
    def global_marked_sites(text):
        return len(re.findall(r"^\s*%[^\n=]+ = load ptr,[^\n]*!lyra\.indirect_global !\d+",
                              text, re.MULTILINE))

    @staticmethod
    def global_tables(text):
        tables = []
        for name, definition in re.findall(r"^(@\S+) = ([^\n]*!lyra\.indirect_global !\d+[^\n]*)",
                                          text, re.MULTILINE):
            match = re.search(r"\bprivate\b.*\bconstant \[(\d+) x ptr\] \[(.*?)\]", definition)
            require(match is not None, f"{name}: global table must be private immutable typed pointers")
            entries, values = int(match[1]), match[2]
            targets = re.findall(r"ptr (@[^,\s]+)", values)
            require(values.count("ptr null") == 1 and len(targets) + 1 == entries,
                    f"{name}: expected source pointers and exactly one null padding slot")
            tables.append({"name": name, "entries": entries, "targets": targets})
        return tables

    @staticmethod
    def native_attributes(text, name):
        header = re.search(r"^define\b[^\n]*@" + re.escape(name) + r"\([^\n]*", text, re.MULTILINE)
        require(header is not None, f"missing native function {name}")
        attributes = dict(re.findall(r"^attributes #(\d+) = \{(.*?)\}$", text, re.MULTILINE))
        return header[0] + " ".join(attributes[number] for number in re.findall(r"#(\d+)", header[0]))

    def global_coverage(self, ir, records, flags, *, mapped=False):
        text = ir.read_text(encoding="utf-8")
        rows = [row for row in records if row["pass"] == "indirect-global"]
        enabled = "--indirect-global" in (flags or [])
        actual = self.global_marked_sites(text)
        tables = self.global_tables(text)
        if enabled:
            require(len(rows) == 1, f"expected one indirect-global coverage record: {rows}")
            row = rows[0]
            require(row["schema_version"] == 1 and row.get("complete", True)
                    and row["unit"] == "global_operand_sites"
                    and row["transformed"] == actual
                    and 0 <= actual <= row["eligible"] <= row["considered"]
                    and row["considered"] == actual + row["skipped"]
                    and sum(row["skip_reasons"].values()) == row["skipped"],
                    f"global coverage does not match retained pointer loads: {row}, actual={actual}")
        else:
            require(not rows and actual == 0 and not tables,
                    "disabled global profile created a table/load or reported coverage")
        mapped_array = mapped and "--array-encode" in (flags or [])
        expected = (4 if mapped_array else 3 if mapped else 15) if enabled else 0
        require(actual == expected, f"expected exactly {expected} global operand rewrites, got {actual}")
        require(len(tables) == int(enabled)
                and sum(table["entries"] for table in tables) == ((3 if mapped_array else 2 if mapped else 5) if enabled else 0),
                f"unexpected global table/entry count: {tables}")
        if mapped:
            for name, count in (("import_global_probe", 2), ("import_global_identity", 1)):
                require(self.global_marked_sites(self.gep_function(text, name)) == count,
                        f"{name}: missing executed mapped-all14 global witness")
            if mapped_array:
                require(self.global_marked_sites(self.gep_function(text, "import_array_probe")) == 1,
                        "all15 must hide the encoded original array's address")
            return rows[0]
        if enabled:
            require(set(tables[0]["targets"]) == {"@global_scalar", "@global_array",
                                                 "@global_volatile", "@global_atomic"},
                    "global table included an excluded or generated source global")
        if flags == ["--indirect-global"]:
            require({key: rows[0][key] for key in ("considered", "eligible", "transformed", "skipped")}
                    == {"considered": 23, "eligible": 15, "transformed": 15, "skipped": 8},
                    f"standalone global operand coverage changed: {rows[0]}")
        for name, count in GLOBAL_FUNCTION_SITES.items():
            body = self.gep_function(text, name)
            require(self.global_marked_sites(body) == (count if enabled else 0),
                    f"{name}: wrong retained global pointer-load count")
            if enabled:
                require(not re.search(r"@global_(?:scalar|array|volatile|atomic)\b", body),
                        f"{name}: selected source-global operand remained direct")
            require(not re.search(r"^\s*(?:ret |store |%[^\n=]+ = (?:load (?:volatile |atomic )?i32|select|icmp))"
                                  r"[^\n]*!lyra\.indirect_global", body, re.MULTILINE),
                    f"{name}: the original consumer instruction was incorrectly marked")
            require('"lyra.indirect_global"' not in self.native_attributes(text, name),
                    f"{name}: whole consumer function was incorrectly marked")
        for name, source in GLOBAL_EXCLUDED_FUNCTIONS.items():
            body = self.gep_function(text, name)
            require(self.global_marked_sites(body) == 0 and "@" + source in body,
                    f"{name}: startup/TLS/import/coalesced global must remain direct")
        effects = self.gep_function(text, "global_effects")
        for pattern in (r"load volatile i32,[^\n]*align 4", r"store volatile i32[^\n]*align 4",
                        r"atomicrmw add [^\n]*seq_cst[^\n]*align 4",
                        r"load atomic i32[^\n]*seq_cst[^\n]*align 4"):
            require(len(re.findall(pattern, effects)) == 1,
                    "global composition changed an original volatile/atomic effect or alignment")
        require(not re.search(r"load (?:volatile|atomic) ptr,[^\n]*!lyra\.indirect_global", text),
                "global indirection introduced a volatile/atomic pointer load")
        require("memory(none)" in self.native_attributes(text, "global_timed"),
                "global indirection stripped the original pointer getter memory contract")
        if "--virtualize" in (flags or []):
            self.vm_coverage(ir, records, ("global_vm_candidate",), switches=0, cases=0)
        for flag, count in (("--control-flow-flatten", 1), ("--indirect-call", 2), ("--opaque-predicates", 1)):
            if flag in (flags or []):
                matching = [row for row in records if row["pass"] == flag[2:]]
                require(len(matching) == 1 and matching[0]["transformed"] == count,
                        f"{flag}: missing executed global CFG/call composition: {matching}")
        if "--gep-offset" in (flags or []):
            matching = [row for row in records if row["pass"] == "gep-offset"]
            require(len(matching) == 1 and matching[0]["transformed"] == self.gep_marked_sites(text) == 3,
                    "GEP composition must transform both original GEPs and the materialized ConstantExpr")
            for name in ("global_field", "global_gep", "global_cfg"):
                require(self.gep_marked_sites(self.gep_function(text, name)) == 1,
                        f"{name}: original field GEP was not transformed")
        return rows[0] if rows else None

    def global_retention(self, text, names):
        for name in names:
            body = self.gep_function(text, name)
            require(self.global_marked_sites(body) == 1
                    and re.search(r"getelementptr\b[^\n]*i(?:32|64) %", body)
                    and 'asm "' in body
                    and not re.search(r"\b(?:ptrtoint|inttoptr)\b", body),
                    f"O2 erased {name}'s ordinary native pointer-table indirection")
            attrs = self.native_attributes(text, name)
            require("memory(none)" in attrs and "nonnull" in attrs,
                    f"O2 pointer-table getter lost its nonnull/memory(none) contract: {name}")

    def global_inspect(self, directory, flags):
        enabled = "--indirect-global" in (flags or [])
        text = (directory / "optimized.ll").read_text(encoding="utf-8")
        if enabled:
            self.global_retention(text, ("global_timed",))
        self.run(directory, "native-disassembly", [self.llvm_bin / ("llvm-objdump" + EXE),
                 "-d", "--no-show-raw-insn", directory / "native.o"], timeout=30)
        disassembly = (directory / "native-disassembly.stdout.log").read_text(encoding="utf-8")
        match = re.search(r"^[0-9a-fA-F]+ <_?global_timed>:\n(.*?)(?=^[0-9a-fA-F]+ <|\Z)",
                          disassembly, re.MULTILINE | re.DOTALL)
        require(match is not None, "llvm-objdump did not retain the actual timed pointer getter")
        body = match[1]
        require(not re.search(r"\b(?:callq?|bl|blr)\s", body),
                "global pointer decoding acquired a native call frame")
        if enabled:
            load = (r"\bldr\s+x\d+,\s*\[" if self.target.startswith(("aarch64-", "arm64-")) else
                    r"\bmov[a-z]*\s+[^\n]*\([^)\n]+\),\s*%r\w+")
            require(re.search(load, body), "actual timed native getter has no pointer-table load")
        sizes, _ = self.run(directory, "native-sections", [self.llvm_bin / ("llvm-size" + EXE),
                            "--format=sysv", "--radix=10", directory / "native.o"],
                            timeout=30, capture=True)
        sections = {}
        for line in sizes.decode().splitlines():
            fields = line.split()
            if len(fields) == 3 and fields[1].isdigit() and fields[2].isdigit():
                sections[fields[0]] = int(fields[1])
        require(bool(sections), "llvm-size produced no recognizable native section sizes")
        code = {name: size for name, size in sections.items() if name.lstrip("._").startswith("text")}
        data = {name: size for name, size in sections.items()
                if name.lstrip("._").startswith(("data", "rodata", "rdata", "const", "bss", "thread",
                                                "tls", "tdata", "tbss", "mod_init", "mod_term",
                                                "init_array", "fini_array", "CRT"))}
        require(bool(code) and bool(data), "native code/data size classification found no sections")
        return {"object_section_bytes": sections, "code_bytes": sum(code.values()),
                "data_bytes": sum(data.values()), "code_sections": code, "data_sections": data,
                "object_file_bytes": (directory / "native.o").stat().st_size,
                "pointer_table_entries": 5 if enabled else 0,
                "pointer_table_bytes": 40 if enabled else 0,
                "timed_function": "global_timed", "timed_global_transformed": enabled,
                "disassembly": "native-disassembly.stdout.log"}

    def global_probe(self, directory, prepared, flags, seed, *, cost_runs=0):
        original = directory / "original.ll"
        shutil.copy2(prepared["original"], original)
        ir, records = original, []
        if flags is not None:
            ir, records = self.native_transform(directory, original, flags, seed)
            require(len(records) == len(coverage_passes(flags)) and {row["pass"] for row in records}
                    == coverage_passes(flags), "missing or unexpected global profile coverage")
        coverage = self.global_coverage(ir, records, flags)
        if flags == ["--indirect-global"]:
            before, after = original.read_text(encoding="utf-8"), ir.read_text(encoding="utf-8")
            added = len(re.findall(r"^  [^ ;\n]", after, re.MULTILINE)) - len(
                re.findall(r"^  [^ ;\n]", before, re.MULTILINE))
            require(0 < added <= 61, "fifteen global sites plus one CE exceeded the instruction budget")
            for name in ("global_scalar", "global_array", "global_volatile", "global_atomic", "global_originals"):
                definitions = [re.search(r"^@" + name + r" = ([^\n]*)", text, re.MULTILINE)[1]
                               for text in (before, after)]
                require(definitions[0] == definitions[1], f"{name}: source identity/initializer/linkage/alignment changed")
        artifact = self.native_build(directory, ir, optimize=True, support_objects=[prepared["driver"]],
                                     toolchain=prepared["toolchain"])
        stdout, stderr = self.run(directory, "native-oracle", [artifact], cwd=directory, timeout=30, capture=True)
        require(stdout.replace(b"\r\n", b"\n") == b"Indirect globals ok\n" and not stderr,
                f"unexpected global oracle output: stdout={stdout!r}, stderr={stderr!r}")
        size = self.global_inspect(directory, flags)
        samples = []
        for repeat in range(cost_runs):
            stdout, stderr = self.run(directory, f"global-timed-cost-{repeat}", [artifact, "cost"],
                                      cwd=directory, timeout=5, capture=True)
            sample = json.loads(stdout)
            require(not stderr and sample["calls"] == 1000000 and sample["checksum"] == 20000000
                    and type(sample["ticks"]) is int and sample["ticks"] >= 0
                    and type(sample["clocks_per_second"]) is int and sample["clocks_per_second"] > 0,
                    "invalid global_timed cost oracle")
            samples.append(sample)
        seconds = [sample["ticks"] / sample["clocks_per_second"] for sample in samples]
        return {"coverage": records, "global_coverage": coverage, "size": size,
                "runtime": {"samples": samples, "calls_per_sample": 1000000,
                            "median_seconds": statistics.median(seconds) if seconds else None,
                            "includes": "clock() CPU time for global_timed pointer getters, original volatile loads and checksum loop; excludes process startup"},
                "artifact": str(artifact.relative_to(self.output)), "file_bytes": artifact.stat().st_size}

    def indirect_globals(self, *, seeds=(0, 1, 42), profiles=None, cost_runs=0):
        selected = GLOBAL_PROFILES if profiles is None else profiles
        state, measurements = {}, {}
        self.report["indirect_global_probe"] = {"profiles": selected, "seeds": list(seeds),
                                               "measurements": measurements, "native_target": self.target}
        if not self.case("global-native/setup", lambda directory: state.update(
                self.gep_prepare(directory, "indirect_global"))):
            return
        for profile, flags in selected.items():
            for seed in seeds:
                self.case(f"global-native/{profile}/seed-{seed}", lambda directory: measurements.update(
                    {f"{profile}/seed-{seed}": self.global_probe(directory, state, flags, seed, cost_runs=cost_runs)}))

    @staticmethod
    def array_load_sites(text, kind, *, metadata=None):
        nodes = set(re.findall(r'^!(\d+) = !\{!"' + re.escape(kind) + r'"\}$',
                               text if metadata is None else metadata, re.MULTILINE))
        return sum(node in nodes for node in re.findall(
            r"^\s*%[^\n=]+ = load i(?:8|16|32|64),[^\n]*!lyra\.array_encode !(\d+)",
            text, re.MULTILINE))

    @staticmethod
    def array_counts(text):
        metadata = dict(re.findall(r"^!(\d+) = !\{(.*)\}$", text, re.MULTILINE))
        globals_ = re.findall(r"^@[^\n]*!lyra\.array_encode !(\d+)", text, re.MULTILINE)
        totals = {"globals": len(globals_), "encoded_bytes": 0, "scalar_loads": 0, "copies": 0,
                  "copy_chunks": Runner.array_load_sites(text, "copy")}
        for node in globals_:
            fields = re.fullmatch(r"i(?:32|64) 1, i(?:32|64) (\d+), i(?:32|64) (\d+), "
                                  r"i(?:32|64) (\d+), i(?:32|64) (\d+)", metadata.get(node, ""))
            require(fields is not None, "unsupported persistent array encoding metadata")
            for key, value in zip(("encoded_bytes", "scalar_loads", "copies"), fields.groups()[:3]):
                totals[key] += int(value)
        require(totals["scalar_loads"] == Runner.array_load_sites(text, "scalar"),
                "whole-global metadata does not match actual encoded scalar loads")
        return totals

    def array_cargo_coverage(self, ir_files, records):
        rows = [row for row in records if row["pass"] == "array-encode"]
        counts = [self.array_counts(path.read_text(encoding="utf-8")) for path in ir_files]
        totals = {key: sum(count[key] for count in counts)
                  for key in ("globals", "encoded_bytes", "scalar_loads", "copies", "copy_chunks")}
        require(bool(rows) and all(row["unit"] == "globals" for row in rows)
                and sum(row["transformed"] for row in rows) == totals["globals"] > 0
                and all(sum(row[key] for row in rows) == totals[key]
                        for key in ("encoded_bytes", "scalar_loads", "copies")),
                f"Cargo array coverage does not match retained whole globals and reads: {rows}, {totals}")
        return totals

    def array_coverage(self, ir, records, flags, *, mapped=False):
        text = ir.read_text(encoding="utf-8")
        enabled = "--array-encode" in (flags or [])
        counts = self.array_counts(text)
        rows = [row for row in records if row["pass"] == "array-encode"]
        expected = ({"globals": 1, "encoded_bytes": 32, "scalar_loads": 1, "copies": 0, "copy_chunks": 0}
                    if mapped else
                    {"globals": 8, "encoded_bytes": 232, "scalar_loads": 11, "copies": 4, "copy_chunks": 23})
        require(counts == (expected if enabled else dict.fromkeys(expected, 0)),
                f"unexpected whole-global/scalar/copy coverage: {counts}")
        if enabled:
            require(len(rows) == 1, f"expected exactly one array coverage record: {rows}")
            row = rows[0]
            require(row["schema_version"] == 1 and row.get("complete", True) and row["unit"] == "globals"
                    and row["transformed"] == counts["globals"]
                    and all(type(row[key]) is int and row[key] == counts[key]
                            for key in ("encoded_bytes", "scalar_loads", "copies"))
                    and type(row["instructions_added"]) is int and 0 < row["instructions_added"] <= 2048
                    and row["transformed"] <= row["eligible"] <= row["considered"]
                    and row["considered"] == row["transformed"] + row["skipped"]
                    and sum(row["skip_reasons"].values()) == row["skipped"],
                    f"invalid array coverage: {row}")
        else:
            require(not rows, "disabled array pass reported coverage")
        if mapped:
            require(self.array_load_sites(self.gep_function(text, "import_array_probe"), "scalar", metadata=text) == 1,
                    "mapped all15 did not encode the executed dynamic array lookup")
            return rows[0]
        for name in ARRAY_GLOBALS:
            definition = re.search(r"^@" + name + r" = ([^\n]*)", text, re.MULTILINE)
            require(definition is not None and " constant " in " " + definition[1]
                    and ("!lyra.array_encode" in definition[1]) == enabled,
                    f"{name}: original readonly array missing or wrongly annotated")
        for name in ARRAY_EXCLUDED:
            definition = re.search(r"^@" + name + r" = ([^\n]*)", text, re.MULTILINE)
            require(definition is not None and "!lyra.array_encode" not in definition[1],
                    f"{name}: rejected use graph was partially encoded")
        for name in ARRAY_READERS:
            body = self.gep_function(text, name)
            require(self.array_load_sites(body, "scalar", metadata=text) == int(enabled),
                    f"{name}: missing original scalar-load decoder")
        for name, chunks in ARRAY_COPIES.items():
            body = self.gep_function(text, name)
            require(self.array_load_sites(body, "copy", metadata=text) == (chunks if enabled else 0),
                    f"{name}: wrong full/subrange/tail copy expansion")
            require("memory(argmem: write)" in self.native_attributes(text, name)
                    and "writeonly" in self.native_attributes(text, name),
                    f"{name}: lost write-only destination contract")
            if enabled:
                require("@llvm.memcpy" not in body and "alloca " not in body
                        and not re.search(r"load\b[^\n]*%destination\b", body),
                        f"{name}: copy retained intrinsic, scratch storage or destination reads")
                require(len(re.findall(r"^\s*store i(?:8|16|32|64)\b", body, re.MULTILINE)) == chunks,
                        f"{name}: decoded bytes were not stored directly to the destination")
        require("memory(none)" in self.native_attributes(text, "array_none")
                and "memory(read)" in self.native_attributes(text, "array_timed"),
                "array encoding weakened original immutable-read memory contracts")
        if "--virtualize" in (flags or []):
            # Source readers are explicit witnesses. A generated string decryptor
            # may also qualify; do not pin its implementation-dependent eligibility.
            generated = [name for name in re.findall(
                r"^define internal void @(__lyra_dec_strings_\w+__)\(", text, re.MULTILINE)
                if '"lyra.vm"' in self.native_attributes(text, name)]
            self.vm_coverage(ir, records, ("array_vm_candidate", "array_unknown_read", *generated),
                             switches=0, cases=0)
        for flag, count in (("--control-flow-flatten", 1), ("--opaque-predicates", 1)):
            if flag in (flags or []):
                matching = [row for row in records if row["pass"] == flag[2:]]
                require(len(matching) == 1 and matching[0]["transformed"] >= count,
                        f"{flag}: missing executed array CFG/call witness: {matching}")
        if "--indirect-call" in (flags or []):
            matching = [row for row in records if row["pass"] == "indirect-call"]
            calls = re.findall(r"\bcall i32 %[^(\n]+\(", self.gep_function(text, "array_control_flow"))
            require(len(matching) == 1 and matching[0]["transformed"] >= 2 and len(calls) == 2,
                    "indirect-call must rewrite both executed CFG calls, independently of generated helpers")
        for mode in ("--mba", "--mba-advanced"):
            if mode in (flags or []):
                require(any(row["pass"] == mode[2:] and row["transformed"] > 0 for row in records),
                        f"{mode}: array composition did not transform any executed integer expression")
        if "--string-enc" in (flags or []):
            matching = [row for row in records if row["pass"] == "string-enc"]
            require(len(matching) == 1 and matching[0]["transformed"] == 1,
                    "string composition must encrypt the escaping string, not the eight encoded arrays")
        if "--indirect-global" in (flags or []):
            require(self.global_marked_sites(self.gep_function(text, "array_timed")) == 1,
                    "global indirection skipped the original encoded array")
        if "--gep-offset" in (flags or []):
            require(self.gep_marked_sites(self.gep_function(text, "array_cfg")) == 1,
                    "GEP composition skipped the original encoded constant-index read")
        return rows[0] if rows else None

    def array_inspect(self, directory, flags):
        enabled = "--array-encode" in (flags or [])
        text = (directory / "optimized.ll").read_text(encoding="utf-8")
        body = self.gep_function(text, "array_timed")
        if enabled:
            require('asm ""' in body and '"=r,0"' in body
                    and re.search(r"\bload i8,", body) and "asm sideeffect" not in body,
                    "O2 erased the actual timed dynamic scalar decoder or added side effects")
        self.run(directory, "native-disassembly", [self.llvm_bin / ("llvm-objdump" + EXE),
                 "-d", "--show-all-symbols", "--no-show-raw-insn", directory / "native.o"], timeout=30)
        disassembly = (directory / "native-disassembly.stdout.log").read_text(encoding="utf-8")
        # Mach-O can give the first instruction a section-local alias. Retain all
        # labels and skip only aliases at the same address as the named reader.
        match = re.search(r"^([0-9a-fA-F]+) <_?array_timed>:\n"
                          r"(?:\n*\1 <[^>]+>:\n)*(.*?)(?=^[0-9a-fA-F]+ <|\Z)",
                          disassembly, re.MULTILINE | re.DOTALL)
        require(match is not None, "actual timed array lookup is absent from native object")
        machine_body = match[2]
        require(not re.search(r"\b(?:callq?|bl|blr)\s", machine_body),
                "array scalar decoding acquired a native call frame")
        if enabled and not any(flag in (flags or []) for flag in ("--mba", "--mba-advanced")):
            require(re.search(r"\b(?:xor[a-z]*|eor)\s", machine_body),
                    "actual timed native scalar decoder lost its XOR")
        native = (directory / "native.o").read_bytes()
        require(all(payload not in native for payload in ARRAY_PAYLOADS) if enabled else ARRAY_PAYLOADS[0] in native,
                "encoded native data retains plaintext, or the baseline dynamic lookup payload was lost")
        sizes, _ = self.run(directory, "native-sections", [self.llvm_bin / ("llvm-size" + EXE),
                            "--format=sysv", "--radix=10", directory / "native.o"], timeout=30, capture=True)
        sections = {}
        for line in sizes.decode().splitlines():
            fields = line.split()
            if len(fields) == 3 and fields[1].isdigit() and fields[2].isdigit():
                sections[fields[0]] = int(fields[1])
        code = {name: size for name, size in sections.items() if name.lstrip("._").startswith("text")}
        data = {name: size for name, size in sections.items()
                if name.lstrip("._").startswith(("data", "rodata", "rdata", "const", "bss", "thread",
                                                "tls", "tdata", "tbss", "mod_init", "mod_term",
                                                "init_array", "fini_array", "CRT", "literal", "cstring"))}
        require(bool(code) and bool(data), "array native code/data size classification found no sections")
        return {"object_section_bytes": sections, "code_bytes": sum(code.values()),
                "data_bytes": sum(data.values()), "code_sections": code, "data_sections": data,
                "object_file_bytes": len(native), "encoded_source_bytes": 232 if enabled else 0,
                "timed_function": "array_timed", "timed_scalar_transformed": enabled,
                "disassembly": "native-disassembly.stdout.log"}

    def array_probe(self, directory, prepared, flags, seed, *, cost_runs=0):
        original = directory / "original.ll"
        shutil.copy2(prepared["original"], original)
        ir, records = original, []
        if flags is not None:
            ir, records = self.native_transform(directory, original, flags, seed)
            require(len(records) == len(coverage_passes(flags)) and {row["pass"] for row in records}
                    == coverage_passes(flags), "missing or unexpected array profile coverage")
        coverage = self.array_coverage(ir, records, flags)
        if flags == ["--array-encode"]:
            before, after = original.read_text(encoding="utf-8"), ir.read_text(encoding="utf-8")
            require(set(re.findall(r"^@([^ =]+) =", before, re.MULTILINE))
                    == set(re.findall(r"^@([^ =]+) =", after, re.MULTILINE))
                    and set(re.findall(r"^define\b[^\n]*@([^(]+)\(", before, re.MULTILINE))
                    == set(re.findall(r"^define\b[^\n]*@([^(]+)\(", after, re.MULTILINE)),
                    "array encoding introduced a cache global or helper/initializer function")
            added = len(re.findall(r"^  [^ ;\n]", after, re.MULTILINE)) - len(
                re.findall(r"^  [^ ;\n]", before, re.MULTILINE))
            require(added == coverage["instructions_added"] == 148,
                    "array instruction accounting must match eleven scalar reads and twenty-three copy chunks")
            for name in ARRAY_EXCLUDED:
                definitions = [re.search(r"^@" + name + r" = ([^\n]*)", text, re.MULTILINE)[1]
                               for text in (before, after)]
                require(definitions[0] == definitions[1], f"{name}: unsupported whole array changed")
            for name, opcode in (("array_volatile_read", "load volatile i32"),
                                 ("array_atomic_read", "load atomic i32")):
                body = self.gep_function(after, name)
                require(opcode in body and "align 4" in body,
                        f"{name}: rejected ordinary effects or alignment changed")
            require("seq_cst" in self.gep_function(after, "array_atomic_read")
                    and "!range" in self.gep_function(after, "array_range_read"),
                    "atomic ordering or rejected value-dependent metadata was lost")
            for name in ARRAY_READERS:
                old, new = (self.gep_function(text, name) for text in (before, after))
                require(len(re.findall(r"^  [^ ;\n]", new, re.MULTILINE))
                        - len(re.findall(r"^  [^ ;\n]", old, re.MULTILINE)) == 2,
                        f"{name}: scalar decoder did not add exactly two instructions")
            repeated = directory / "repeated"
            repeated.mkdir()
            repeated_ir, repeated_rows = self.native_transform(repeated, ir, flags, seed)
            row = next(row for row in repeated_rows if row["pass"] == "array-encode")
            repeated_text = repeated_ir.read_text(encoding="utf-8")
            require(row["transformed"] == row["scalar_loads"] == row["copies"] == row["encoded_bytes"] == 0
                    and self.array_counts(repeated_text) == self.array_counts(after),
                    "annotated output was encoded twice or persistent coverage was lost")
            for name in ARRAY_GLOBALS:
                definitions = [re.search(r"^@" + name + r" = ([^\n]*)", text, re.MULTILINE)[1]
                               for text in (after, repeated_text)]
                require(re.sub(r", !lyra\.array_encode !\d+", "", definitions[0])
                        == re.sub(r", !lyra\.array_encode !\d+", "", definitions[1]),
                        f"{name}: repeat encoding changed ciphertext or readonly storage")
        artifact = self.native_build(directory, ir, optimize=True, support_objects=[prepared["driver"]],
                                     toolchain=prepared["toolchain"])
        stdout, stderr = self.run(directory, "native-oracle", [artifact], cwd=directory, timeout=30, capture=True)
        require(stdout.replace(b"\r\n", b"\n") == b"Array encoding ok\n" and not stderr,
                f"unexpected array oracle output: stdout={stdout!r}, stderr={stderr!r}")
        size = self.array_inspect(directory, flags)
        samples = []
        for repeat in range(cost_runs):
            stdout, stderr = self.run(directory, f"array-timed-cost-{repeat}", [artifact, "cost"],
                                      cwd=directory, timeout=5, capture=True)
            sample = json.loads(stdout)
            require(not stderr and sample["calls"] == 1000000 and sample["checksum"] == 85671875
                    and type(sample["ticks"]) is int and sample["ticks"] >= 0
                    and type(sample["clocks_per_second"]) is int and sample["clocks_per_second"] > 0,
                    "invalid actual array_timed cost oracle")
            samples.append(sample)
        seconds = [sample["ticks"] / sample["clocks_per_second"] for sample in samples]
        return {"coverage": records, "array_coverage": coverage, "size": size,
                "runtime": {"samples": samples, "calls_per_sample": 1000000,
                            "median_seconds": statistics.median(seconds) if seconds else None,
                            "includes": "clock() CPU time for array_timed dynamic lookup calls and checksum loop; excludes startup"},
                "artifact": str(artifact.relative_to(self.output)), "file_bytes": artifact.stat().st_size}

    def array_encoding(self, *, seeds=(0, 1, 42), profiles=None, cost_runs=0):
        selected = ARRAY_PROFILES if profiles is None else profiles
        state, measurements = {}, {}
        self.report["array_probe"] = {"profiles": selected, "seeds": list(seeds),
                                      "measurements": measurements, "native_target": self.target}
        if not self.case("array-native/setup", lambda directory: state.update(
                self.gep_prepare(directory, "array_encoding"))):
            return
        if os.name != "nt":
            state["toolchain"] = [*state["toolchain"], "-pthread"]
        for profile, flags in selected.items():
            for seed in seeds:
                self.case(f"array-native/{profile}/seed-{seed}", lambda directory: measurements.update(
                    {f"{profile}/seed-{seed}": self.array_probe(directory, state, flags, seed, cost_runs=cost_runs)}))

    def import_toolchain(self, directory):
        if self.clang_toolchain is not None:
            return list(self.clang_toolchain.flags)
        flags = [f"--target={self.target}"]
        if sys.platform == "darwin":
            sdk, _ = self.run(directory, "native-sdk", ["xcrun", "--show-sdk-path"], capture=True)
            flags += ["-isysroot", sdk.decode().strip()]
        return flags

    def import_shared_name(self, stem):
        return stem + ".dll" if os.name == "nt" else "lib" + stem + (
            ".dylib" if sys.platform == "darwin" else ".so")

    def import_link(self, directory, label, inputs, artifact, toolchain, *, shared=False, provider=None, extra=()):
        flags = list(toolchain)
        if shared:
            flags += ["-dynamiclib" if sys.platform == "darwin" else "-shared"]
            if sys.platform == "darwin":
                flags += ["-Wl,-install_name,@rpath/" + artifact.name]
            elif os.name == "nt":
                flags += ["-Wl,/IMPLIB:" + str(artifact.with_suffix(".lib"))]
            else:
                flags += ["-Wl,-soname," + artifact.name]
        if os.name != "nt":
            flags += ["-pthread", "-Wl,-rpath," + ("@loader_path" if sys.platform == "darwin" else "$ORIGIN")]
        libraries = ([str(provider.with_suffix(".lib"))] if os.name == "nt" else [str(provider)]) if provider else []
        if os.name != "nt" and sys.platform != "darwin":
            libraries += ["-ldl"]
        self.run(directory, label, [self.llvm_bin / ("clang++" + EXE), *flags,
                                   *inputs, *libraries, *extra, "-o", artifact])

    def import_prepare(self, directory, *, gep=False, indirect_global=False, array_encode=False):
        toolchain = self.import_toolchain(directory)
        clang = self.llvm_bin / ("clang++" + EXE)
        common = [*toolchain, "-O1", *(["-fPIC"] if os.name != "nt" else []),
                  "-fexceptions", "-fcxx-exceptions", "-std=c++17",
                  *(["-DLYRA_GEP_OFFSET_PROBE"] if gep else []),
                  *(["-DLYRA_INDIRECT_GLOBAL_PROBE"] if indirect_global else []),
                  *(["-DLYRA_ARRAY_ENCODING_PROBE"] if array_encode else [])]
        provider = directory / self.import_shared_name("lyra_import_provider")
        self.import_link(directory, "provider", [ROOT / "tests/import_provider.cpp"], provider,
                         common, shared=True)
        original = directory / "original.ll"
        self.run(directory, "consumer-ir", [clang, *common, "-S", "-emit-llvm",
                 ROOT / "tests/import_consumer.cpp", "-o", original])
        # These TUs never reference the selected provider names.
        driver = directory / "driver.o"
        self.run(directory, "driver-object", [clang, *common, "-c",
                 ROOT / "tests/import_driver.cpp", "-o", driver])
        loader = directory / ("unload-oracle" + EXE)
        self.import_link(directory, "unload-driver", [ROOT / "tests/import_driver.cpp"], loader,
                         common, extra=["-DLYRA_DYNAMIC_DRIVER"])
        return {"directory": directory, "toolchain": toolchain, "common": common,
                "provider": provider, "original": original, "driver": driver, "loader": loader}

    def import_transform(self, directory, original, flags, seed, transformed, calls, *, exclusions=False):
        output = directory / "transformed.ll"
        previous = {key: self.env.get(key) for key in ("LYRA_SEED", "LYRA_COVERAGE")}
        self.env.update(LYRA_SEED=str(seed), LYRA_COVERAGE="1")
        try:
            stdout, _ = self.run(directory, "lyra", [self.lyra, "__obfuscate-ir",
                                  original, output, *flags], capture=True)
        finally:
            for key, value in previous.items():
                if value is None:
                    self.env.pop(key)
                else:
                    self.env[key] = value
        rows = [json.loads(line.removeprefix("LYRA_COVERAGE "))
                for line in stdout.decode().splitlines() if line.startswith("LYRA_COVERAGE ")]
        if "--gep-offset" in flags:
            self.gep_coverage(output, rows, flags, mapped=True)
        if "--indirect-global" in flags:
            self.global_coverage(output, rows, flags, mapped=True)
            attrs = self.native_attributes(original.read_text(encoding="utf-8"), "import_global_identity")
            require("nonnull" in attrs and "memory(none)" in attrs,
                    "clang did not infer the mapped pointer getter's nonnull/memory(none) contract")
        if "--array-encode" in flags:
            self.array_coverage(output, rows, flags, mapped=True)
        rows = [row for row in rows if row["pass"] == "import-obfuscate"]
        require(len(rows) == 1, "expected exactly one import coverage record")
        row = rows[0]
        count = len(IMPORT_EXCLUSIONS) if exclusions else len(IMPORT_TARGETS)
        require(row["unit"] == "configured_imports" and row["considered"] == count
                and row["transformed"] == transformed and row["skipped"] == count - transformed
                and row["calls_rewritten"] == calls, f"unexpected import coverage: {row}")
        if exclusions:
            require(row["skip_reasons"].get("startup_dependency", 0) == 1,
                    "startup call and ordinary caller of the same import must both remain untouched")
            require(row["skip_reasons"].get("effect_contract", 0) == 2,
                    "ordinary pure/readonly callers must be excluded")
        self.run(directory, "opt-o2", [self.llvm_bin / ("opt" + EXE),
                 "--non-global-value-max-name-size=-1", "-passes=default<O2>,verify",
                 "-S", output, "-o", directory / "optimized.ll"])
        if "--indirect-global" in flags:
            self.global_retention((directory / "optimized.ll").read_text(encoding="utf-8"),
                                  ("import_global_identity",))
        if "--array-encode" in flags:
            body = self.gep_function((directory / "optimized.ll").read_text(encoding="utf-8"), "import_array_probe")
            require('asm ""' in body and '"=r,0"' in body and re.search(r"\bload i32,", body),
                    "optimized all15 lost the executed mapped array decoder")
        return directory / "optimized.ll"

    def import_inspect(self, directory, label, artifact, *, hidden=True, targets=IMPORT_TARGETS):
        if os.name == "nt":
            command = [self.llvm_bin / ("llvm-readobj" + EXE), "--coff-imports", artifact]
        elif sys.platform == "darwin":
            command = [self.llvm_bin / ("llvm-objdump" + EXE), "--macho", "--bind",
                       "--lazy-bind", "--dylibs-used", artifact]
        else:
            command = [self.llvm_bin / ("llvm-readobj" + EXE), "--dyn-symbols", "--needed-libs", artifact]
        self.run(directory, label, command)
        metadata = (directory / (label + ".stdout.log")).read_bytes()
        if sys.platform == "darwin":
            # Modern Apple linkers can use chained fixups instead of bind opcodes;
            # undefined Mach-O symbols still enumerate the imported names.
            self.run(directory, label + "-undefined", [self.llvm_bin / ("llvm-nm" + EXE),
                     "--undefined-only", "--just-symbol-name", artifact])
            metadata += (directory / (label + "-undefined.stdout.log")).read_bytes()
        binary = artifact.read_bytes()
        for name in targets:
            require((name.encode() not in metadata) == hidden, f"{name}: wrong dynamic import visibility")
            require((name.encode() not in binary) == hidden, f"{name}: wrong full-byte visibility after O2")
        require(b"lyra_provider_anchor" in metadata and b"lyra_import_provider" in metadata,
                "anchor import and provider dependency must remain visible")
        if hidden:
            runtime = ("GetLastError", "SetLastError", "GetModuleHandleExW", "GetProcAddress", "ExitProcess") if os.name == "nt" else (
                "dladdr", "dlopen", "dlsym", "dlclose", "_exit", "__error" if sys.platform == "darwin" else "__errno_location")
            require(all(name.encode() in metadata for name in runtime), "resolver runtime imports disappeared")

    def import_probe(self, directory, prepared, flags, seed, *, cost_runs=0):
        provider = directory / prepared["provider"].name
        shutil.copy2(prepared["provider"], provider)
        if os.name == "nt":
            shutil.copy2(prepared["provider"].with_suffix(".lib"), provider.with_suffix(".lib"))
        if flags:
            ir = self.import_transform(directory, prepared["original"], flags, seed, 4, 4)
        else:
            ir = directory / "optimized.ll"
            self.run(directory, "baseline-o2", [self.llvm_bin / ("opt" + EXE),
                     "-passes=default<O2>,verify", "-S", prepared["original"], "-o", ir])
        obj = directory / "consumer.o"
        self.run(directory, "llc", [self.llvm_bin / ("llc" + EXE),
                 "--non-global-value-max-name-size=-1", "-relocation-model=pic", "-filetype=obj", ir, "-o", obj])
        artifact = directory / ("import-oracle" + EXE)
        self.import_link(directory, "link-executable", [obj, prepared["driver"]], artifact,
                         prepared["toolchain"], provider=provider)
        shared = directory / self.import_shared_name("lyra_import_consumer")
        self.import_link(directory, "link-consumer", [obj], shared, prepared["toolchain"],
                         shared=True, provider=provider)
        self.import_inspect(directory, "executable-imports", artifact, hidden=bool(flags))
        self.import_inspect(directory, "shared-imports", shared, hidden=bool(flags))
        self.run(directory, "abi-errors-threads-exceptions", [artifact], cwd=directory, timeout=30)
        self.run(directory, "provider-unload", [prepared["loader"], shared], cwd=directory, timeout=30)
        samples = []
        for repeat in range(cost_runs):
            stdout, _ = self.run(directory, f"per-call-cost-{repeat}", [artifact, "cost"],
                                 cwd=directory, timeout=30, capture=True)
            sample = json.loads(stdout)
            require(sample["calls"] == 2000 and sample["checksum"] == 6011000
                    and sample["nanoseconds"] > 0 and sample["cold_nanoseconds"] >= 0,
                    "invalid cold/cached import cost oracle")
            samples.append(sample)
        return {"file_bytes": artifact.stat().st_size, "samples": samples,
                "calls_per_sample": 2000, "includes": "cold_nanoseconds: first binding; nanoseconds: cached lookup, provider call and loop",
                "artifact": str(artifact.relative_to(self.output))}

    def import_failures(self, directory, prepared):
        ir = self.import_transform(directory, prepared["original"], import_flags(), 0, 4, 4)
        obj = directory / "consumer.o"
        self.run(directory, "llc", [self.llvm_bin / ("llc" + EXE), "-relocation-model=pic",
                 "-filetype=obj", ir, "-o", obj])
        for variant in ("missing", "wrong-provider"):
            sub = directory / variant
            sub.mkdir()
            provider = sub / prepared["provider"].name
            extra = ["-DLYRA_OMIT_SCALAR"]
            if variant == "wrong-provider":
                decoy = sub / self.import_shared_name("lyra_import_decoy")
                self.import_link(sub, "decoy", [ROOT / "tests/import_decoy.cpp"], decoy,
                                 prepared["common"], shared=True)
                extra += ["-DLYRA_WRONG_PROVIDER"]
                if os.name == "nt":
                    definition = sub / "forwarder.def"
                    definition.write_text("EXPORTS\nlyra_secret_scalar_7C9A=lyra_import_decoy.lyra_secret_scalar_7C9A\n")
                    extra += [str(decoy.with_suffix(".lib")), "-Wl,/DEF:" + str(definition)]
                elif sys.platform == "darwin":
                    extra += ["-Wl,-reexport_library," + str(decoy)]
                else:
                    extra += [str(decoy)]
            self.import_link(sub, "provider", [ROOT / "tests/import_provider.cpp"], provider,
                             prepared["common"], shared=True, extra=extra)
            artifact = sub / ("failure-oracle" + EXE)
            self.import_link(sub, "link", [obj, prepared["driver"]], artifact,
                             prepared["toolchain"], provider=provider)
            self.import_inspect(sub, "imports", artifact)
            self.run(sub, "exit-127", [artifact], cwd=sub, timeout=30, expected_codes=(127,))

    def import_exclusions(self, directory, prepared):
        original = directory / "original.ll"
        self.run(directory, "exclusion-ir", [self.llvm_bin / ("clang" + EXE),
                 *prepared["toolchain"], "-O1", *(["-fPIC"] if os.name != "nt" else []), "-S", "-emit-llvm",
                 ROOT / "tests/import_exclusions.c", "-o", original])
        ir = self.import_transform(directory, original, import_flags(IMPORT_EXCLUSIONS), 0, 0, 0,
                                   exclusions=True)
        text = ir.read_text(encoding="utf-8")
        require(all("@" + name in text for name in IMPORT_EXCLUSIONS),
                "an excluded import was removed")
        artifact = directory / ("exclusion-oracle" + EXE)
        provider = directory / prepared["provider"].name
        shutil.copy2(prepared["provider"], provider)
        if os.name == "nt":
            shutil.copy2(prepared["provider"].with_suffix(".lib"), provider.with_suffix(".lib"))
        self.import_link(directory, "link", [ir], artifact, prepared["toolchain"], provider=provider)
        self.run(directory, "startup-and-effects", [artifact], cwd=directory, timeout=30)
        invalid = [[], ["bad-name=lyra_provider_anchor"],
                   ["lyra_secret_scalar_7C9A=lyra_secret_scalar_7C9A"],
                   ["lyra_secret_scalar_7C9A=lyra_provider_anchor"] * 2,
                   ["lyra_secret_scalar_7C9A=lyra_provider_anchor", "lyra_provider_anchor=other"]]
        for index, maps in enumerate(invalid):
            output = directory / f"invalid-{index}.ll"
            output.write_text("untouched configuration sentinel\n")
            args = [arg for mapping in maps for arg in ("--import-map", mapping)]
            self.run(directory, f"invalid-{index}", [self.lyra, "__obfuscate-ir", original,
                     output, "--import-obfuscate", *args], expected_codes=(1, 2))
            require(output.read_text() == "untouched configuration sentinel\n",
                    "invalid mapping configuration mutated output")

    def import_cargo(self, directory, prepared):
        project = directory / "project with spaces"
        shutil.copytree(ROOT / "tests" / "test_import_project", project, ignore=shutil.ignore_patterns("target", ".git"))
        provider_dir = prepared["directory"]
        loader_var = "PATH" if os.name == "nt" else "DYLD_LIBRARY_PATH" if sys.platform == "darwin" else "LD_LIBRARY_PATH"
        previous = {key: self.env.get(key) for key in ("IMPORT_PROVIDER_DIR", loader_var, "LYRA_COVERAGE")}
        self.env.update(IMPORT_PROVIDER_DIR=str(provider_dir), LYRA_COVERAGE="1")
        self.env[loader_var] = str(provider_dir) + os.pathsep + self.env.get(loader_var, "")
        artifact = directory / ("import-app" + EXE)
        try:
            self.run(directory, "lyra", [self.lyra, "--project", project, "--output", artifact,
                     "--target", self.target, "--bin", "import-app", "--obfuscate-crate", "import-library",
                     "--seed", "42", "--keep-temps", *import_flags(IMPORT_TARGETS[:1])], cwd=project)
            stdout, stderr = self.run(directory, "runtime", [artifact], cwd=directory, timeout=30, capture=True)
            require(stdout.replace(b"\r\n", b"\n") == b"import rlib and host isolation: 40\n" and not stderr,
                    "selected rlib or host build dependency returned the wrong value")
            self.import_inspect(directory, "target-imports", artifact, targets=IMPORT_TARGETS[:1])
            records = [json.loads(line.removeprefix("LYRA_COVERAGE ")) for line in
                       (directory / "lyra.stdout.log").read_text(encoding="utf-8").splitlines() if line.startswith("LYRA_COVERAGE ")]
            rows = [row for row in records if row["pass"] == "import-obfuscate"]
            require(len(rows) == 1 and rows[0]["considered"] == 1 and rows[0]["transformed"] == 1
                    and rows[0]["calls_rewritten"] == 1, "only the selected target rlib must be transformed")
            host_build = project / "target" / "release" / "build"
            host_scripts = [
                path for path in host_build.rglob("build*" + EXE)
                if path.name in ("build-script-build" + EXE, "build_script_build" + EXE)
                and any(part == "import-app" or part.startswith("import-app-")
                        for part in path.relative_to(host_build).parts[:-1])
            ]
            require(bool(host_scripts), "host build-script executable was not retained")
            for index, script in enumerate(host_scripts):
                self.import_inspect(directory, f"host-imports-{index}", script, hidden=False, targets=IMPORT_TARGETS[:1])
            for scope, root, hidden in (
                    ("target", project / "target" / self.target / "release", True),
                    ("host", project / "target" / "release", False)):
                archives = list(root.rglob("libimport_library-*.rlib"))
                require(bool(archives), f"{scope} import-library rlib was not retained")
                for index, archive in enumerate(archives):
                    label = f"{scope}-rlib-{index}"
                    self.run(directory, label, [self.llvm_bin / ("llvm-nm" + EXE),
                             "--undefined-only", "--just-symbol-name", archive])
                    symbols = (directory / (label + ".stdout.log")).read_bytes()
                    require((IMPORT_TARGETS[0].encode() not in symbols) == hidden
                            and b"lyra_provider_anchor" in symbols,
                            f"{scope} rlib replacement/isolation has incorrect provider references")
        finally:
            for key, value in previous.items():
                if value is None:
                    self.env.pop(key)
                else:
                    self.env[key] = value

    def import_obfuscation(self, *, profiles=None, seeds=(0, 1, 42), cost_runs=0, cargo=True):
        state = {}
        if not self.case("import-native/setup", lambda directory: state.update(self.import_prepare(directory))):
            return
        selected = {**IMPORT_PROFILES, **IMPORT_GEP_PROFILES, **IMPORT_GLOBAL_PROFILES,
                    **IMPORT_ARRAY_PROFILES} if profiles is None else profiles
        gep_state = {}
        if any("--gep-offset" in flags and "--indirect-global" not in flags for flags in selected.values()):
            if not self.case("import-native/gep-setup",
                             lambda directory: gep_state.update(self.import_prepare(directory, gep=True))):
                return
        global_state = {}
        if any("--indirect-global" in flags and "--array-encode" not in flags for flags in selected.values()):
            if not self.case("import-native/global-setup", lambda directory: global_state.update(
                    self.import_prepare(directory, gep=True, indirect_global=True))):
                return
        array_state = {}
        if any("--array-encode" in flags for flags in selected.values()):
            if not self.case("import-native/array-setup", lambda directory: array_state.update(
                    self.import_prepare(directory, gep=True, indirect_global=True, array_encode=True))):
                return
        measurements = {}
        self.case("import-native/baseline", lambda directory: measurements.update(
            baseline=self.import_probe(directory, state, [], 0, cost_runs=cost_runs)))
        if global_state:
            self.case("import-native/global-baseline", lambda directory: measurements.update(
                global_baseline=self.import_probe(directory, global_state, [], 0, cost_runs=cost_runs)))
        if array_state:
            self.case("import-native/array-baseline", lambda directory: measurements.update(
                array_baseline=self.import_probe(directory, array_state, [], 0, cost_runs=cost_runs)))
        for profile, flags in selected.items():
            for seed in seeds:
                self.case(f"import-native/{profile}/seed-{seed}", lambda directory: measurements.update(
                    {f"{profile}/seed-{seed}": self.import_probe(
                        directory, array_state if "--array-encode" in flags else
                        global_state if "--indirect-global" in flags else
                        gep_state if "--gep-offset" in flags else state,
                        flags, seed, cost_runs=cost_runs)}))
        self.case("import-native/failures", lambda directory: self.import_failures(directory, state))
        self.case("import-native/exclusions", lambda directory: self.import_exclusions(directory, state))
        if cargo:
            self.case("import-native/cargo-rlib", lambda directory: self.import_cargo(directory, state))
        self.report["import_probe"] = {"profiles": selected, "measurements": measurements,
                                      "native_target": self.target}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=("smoke", "full", "clang", "dylib", "staticlib", "policy", "pch", "modules", "lto", "switches", "flatten-switches",
                                           "vm-switches", "vm-superinstructions", "vm-bit-intrinsics", "vm-scalar-intrinsics", "vm-handler-diversify", "vm-handler-nonlinear", "vm-keyed-bytecode", "nonlinear-mba", "function-merge", "arg-encode", "outline-regions", "block-duplicate", "opaque-coupled", "gep-offset", "gep-dynamic", "indirect-global", "indirect-global-extended", "array-encoding", "wide-strings", "string-lazy", "string-stack", "flatten-keyed", "shuffle-layout", "constant-blind-fp", "constant-blind-icmp",
                                           "imports", "rich-header", "pe-section-names", "pe-section-sizes", "pe-cli", "presets-cmake", "opaque-symbols", "mba-dataflow"),
                        default="smoke")
    parser.add_argument("--llvm-bin", type=Path)
    parser.add_argument("--lyra", type=Path, default=ROOT / "target/debug" / ("lyra" + EXE))
    parser.add_argument("--output", type=Path, required=True, help="new absolute diagnostic directory")
    parser.add_argument("--jobs", type=int, default=1,
                        help="parallel worker count for independent suites/cases (default: 1)")
    parser.add_argument("--prune-passed-intermediates", action="store_true",
                        help="remove compiled binary/object intermediates from passing cases after saving reports")
    parser.add_argument("--lto-export-dynamic", action="store_true",
                        help="explicitly qualify Mach-O LTO executable links with -export_dynamic")
    clang_toolchain.add_arguments(parser)
    parser.add_argument("--switch-cost-runs", type=int, default=0,
                        help="optional 0..9 million-call switch_max samples per switch profile (default: 0)")
    parser.add_argument("--gep-cost-runs", type=int, default=0,
                        help="optional 0..9 million-call gep_timed samples per GEP profile (default: 0)")
    parser.add_argument("--indirect-global-cost-runs", type=int, default=0,
                        help="optional 0..9 million-call global_timed samples per global profile (default: 0)")
    parser.add_argument("--array-cost-runs", type=int, default=0,
                        help="optional 0..9 million-call array_timed samples per array profile (default: 0)")
    parser.add_argument("--vm-bit-intrinsics-cost-runs", type=int, default=0,
                        help="optional 0..9 bounded 2000-call native bit-intrinsic samples per profile (default: 0)")
    parser.add_argument("--vm-handler-diversify-cost-runs", type=int, default=0,
                        help="optional 0..9 bounded 2000-call native handler-diversification samples per profile (default: 0)")
    parser.add_argument("--vm-scalar-intrinsics-cost-runs", type=int, default=0,
                        help="optional 0..9 bounded 2000-call native funnel/minmax/abs samples per profile (default: 0)")
    parser.add_argument("--nonlinear-mba-cost-runs", type=int, default=0,
                        help="optional 0..9 bounded 100000-call native nonlinear-MBA samples per profile (default: 0)")
    parser.add_argument("--function-merge-cost-runs", type=int, default=0,
                        help="optional 0..9 bounded 50000-call native function-merge samples per profile (default: 0)")
    parser.add_argument("--outline-regions-cost-runs", type=int, default=0,
                        help="optional 0..9 bounded 50000-call native outline-regions samples per profile (default: 0)")
    parser.add_argument("--block-duplicate-cost-runs", type=int, default=0,
                        help="optional 0..9 bounded 50000-call native block-duplicate samples per profile (default: 0)")
    parser.add_argument("--gep-dynamic-cost-runs", type=int, default=0,
                        help="optional 0..9 bounded 50000-call native gep-dynamic samples per profile (default: 0)")
    parser.add_argument("--string-lazy-cost-runs", type=int, default=0,
                        help="optional 0..9 bounded 50000-call native string-lazy samples per profile (default: 0)")
    parser.add_argument("--flatten-keyed-cost-runs", type=int, default=0,
                        help="optional 0..9 bounded 50000-call native flatten-keyed samples per profile (default: 0)")
    parser.add_argument("--indirect-global-extended-cost-runs", type=int, default=0,
                        help="optional 0..9 bounded 50000-call native indirect-global-extended samples per profile (default: 0)")
    parser.add_argument("--shuffle-layout-cost-runs", type=int, default=0,
                        help="optional 0..9 bounded 50000-call native shuffle-layout samples per profile (default: 0)")
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    toolchain = clang_toolchain.configuration(parser, args, args.suite)
    if args.lto_export_dynamic and args.suite != "lto":
        parser.error("--lto-export-dynamic requires --suite lto")
    if not 0 <= args.switch_cost_runs <= 9:
        parser.error("--switch-cost-runs must be between 0 and 9")
    if args.switch_cost_runs and args.suite not in ("switches", "smoke", "full"):
        parser.error("--switch-cost-runs requires --suite switches, smoke, or full")
    if not 0 <= args.gep_cost_runs <= 9:
        parser.error("--gep-cost-runs must be between 0 and 9")
    if args.gep_cost_runs and args.suite not in ("gep-offset", "smoke", "full"):
        parser.error("--gep-cost-runs requires --suite gep-offset, smoke, or full")
    if not 0 <= args.indirect_global_cost_runs <= 9:
        parser.error("--indirect-global-cost-runs must be between 0 and 9")
    if args.indirect_global_cost_runs and args.suite not in ("indirect-global", "smoke", "full"):
        parser.error("--indirect-global-cost-runs requires --suite indirect-global, smoke, or full")
    if not 0 <= args.array_cost_runs <= 9:
        parser.error("--array-cost-runs must be between 0 and 9")
    if args.array_cost_runs and args.suite not in ("array-encoding", "smoke", "full"):
        parser.error("--array-cost-runs requires --suite array-encoding, smoke, or full")
    if not 0 <= args.vm_bit_intrinsics_cost_runs <= 9:
        parser.error("--vm-bit-intrinsics-cost-runs must be between 0 and 9")
    if args.vm_bit_intrinsics_cost_runs and args.suite not in ("vm-bit-intrinsics", "smoke", "full"):
        parser.error("--vm-bit-intrinsics-cost-runs requires --suite vm-bit-intrinsics, smoke, or full")
    if not 0 <= args.vm_handler_diversify_cost_runs <= 9:
        parser.error("--vm-handler-diversify-cost-runs must be between 0 and 9")
    if args.vm_handler_diversify_cost_runs and args.suite not in ("vm-handler-diversify", "smoke", "full"):
        parser.error("--vm-handler-diversify-cost-runs requires --suite vm-handler-diversify, smoke, or full")
    if not 0 <= args.vm_scalar_intrinsics_cost_runs <= 9:
        parser.error("--vm-scalar-intrinsics-cost-runs must be between 0 and 9")
    if args.vm_scalar_intrinsics_cost_runs and args.suite not in ("vm-scalar-intrinsics", "smoke", "full"):
        parser.error("--vm-scalar-intrinsics-cost-runs requires --suite vm-scalar-intrinsics, smoke, or full")
    if not 0 <= args.nonlinear_mba_cost_runs <= 9:
        parser.error("--nonlinear-mba-cost-runs must be between 0 and 9")
    if args.nonlinear_mba_cost_runs and args.suite not in ("nonlinear-mba", "smoke", "full"):
        parser.error("--nonlinear-mba-cost-runs requires --suite nonlinear-mba, smoke, or full")
    if not 0 <= args.function_merge_cost_runs <= 9:
        parser.error("--function-merge-cost-runs must be between 0 and 9")
    if args.function_merge_cost_runs and args.suite not in ("function-merge", "smoke", "full"):
        parser.error("--function-merge-cost-runs requires --suite function-merge, smoke, or full")
    if not 0 <= args.outline_regions_cost_runs <= 9:
        parser.error("--outline-regions-cost-runs must be between 0 and 9")
    if args.outline_regions_cost_runs and args.suite not in ("outline-regions", "smoke", "full"):
        parser.error("--outline-regions-cost-runs requires --suite outline-regions, smoke, or full")
    if not 0 <= args.block_duplicate_cost_runs <= 9:
        parser.error("--block-duplicate-cost-runs must be between 0 and 9")
    if args.block_duplicate_cost_runs and args.suite not in ("block-duplicate", "smoke", "full"):
        parser.error("--block-duplicate-cost-runs requires --suite block-duplicate, smoke, or full")
    if not 0 <= args.gep_dynamic_cost_runs <= 9:
        parser.error("--gep-dynamic-cost-runs must be between 0 and 9")
    if args.gep_dynamic_cost_runs and args.suite not in ("gep-dynamic", "smoke", "full"):
        parser.error("--gep-dynamic-cost-runs requires --suite gep-dynamic, smoke, or full")
    if not 0 <= args.string_lazy_cost_runs <= 9:
        parser.error("--string-lazy-cost-runs must be between 0 and 9")
    if args.string_lazy_cost_runs and args.suite not in ("string-lazy", "smoke", "full"):
        parser.error("--string-lazy-cost-runs requires --suite string-lazy, smoke, or full")
    if not 0 <= args.flatten_keyed_cost_runs <= 9:
        parser.error("--flatten-keyed-cost-runs must be between 0 and 9")
    if args.flatten_keyed_cost_runs and args.suite not in ("flatten-keyed", "smoke", "full"):
        parser.error("--flatten-keyed-cost-runs requires --suite flatten-keyed, smoke, or full")
    if not 0 <= args.indirect_global_extended_cost_runs <= 9:
        parser.error("--indirect-global-extended-cost-runs must be between 0 and 9")
    if args.indirect_global_extended_cost_runs and args.suite not in ("indirect-global-extended", "smoke", "full"):
        parser.error("--indirect-global-extended-cost-runs requires --suite indirect-global-extended, smoke, or full")
    if not 0 <= args.shuffle_layout_cost_runs <= 9:
        parser.error("--shuffle-layout-cost-runs must be between 0 and 9")
    if args.shuffle_layout_cost_runs and args.suite not in ("shuffle-layout", "smoke", "full"):
        parser.error("--shuffle-layout-cost-runs requires --suite shuffle-layout, smoke, or full")
    if not args.output.is_absolute() or args.output.exists():
        parser.error("--output must be an absolute path that does not yet exist")
    args.output = args.output.resolve()
    if any(args.output.is_relative_to(ROOT / fixture) for fixture in ("tests",)):
        parser.error("--output must not be inside a sample source project")
    args.output.mkdir(parents=True)
    configured = args.llvm_bin or os.environ.get("LYRA_LLVM_BIN")
    if not configured and os.environ.get("LLVM_SYS_231_PREFIX"):
        configured = Path(os.environ["LLVM_SYS_231_PREFIX"]) / "bin"
    llvm_bin = Path(configured).resolve() if configured else args.output / "missing-llvm-bin"
    runner = Runner(
        args.output,
        llvm_bin,
        args.lyra.resolve(),
        clang_toolchain=toolchain,
        jobs=args.jobs,
        prune_passed=args.prune_passed_intermediates,
    )
    try:
        if args.suite == "wide-strings":
            from wide_string_smoke import run_suite
            run_suite(runner)
            return int(any(result["status"] == "failed" for result in runner.report["results"]))
        if args.suite == "clang":
            from clang_smoke import run_suite
            run_suite(runner)
            return int(any(result["status"] == "failed" for result in runner.report["results"]))
        if args.suite == "policy":
            from function_policy_smoke import run_suite
            run_suite(runner)
            return int(any(result["status"] == "failed" for result in runner.report["results"]))
        if args.suite == "dylib":
            from dylib_smoke import run_suite
            run_suite(runner)
            return int(any(result["status"] == "failed" for result in runner.report["results"]))
        if args.suite == "staticlib":
            if runner.case("preflight", runner.preflight):
                from staticlib_smoke import run_suite
                run_suite(runner, full=True)
            return int(any(result["status"] == "failed" for result in runner.report["results"]))
        if args.suite == "lto":
            from lto_smoke import run_suite
            run_suite(runner, full=True, export_dynamic=args.lto_export_dynamic)
            return int(any(result["status"] == "failed" for result in runner.report["results"]))
        if args.suite in ("rich-header", "pe-section-names", "pe-section-sizes", "pe-cli"):
            def pe_preflight(directory):
                require(runner.lyra.is_file(), f"missing native binary: {runner.lyra}; build cargo --bins first")
                if os.name == "nt":
                    runner.preflight(directory)
            if runner.case("preflight", pe_preflight):
                if args.suite == "rich-header":
                    runner.rich_header()
                elif args.suite == "pe-section-names":
                    runner.pe_section_names()
                elif args.suite == "pe-section-sizes":
                    runner.pe_section_sizes()
                else:
                    runner.pe_cli()
            return int(any(result["status"] == "failed" for result in runner.report["results"]))
        if runner.case("preflight", runner.preflight):
            if args.suite in ("smoke", "full"):
                is_full = args.suite == "full"
                from vm_bit_intrinsics_smoke import run_suite as run_bit_intrinsics_suite
                from vm_handler_diversify_smoke import run_suite as run_handler_diversify_suite
                from vm_handler_nonlinear_smoke import run_suite as run_vm_handler_nonlinear_suite
                from vm_keyed_bytecode_smoke import run_suite as run_vm_keyed_bytecode_suite
                from vm_scalar_intrinsics_smoke import run_suite as run_scalar_intrinsics_suite
                from nonlinear_mba_smoke import run_suite as run_nonlinear_mba_suite
                from function_merge_smoke import run_suite as run_function_merge_suite
                from arg_encode_smoke import run_suite as run_arg_encode_suite
                from outline_regions_smoke import run_suite as run_outline_regions_suite
                from block_duplicate_smoke import run_suite as run_block_duplicate_suite
                from opaque_coupled_smoke import run_suite as run_opaque_coupled_suite
                from gep_dynamic_smoke import run_suite as run_gep_dynamic_suite
                from string_lazy_smoke import run_suite as run_string_lazy_suite
                from string_stack_smoke import run_suite as run_string_stack_suite
                from flatten_keyed_smoke import run_suite as run_flatten_keyed_suite
                from indirect_global_extended_smoke import run_suite as run_indirect_global_extended_suite
                from shuffle_layout_smoke import run_suite as run_shuffle_layout_suite
                from constant_blind_fp_smoke import run_suite as run_constant_blind_fp_suite
                from constant_blind_icmp_smoke import run_suite as run_constant_blind_icmp_suite
                from presets_cmake_smoke import run_suite as run_presets_cmake_suite
                from opaque_symbols_smoke import run_suite as run_opaque_symbols_suite
                from clang_smoke import run_suite as run_clang_suite
                from dylib_smoke import run_suite as run_dylib_suite
                from staticlib_smoke import run_suite as run_staticlib_suite
                from function_policy_smoke import run_suite as run_policy_suite
                from wide_string_smoke import run_suite as run_wide_string_suite
                from pch_smoke import run_suite as run_pch_suite
                from pch_cmake_smoke import run_suite as run_pch_cmake_suite
                from module_smoke import run_suite as run_module_suite
                from module_cmake_smoke import run_suite as run_module_cmake_suite

                def run_fixture_task(r, fixture_name):
                    try:
                        if fixture_name == "test_workspace_project":
                            r.hyphenated_workspace()
                        else:
                            r.fixture(fixture_name, args.suite)
                    except Exception as error:
                        def infrastructure_failure(directory):
                            raise RuntimeError(f"fixture infrastructure failed: {error}") from error
                        r.case(f"{fixture_name}/infrastructure/seed-0", infrastructure_failure)

                # Tuple of (weight, callable(r)) in exact original report order;
                # heavier suites are scheduled first when --jobs > 1 to minimize
                # tail stragglers while merging results in exact original order.
                weighted_tasks = [
                    (90, lambda r: run_bit_intrinsics_suite(r, cost_runs=args.vm_bit_intrinsics_cost_runs)),
                    (50, lambda r: run_handler_diversify_suite(r, cost_runs=args.vm_handler_diversify_cost_runs)),
                    (20, lambda r: run_vm_handler_nonlinear_suite(r)),
                    (20, lambda r: run_vm_keyed_bytecode_suite(r)),
                    (45, lambda r: run_scalar_intrinsics_suite(r, cost_runs=args.vm_scalar_intrinsics_cost_runs)),
                    (25, lambda r: run_nonlinear_mba_suite(r, cost_runs=args.nonlinear_mba_cost_runs)),
                    (20, lambda r: run_function_merge_suite(r, cost_runs=args.function_merge_cost_runs)),
                    (15, lambda r: run_arg_encode_suite(r)),
                    (20, lambda r: run_outline_regions_suite(r, cost_runs=args.outline_regions_cost_runs)),
                    (20, lambda r: run_block_duplicate_suite(r, cost_runs=args.block_duplicate_cost_runs)),
                    (15, lambda r: run_opaque_coupled_suite(r)),
                    (20, lambda r: run_gep_dynamic_suite(r, cost_runs=args.gep_dynamic_cost_runs)),
                    (20, lambda r: run_string_lazy_suite(r, cost_runs=args.string_lazy_cost_runs)),
                    (15, lambda r: run_string_stack_suite(r)),
                    (30, lambda r: run_flatten_keyed_suite(r, cost_runs=args.flatten_keyed_cost_runs)),
                    (20, lambda r: run_indirect_global_extended_suite(r, cost_runs=args.indirect_global_extended_cost_runs)),
                    (20, lambda r: run_shuffle_layout_suite(r, cost_runs=args.shuffle_layout_cost_runs)),
                    (15, lambda r: run_constant_blind_fp_suite(r)),
                    (15, lambda r: run_constant_blind_icmp_suite(r)),
                    (25, lambda r: run_presets_cmake_suite(r)),
                    (15, lambda r: run_opaque_symbols_suite(r)),
                    (20, lambda r: r.mba_dataflow()),
                    (85, lambda r: run_clang_suite(r, full=is_full)),
                    (60, lambda r: run_dylib_suite(r, full=is_full)),
                    (30, lambda r: run_staticlib_suite(r, full=is_full)),
                    (35, lambda r: run_policy_suite(r)),
                    (50, lambda r: run_wide_string_suite(r)),
                    (25, lambda r: run_pch_suite(r)),
                    (30, lambda r: run_pch_cmake_suite(r)),
                    (80, lambda r: run_module_suite(r)),
                    (30, lambda r: run_module_cmake_suite(r)),
                    (40, lambda r: r.import_obfuscation()),
                    (20, lambda r: r.rich_header()),
                    (25, lambda r: r.pe_section_names()),
                    (25, lambda r: r.pe_section_sizes()),
                    (15, lambda r: r.pe_cli()),
                    (10, lambda r: r.ir_name_boundary()),
                    (15, lambda r: r.indirect_call_abi()),
                    (15, lambda r: r.advanced_mba()),
                    (15, lambda r: r.block_outlining()),
                    (15, lambda r: r.function_cloning()),
                    (15, lambda r: r.opaque_predicates()),
                    (25, lambda r: r.indirect_switches(cost_runs=args.switch_cost_runs)),
                    (20, lambda r: r.control_flow_flattening()),
                    (20, lambda r: r.control_flow_flattening_switches()),
                    (35, lambda r: r.virtualization()),
                    (50, lambda r: r.virtualization_switches()),
                    (30, lambda r: r.virtualization_unwind()),
                    (30, lambda r: r.virtualization_superinstructions()),
                    (20, lambda r: r.constant_blinding()),
                    (20, lambda r: r.gep_offsets(cost_runs=args.gep_cost_runs)),
                    (20, lambda r: r.indirect_globals(cost_runs=args.indirect_global_cost_runs)),
                    (25, lambda r: r.array_encoding(cost_runs=args.array_cost_runs)),
                    (60, lambda r: run_fixture_task(r, "test_project")),
                    (45, lambda r: run_fixture_task(r, "test_dll_project")),
                    (25, lambda r: run_fixture_task(r, "test_workspace_project")),
                ]
                runner.run_tasks(
                    [fn for _, fn in weighted_tasks],
                    priority=lambda idx: weighted_tasks[idx][0],
                )
                return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite in ("vm-bit-intrinsics", "smoke", "full"):
                from vm_bit_intrinsics_smoke import run_suite as run_bit_intrinsics_suite
                run_bit_intrinsics_suite(runner, cost_runs=args.vm_bit_intrinsics_cost_runs)
                if args.suite == "vm-bit-intrinsics":
                    return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite in ("vm-handler-diversify", "smoke", "full"):
                from vm_handler_diversify_smoke import run_suite as run_handler_diversify_suite
                run_handler_diversify_suite(runner, cost_runs=args.vm_handler_diversify_cost_runs)
                if args.suite == "vm-handler-diversify":
                    return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite in ("vm-handler-nonlinear", "smoke", "full"):
                from vm_handler_nonlinear_smoke import run_suite as run_vm_handler_nonlinear_suite
                run_vm_handler_nonlinear_suite(runner)
                if args.suite == "vm-handler-nonlinear":
                    return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite in ("vm-keyed-bytecode", "smoke", "full"):
                from vm_keyed_bytecode_smoke import run_suite as run_vm_keyed_bytecode_suite
                run_vm_keyed_bytecode_suite(runner)
                if args.suite == "vm-keyed-bytecode":
                    return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite in ("vm-scalar-intrinsics", "smoke", "full"):
                from vm_scalar_intrinsics_smoke import run_suite as run_scalar_intrinsics_suite
                run_scalar_intrinsics_suite(runner, cost_runs=args.vm_scalar_intrinsics_cost_runs)
                if args.suite == "vm-scalar-intrinsics":
                    return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite in ("nonlinear-mba", "smoke", "full"):
                from nonlinear_mba_smoke import run_suite as run_nonlinear_mba_suite
                run_nonlinear_mba_suite(runner, cost_runs=args.nonlinear_mba_cost_runs)
                if args.suite == "nonlinear-mba":
                    return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite in ("function-merge", "smoke", "full"):
                from function_merge_smoke import run_suite as run_function_merge_suite
                run_function_merge_suite(runner, cost_runs=args.function_merge_cost_runs)
                if args.suite == "function-merge":
                    return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite in ("arg-encode", "smoke", "full"):
                from arg_encode_smoke import run_suite as run_arg_encode_suite
                run_arg_encode_suite(runner)
                if args.suite == "arg-encode":
                    return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite in ("outline-regions", "smoke", "full"):
                from outline_regions_smoke import run_suite as run_outline_regions_suite
                run_outline_regions_suite(runner, cost_runs=args.outline_regions_cost_runs)
                if args.suite == "outline-regions":
                    return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite in ("block-duplicate", "smoke", "full"):
                from block_duplicate_smoke import run_suite as run_block_duplicate_suite
                run_block_duplicate_suite(runner, cost_runs=args.block_duplicate_cost_runs)
                if args.suite == "block-duplicate":
                    return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite in ("opaque-coupled", "smoke", "full"):
                from opaque_coupled_smoke import run_suite as run_opaque_coupled_suite
                run_opaque_coupled_suite(runner)
                if args.suite == "opaque-coupled":
                    return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite in ("gep-dynamic", "smoke", "full"):
                from gep_dynamic_smoke import run_suite as run_gep_dynamic_suite
                run_gep_dynamic_suite(runner, cost_runs=args.gep_dynamic_cost_runs)
                if args.suite == "gep-dynamic":
                    return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite in ("string-lazy", "smoke", "full"):
                from string_lazy_smoke import run_suite as run_string_lazy_suite
                run_string_lazy_suite(runner, cost_runs=args.string_lazy_cost_runs)
                if args.suite == "string-lazy":
                    return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite in ("string-stack", "smoke", "full"):
                from string_stack_smoke import run_suite as run_string_stack_suite
                run_string_stack_suite(runner)
                if args.suite == "string-stack":
                    return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite in ("flatten-keyed", "smoke", "full"):
                from flatten_keyed_smoke import run_suite as run_flatten_keyed_suite
                run_flatten_keyed_suite(runner, cost_runs=args.flatten_keyed_cost_runs)
                if args.suite == "flatten-keyed":
                    return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite in ("indirect-global-extended", "smoke", "full"):
                from indirect_global_extended_smoke import run_suite as run_indirect_global_extended_suite
                run_indirect_global_extended_suite(runner, cost_runs=args.indirect_global_extended_cost_runs)
                if args.suite == "indirect-global-extended":
                    return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite in ("shuffle-layout", "smoke", "full"):
                from shuffle_layout_smoke import run_suite as run_shuffle_layout_suite
                run_shuffle_layout_suite(runner, cost_runs=args.shuffle_layout_cost_runs)
                if args.suite == "shuffle-layout":
                    return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite in ("constant-blind-fp", "smoke", "full"):
                from constant_blind_fp_smoke import run_suite as run_constant_blind_fp_suite
                run_constant_blind_fp_suite(runner)
                if args.suite == "constant-blind-fp":
                    return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite in ("constant-blind-icmp", "smoke", "full"):
                from constant_blind_icmp_smoke import run_suite as run_constant_blind_icmp_suite
                run_constant_blind_icmp_suite(runner)
                if args.suite == "constant-blind-icmp":
                    return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite in ("presets-cmake", "smoke", "full"):
                from presets_cmake_smoke import run_suite as run_presets_cmake_suite
                run_presets_cmake_suite(runner)
                if args.suite == "presets-cmake":
                    return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite in ("opaque-symbols", "smoke", "full"):
                from opaque_symbols_smoke import run_suite as run_opaque_symbols_suite
                run_opaque_symbols_suite(runner)
                if args.suite == "opaque-symbols":
                    return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite == "mba-dataflow":
                runner.mba_dataflow()
                return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite in ("smoke", "full"):
                runner.mba_dataflow()
                from clang_smoke import run_suite
                run_suite(runner, full=args.suite == "full")
                from dylib_smoke import run_suite as run_dylib_suite
                run_dylib_suite(runner, full=args.suite == "full")
                from staticlib_smoke import run_suite as run_staticlib_suite
                run_staticlib_suite(runner, full=args.suite == "full")
                from function_policy_smoke import run_suite as run_policy_suite
                run_policy_suite(runner)
                from wide_string_smoke import run_suite as run_wide_string_suite
                run_wide_string_suite(runner)
            if args.suite in ("smoke", "full", "pch"):
                from pch_smoke import run_suite as run_pch_suite
                from pch_cmake_smoke import run_suite as run_pch_cmake_suite
                run_pch_suite(runner)
                run_pch_cmake_suite(runner)
                if args.suite == "pch":
                    return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite in ("smoke", "full", "modules"):
                from module_smoke import run_suite as run_module_suite
                from module_cmake_smoke import run_suite as run_module_cmake_suite
                run_module_suite(runner)
                run_module_cmake_suite(runner)
                if args.suite == "modules":
                    return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite == "array-encoding":
                runner.array_encoding(cost_runs=args.array_cost_runs)
                runner.import_obfuscation(profiles=IMPORT_ARRAY_PROFILES, cargo=False)
                return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite == "indirect-global":
                runner.indirect_globals(cost_runs=args.indirect_global_cost_runs)
                runner.import_obfuscation(profiles=IMPORT_GLOBAL_PROFILES, cargo=False)
                return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite == "gep-offset":
                runner.gep_offsets(cost_runs=args.gep_cost_runs)
                runner.import_obfuscation(profiles=IMPORT_GEP_PROFILES, cargo=False)
                return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite == "vm-superinstructions":
                runner.virtualization_superinstructions()
                runner.virtualization()
                runner.virtualization_switches()
                runner.virtualization_unwind()
                runner.import_obfuscation(
                    profiles={name: flags for name, flags in IMPORT_ARRAY_PROFILES.items()
                              if "--vm-superinstructions" in flags}, cargo=False)
                return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite == "vm-switches":
                runner.virtualization_switches()
                return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite == "flatten-switches":
                runner.control_flow_flattening_switches()
                return int(any(result["status"] == "failed" for result in runner.report["results"]))
            if args.suite == "switches":
                runner.indirect_switches(cost_runs=args.switch_cost_runs)
                runner.control_flow_flattening(switches_only=True)
                return int(any(result["status"] == "failed" for result in runner.report["results"]))
            runner.import_obfuscation()
            if args.suite == "imports":
                return int(any(result["status"] == "failed" for result in runner.report["results"]))
            runner.rich_header()
            runner.pe_section_names()
            runner.pe_section_sizes()
            runner.pe_cli()
            runner.ir_name_boundary()
            runner.indirect_call_abi()
            runner.advanced_mba()
            runner.block_outlining()
            runner.function_cloning()
            runner.opaque_predicates()
            runner.indirect_switches(cost_runs=args.switch_cost_runs)
            runner.control_flow_flattening()
            runner.control_flow_flattening_switches()
            runner.virtualization()
            runner.virtualization_switches()
            runner.virtualization_unwind()
            runner.virtualization_superinstructions()
            runner.constant_blinding()
            runner.gep_offsets(cost_runs=args.gep_cost_runs)
            runner.indirect_globals(cost_runs=args.indirect_global_cost_runs)
            runner.array_encoding(cost_runs=args.array_cost_runs)
            for fixture in (*CANARIES, "test_workspace_project"):
                try:
                    if fixture == "test_workspace_project":
                        runner.hyphenated_workspace()
                    else:
                        runner.fixture(fixture, args.suite)
                except Exception as error:
                    def infrastructure_failure(directory):
                        raise RuntimeError(f"fixture infrastructure failed: {error}") from error
                    runner.case(f"{fixture}/infrastructure/seed-0", infrastructure_failure)
    finally:
        runner.save_report()
        runner.prune_passed_intermediates()
    return int(any(result["status"] == "failed" for result in runner.report["results"]))


if __name__ == "__main__":
    sys.exit(main())
