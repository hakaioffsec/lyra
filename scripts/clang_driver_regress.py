#!/usr/bin/env python3
# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded, retained native Clang compilation-database qualification."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


SENTINEL = b"preserve existing compilation database\x00\xff\r\n"
ROUTES = ("separate", "joined", "response", "config", "clang-cl",
          "clang-cl-response", "CL", "_CL_")
SOURCE = """#if LYRA_ROUTE != 73
#error compilation argument route was not selected
#endif
int route_value(void) { return LYRA_ROUTE; }
"""


def _require(condition, message):
    if not condition:
        raise RuntimeError(message)


def _json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def _quote(argument):
    # Both Clang response tokenizers accept double quotes and escaped backslashes.
    return '"' + str(argument).replace("\\", "\\\\").replace('"', '\\"') + '"'


class _Suite:
    def __init__(self, prefix, logs):
        self.prefix = prefix.absolute()
        _require(not logs.is_symlink()
                 and not (hasattr(logs, "is_junction") and logs.is_junction()),
                 f"Regression logs must be a real directory: {logs}")
        logs.mkdir(parents=True, exist_ok=True)
        _require(logs.is_dir(), f"Regression logs must be a directory: {logs}")
        self.root = Path(tempfile.mkdtemp(prefix="clang-driver-", dir=logs)).absolute()
        self.environment = dict(os.environ)
        # Explicit fixtures must not inherit driver arguments, user config or
        # logging destinations that could write outside the owned test tree.
        self.removed_environment = [name for name in (
            "CL", "_CL_", "CCC_OVERRIDE_OPTIONS", "CC_PRINT_OPTIONS", "CC_PRINT_OPTIONS_FILE",
            "CC_PRINT_HEADERS", "CC_PRINT_HEADERS_FILE", "CC_LOG_DIAGNOSTICS",
            "CC_LOG_DIAGNOSTICS_FILE") if name in self.environment]
        for name in self.removed_environment:
            del self.environment[name]
        self.environment["CLANG_NO_DEFAULT_CONFIG"] = "1"
        self.results = []

    def tool(self, name):
        path = self.prefix / "bin" / (name + (".exe" if os.name == "nt" else ""))
        _require(path.is_file(), f"Missing genuine SDK compiler: {path}")
        _require(path.resolve().is_relative_to(self.prefix.resolve()),
                 f"Compiler alias escapes private SDK: {path}")
        return path

    def run(self, directory, label, command, *, environment=None, timeout=60):
        argv = list(map(str, command))
        overlay = environment or {}
        _json(directory / (label + ".command.json"), {
            "argv": argv, "cwd": str(directory), "timeout_seconds": timeout,
            "environment_overrides": overlay,
            "removed_environment": self.removed_environment,
        })
        stdout = directory / (label + ".stdout.log")
        stderr = directory / (label + ".stderr.log")
        # Direct file redirection retains even partial output on failure or timeout.
        with stdout.open("wb") as out, stderr.open("wb") as err:
            try:
                result = subprocess.run(argv, cwd=directory,
                                        env={**self.environment, **overlay},
                                        stdin=subprocess.DEVNULL, stdout=out, stderr=err, timeout=timeout)
            except (OSError, subprocess.TimeoutExpired) as error:
                _json(directory / (label + ".process.json"), {"error": str(error)})
                raise
        _json(directory / (label + ".process.json"), {"returncode": result.returncode})
        _require(result.returncode == 0,
                 f"{label} exited {result.returncode}; see {stderr}")
        return stdout.read_bytes(), stderr.read_bytes()

    def case(self, name, operation):
        directory = self.root / name
        directory.mkdir()
        try:
            operation(directory)
        except Exception as error:
            result = {"case": name, "passed": False,
                      "error": f"{type(error).__name__}: {error}"}
        else:
            result = {"case": name, "passed": True}
        _json(directory / "result.json", result)
        self.results.append(result)
        # Persist after each case, not only after the entire qualification succeeds.
        _json(self.root / "results.json", {"prefix": str(self.prefix), "cases": self.results})

    def route(self, directory, name, dry):
        database = "records with spaces.json"
        options = ["-MJ", database, "-DLYRA_ROUTE=73"]
        if name in ("joined", "CL", "_CL_"):
            options = ["-MJ" + database, "-DLYRA_ROUTE=73"]
        cl = name in ("clang-cl", "clang-cl-response", "CL", "_CL_")
        compiler = self.tool("clang-cl" if cl else "clang")
        common = (["/c", "/O2", "unit.c", "/Founit.obj"] if cl else
                  ["-O2", "-c", "unit.c", "-o", "unit.o"])
        if cl:
            options = ["/clang:" + option for option in options]
        # Clang translates '#' to '=' in CL/_CL_, so -### must stay on argv there.
        if dry and name not in ("CL", "_CL_"):
            options.append("/clang:-###" if cl else "-###")
        environment = {}
        if name in ("response", "clang-cl-response"):
            response = directory / "arguments with spaces.rsp"
            response.write_text("\n".join(map(_quote, options + common)) + "\n", encoding="utf-8")
            argv = [compiler, "@" + response.name]
        elif name == "config":
            config = directory / "explicit with spaces.cfg"
            config.write_text("\n".join(map(_quote, options)) + "\n", encoding="utf-8")
            argv = [compiler, "--config=" + str(config), *common]
        elif name in ("CL", "_CL_"):
            environment[name] = " ".join(map(_quote, options))
            argv = [compiler, *common, *(["-###"] if dry else [])]
        else:
            argv = [compiler, *options, *common]
        return argv, environment, directory / database, directory / ("unit.obj" if cl else "unit.o")

    def records(self, database, directory, sources):
        raw = database.read_text(encoding="utf-8")
        # -MJ emits a sequence of JSON objects, each followed by a comma.
        records = json.loads("[" + raw.rstrip().removesuffix(",") + "]")
        _require(len(records) == len(sources), f"Expected {len(sources)} database jobs: {raw!r}")
        observed = []
        for record in records:
            _require(isinstance(record, dict), "Database entry is not an object")
            cwd = Path(record["directory"])
            _require(cwd.resolve() == directory.resolve(), "Database job has the wrong working directory")
            source = Path(record["file"])
            observed.append((cwd / source).resolve())
            arguments = record["arguments"]
            _require(isinstance(arguments, list) and all(isinstance(arg, str) for arg in arguments),
                     "Database job has no argument array")
            _require(any("LYRA_ROUTE=73" in arg for arg in arguments),
                     "Database job lost the selected route's macro")
            output = Path(record["output"])
            _require((cwd / output).is_file(), f"Database output was not compiled: {output}")
        _require(sorted(observed) == sorted((directory / name).resolve() for name in sources),
                 "Database omitted or duplicated a source job")
        return records

    def database_case(self, directory, route, state):
        (directory / "unit.c").write_text(SOURCE, encoding="utf-8")
        dry = state != "normal"
        argv, environment, database, output = self.route(directory, route, dry)
        if state != "absent":
            database.write_bytes(SENTINEL)
            (directory / "database.before.bin").write_bytes(SENTINEL)
        if state == "existing":
            output.write_bytes(SENTINEL)
        self.run(directory, "compile", argv, environment=environment)
        if dry:
            if state == "existing":
                _require(database.is_file() and database.read_bytes() == SENTINEL,
                         "Dry run deleted or changed the existing compilation database")
                _require(output.read_bytes() == SENTINEL, "Dry run changed the existing object")
            else:
                _require(not os.path.lexists(database), "Dry run created a compilation database")
                _require(not os.path.lexists(output), "Dry run created an object")
        else:
            self.records(database, directory, ["unit.c"])

    def multi_job(self, directory):
        for name in ("first.c", "second.c"):
            (directory / name).write_text(SOURCE.replace("route_value", name[:-2]), encoding="utf-8")
        database = directory / "multi.json"
        database.write_bytes(SENTINEL)
        (directory / "database.before.bin").write_bytes(SENTINEL)
        self.run(directory, "compile", [self.tool("clang"), "-O2", "-DLYRA_ROUTE=73",
                                        "-c", "first.c", "second.c", "-MJ", database])
        self.records(database, directory, ["first.c", "second.c"])

    def last_option(self, directory, dry):
        (directory / "unit.c").write_text(SOURCE, encoding="utf-8")
        first, selected = directory / "first.json", directory / "selected.json"
        for database in (first, selected):
            database.write_bytes(SENTINEL)
        (directory / "database.before.bin").write_bytes(SENTINEL)
        self.run(directory, "compile", [self.tool("clang"), "-O2", "-DLYRA_ROUTE=73",
                                        "-MJ", first, "-MJ" + str(selected),
                                        "-c", "unit.c", "-o", "unit.o", *(["-###"] if dry else [])])
        _require(first.read_bytes() == SENTINEL, "Unselected -MJ path was modified")
        if dry:
            _require(selected.read_bytes() == SENTINEL, "Selected dry-run -MJ path was modified")
            _require(not (directory / "unit.o").exists(), "Dry run created an object")
        else:
            self.records(selected, directory, ["unit.c"])

    def identity(self, directory):
        for name in ("clang", "clang++", "clang-cl", "clang-cpp"):
            stdout, stderr = self.run(directory, name, [self.tool(name), "--version"])
            _require(re.search(rb"clang version 23\.1\.6(?:\s|$)", stdout + stderr),
                     f"{name} is not the pinned Clang 23.1.6")
        stdout, _ = self.run(directory, "resource-dir", [self.tool("clang"), "-print-resource-dir"])
        resource = Path(os.fsdecode(stdout).strip())
        _require(resource.is_absolute() and (resource / "include/stddef.h").is_file(),
                 "Compiler resource headers are not discoverable")

    def native(self, directory, cpp):
        if cpp:
            source = """#include <algorithm>
#include <array>
#include <iostream>
#include <numeric>
#include <string>
#include <stddef.h>
int main(int argc, char **argv) {
  if (argc != 2) return 2;
  std::array<int, 4> values{{std::stoi(argv[1]), 3, 1, 2}};
  std::sort(values.begin(), values.end());
  int sum = std::accumulate(values.begin(), values.end(), 0);
  if (values.front() != 1 || values.back() != 4 || sum != 10) return 3;
  std::cout << "clang-driver C++: " << sum << '\\n';
  return 0;
}
"""
            filename, compiler, argument, expected = ("native.cpp", "clang++", "4", b"clang-driver C++: 10\n")
        else:
            source = """#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <stdint.h>
#include <stdarg.h>
static unsigned sum_squares(unsigned n) {
  unsigned sum = 0;
  for (unsigned i = 1; i <= n; ++i) sum += i * i;
  return sum;
}
int main(int argc, char **argv) {
  if (argc != 2) return 2;
  unsigned n = (unsigned)strtoul(argv[1], NULL, 10);
  if (n > 100) return 3;
  unsigned result = sum_squares(n);
  printf("clang-driver native: %u\\n", result);
  return result == 385 ? 0 : 4;
}
"""
            filename, compiler, argument, expected = ("native.c", "clang", "10", b"clang-driver native: 385\n")
        (directory / filename).write_text(source, encoding="utf-8")
        executable = directory / ("native.exe" if os.name == "nt" else "native")
        self.run(directory, "build", [self.tool(compiler), "-O2", "-std=c++17" if cpp else "-std=c11",
                                      filename, "-o", executable])
        stdout, stderr = self.run(directory, "execute", [executable, argument], timeout=20)
        expected = expected.replace(b"\n", os.linesep.encode("ascii"))
        _require(stdout == expected and stderr == b"", f"Native runtime output differs: {stdout!r}, {stderr!r}")


def regress(prefix: Path, logs: Path) -> None:
    """Qualify real SDK drivers; retain every invocation, including failed attempts."""
    suite = _Suite(Path(prefix), Path(logs))
    suite.case("compiler-identity", suite.identity)
    for route in ROUTES:
        for state in ("existing", "absent", "normal"):
            suite.case(f"{route}-{state}",
                       lambda directory, route=route, state=state: suite.database_case(directory, route, state))
    suite.case("normal-multi-job", suite.multi_job)
    for dry in (True, False):
        suite.case("last-option-" + ("dry" if dry else "normal"),
                   lambda directory, dry=dry: suite.last_option(directory, dry))
    suite.case("optimized-native-c", lambda directory: suite.native(directory, False))
    suite.case("optimized-native-cpp", lambda directory: suite.native(directory, True))
    failures = [result for result in suite.results if not result["passed"]]
    _require(not failures,
             f"Clang driver qualification failed; retained evidence: {suite.root}\n" +
             "\n".join(f"{result['case']}: {result['error']}" for result in failures))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", type=Path, required=True)
    parser.add_argument("--logs", type=Path, required=True)
    args = parser.parse_args()
    regress(args.prefix, args.logs)
