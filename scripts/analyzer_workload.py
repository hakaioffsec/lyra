#!/usr/bin/env python3
# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare supplied native rust-analyzer binaries over real stdio JSON-RPC.

No builds, downloads, Cargo projects, or private workspaces are opened. Only the
bundled primitive-only rust-project.json fixture is copied into a new output
root. This intentionally excludes sysroot, Cargo, proc macros, and build scripts.
Use --build-inputs for the pinned source/build contract (information only).

Example:
  python3 scripts/analyzer_workload.py --output /tmp/analyzer-measurement \
    --binary plain=/absolute/plain --binary no-pass=/absolute/no-pass \
    --binary transformed=/absolute/transformed --runs 3

POSIX only: waitid(WNOWAIT) retains child identity until process-group cleanup;
wait4 reports native per-child rusage.
Timing includes Python/client scheduling and protocol serialization; it is not
isolated server CPU time. Samples are fresh processes with uncontrolled OS page
caches. This small workload is behavioral qualification, not a capacity test.
"""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import queue
import random
import re
import select
import signal
import statistics
import subprocess
import sys
import threading
import time
import tomllib


ROOT = Path(__file__).resolve().parents[1]
RUST_VERSION = tomllib.loads((ROOT / "rust-toolchain.toml").read_text(encoding="utf-8"))["toolchain"]["channel"]
UPSTREAM_REVISION = "c8e2fba1449f4b3435d914dfd54339d4c61a7d07"
UPSTREAM_URL = "https://github.com/rust-lang/rust-analyzer"
FIXTURE = ROOT / "tests" / "analyzer_workspace"
MAX_FRAME = 8 * 1024 * 1024
MAX_HEADER = 8192
MAX_MESSAGES = 5000
MAX_PROTOCOL_BYTES = 32 * 1024 * 1024
MAX_STDERR = 4 * 1024 * 1024
MAX_JSON_DEPTH = 128


def build_inputs():
    return {
        "source": {"url": UPSTREAM_URL, "revision": UPSTREAM_REVISION,
                   "license": "MIT OR Apache-2.0"},
        "rust_version": RUST_VERSION, "manifest_msrv": "1.98", "edition": "2024",
        "command": ["cargo", f"+{RUST_VERSION}", "build", "--frozen", "--release", "-p",
                    "rust-analyzer", "--bin", "rust-analyzer", "--no-default-features",
                    "--target-dir", "<fresh-owned-target-directory>"],
        "cwd": "<checkout-at-source-revision>",
        "profile": {"name": "release", "debug": 0,
                    "upstream_reference": "Cargo release defaults; no profile overrides",
                    "lyra_controls": {"lto": "off", "codegen_units": 1,
                                      "reason": "existing Cargo object-substitution contract"}},
        "features": [],
        "requirements": [
            f"Preinstalled Rust {RUST_VERSION} toolchain and native platform linker; --frozen needs a populated Cargo cache.",
            "Build from the pinned Git checkout with git on PATH; initialize must advertise its matching commit prefix.",
            "No jemalloc, mimalloc, dhat, or in-rust-tree feature is requested.",
            "Match compiler/features/target/crate selection and profile between Lyra no-pass and transformed controls.",
            "Compare pass cost against no-pass; comparison with the unmodified upstream reference also includes Lyra's profile/backend changes.",
            "LLVM23 transformation compatibility requires the actual Rust compiler/bitcode producer to match Lyra's LLVM; an MSRV alone does not establish that.",
            "Do not edit upstream manifests or relax optimization to bypass a failure; record Lyra's required LTO-off/single-CGU profile separately.",
        ],
        "evidence": ["Cargo.toml: workspace.package and profile.release",
                     "crates/rust-analyzer/Cargo.toml: bin and features", ".cargo/config.toml"],
        "validation": "This harness does not build binaries; verify source, toolchain and build provenance independently.",
        "binary_provenance_limit": "The advertised commit prefix is checked, not a proof of pristine source or build flags; retain the builder's full revision and command evidence.",
        "unsupported": ["cross-host execution (including PE on non-Windows)",
                        "Windows process lifecycle/RSS in this harness",
                        "Cargo/sysroot/proc-macro/build-script performance",
                        "guaranteed cancellation outcome or cancellation latency"],
    }


class WorkloadError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise WorkloadError(message)


def reject_constant(value):
    raise ValueError(f"non-JSON constant: {value}")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def read_frame(stream):
    """Read one bounded LSP frame; EOF is clean only between frames."""
    headers = {}
    size = 0
    while True:
        line = stream.readline(MAX_HEADER + 1)
        if not line and not size:
            return None
        if not line:
            raise WorkloadError("EOF inside LSP headers")
        size += len(line)
        require(size <= MAX_HEADER, "LSP header exceeds budget")
        require(line.endswith(b"\r\n"), "LSP headers require CRLF")
        if line == b"\r\n":
            break
        try:
            key, value = line[:-2].decode("ascii").split(":", 1)
        except (ValueError, UnicodeError) as error:
            raise WorkloadError("invalid LSP header") from error
        key = key.lower()
        require(key not in headers, "duplicate LSP header")
        headers[key] = value.strip()
    length = headers.get("content-length", "")
    require(bool(re.fullmatch(r"[0-9]+", length)), "invalid Content-Length")
    length = int(length)
    require(0 < length <= MAX_FRAME, "LSP payload exceeds budget or is empty")
    payload = bytearray()
    while len(payload) < length:
        chunk = stream.read(length - len(payload))
        require(bool(chunk), "EOF inside LSP payload")
        payload.extend(chunk)
    try:
        message = json.loads(payload.decode("utf-8"), parse_constant=reject_constant,
                             object_pairs_hook=unique_object)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise WorkloadError(f"invalid JSON payload: {error}") from error
    require(isinstance(message, dict) and message.get("jsonrpc") == "2.0",
            "expected JSON-RPC 2.0 object")
    # Bound subsequent normalization/serialization independently of decoder internals.
    stack = [iter(message.values())]
    while stack:
        try:
            value = next(stack[-1])
        except StopIteration:
            stack.pop()
            continue
        if isinstance(value, (dict, list)):
            require(len(stack) < MAX_JSON_DEPTH, "invalid JSON payload: nesting exceeds budget")
            stack.append(iter(value.values() if isinstance(value, dict) else value))
    if "method" in message:
        require(isinstance(message["method"], str) and "result" not in message
                and "error" not in message, "invalid RPC method envelope")
    else:
        require("id" in message and (("result" in message) != ("error" in message)),
                "invalid RPC response envelope")
    if "id" in message:
        require(type(message["id"]) in (int, str), "unsupported RPC id")
    if "error" in message:
        error = message["error"]
        require(isinstance(error, dict) and type(error.get("code")) is int
                and isinstance(error.get("message"), str), "invalid RPC error")
    return message


def encode_frame(message):
    payload = json.dumps(message, separators=(",", ":"), allow_nan=False).encode("utf-8")
    require(len(payload) <= MAX_FRAME, "outgoing LSP payload exceeds budget")
    return f"Content-Length: {len(payload)}\r\n\r\n".encode("ascii") + payload


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def save_json(path, value):
    # Exclusive creation: neither reports nor evidence ever replace existing files.
    with path.open("x", encoding="utf-8") as output:
        json.dump(value, output, indent=2, allow_nan=False)
        output.write("\n")


def normalize(value, workspace):
    if isinstance(value, str):
        value = re.sub(re.escape(workspace.as_uri()) + r"(?=/|$)", "file:///<workspace>", value)
        return re.sub(re.escape(str(workspace)) + r"(?=/|$)", "<workspace>", value)
    if isinstance(value, list):
        return [normalize(item, workspace) for item in value]
    if isinstance(value, dict):
        return {normalize(key, workspace): normalize(item, workspace) for key, item in value.items()}
    return value


class Session:
    """One POSIX process group, bounded protocol queue, and explicit wait4 owner."""

    def __init__(self, command, workspace, artifacts, timeout, total_timeout, config):
        self.workspace = workspace
        self.timeout = timeout
        self.started = time.monotonic()
        self.deadline = self.started + total_timeout
        self.config = config
        self.next_id = 1
        self.pending = {}
        self.responses = {}
        self.notifications = []
        self.timings = []
        self.messages = 0
        self.protocol_bytes = 0
        self.status = None
        self.closed = False
        self.returncode = None
        self.rusage = None
        self.exited = None
        self.stderr_bytes = 0
        self.stderr_error = None
        self.stop = threading.Event()
        self.inbox = queue.Queue(maxsize=4)
        self.transcript = (artifacts / "protocol.jsonl").open("x", encoding="utf-8")
        self.stderr = None
        environment = os.environ.copy()
        environment.update({"CARGO_NET_OFFLINE": "true", "RUSTUP_AUTO_INSTALL": "0"})
        try:
            self.stderr = (artifacts / "stderr.log").open("xb")
            self.process = subprocess.Popen(command, cwd=workspace, env=environment,
                                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                            stderr=subprocess.PIPE, start_new_session=True)
        except BaseException:
            self.transcript.close()
            if self.stderr is not None:
                self.stderr.close()
            raise
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.stderr_reader = threading.Thread(target=self._read_stderr, daemon=True)
        try:
            os.set_blocking(self.process.stdin.fileno(), False)
            self.reader.start()
            self.stderr_reader.start()
        except BaseException:
            self.close()
            raise

    def _put(self, value):
        while not self.stop.is_set():
            try:
                self.inbox.put(value, timeout=0.05)
                return
            except queue.Full:
                pass

    def _read(self):
        try:
            while not self.stop.is_set():
                value = read_frame(self.process.stdout)
                self._put(value)
                if value is None:
                    return
        except (OSError, ValueError, WorkloadError) as error:
            self._put(error)

    def _read_stderr(self):
        try:
            while True:
                chunk = self.process.stderr.read(8192)
                if not chunk:
                    break
                remaining = MAX_STDERR - self.stderr_bytes
                if remaining > 0:
                    self.stderr.write(chunk[:remaining])
                self.stderr_bytes += len(chunk)
        except (OSError, ValueError) as error:
            self.stderr_error = str(error)

    def _record(self, direction, message):
        self.messages += 1
        require(self.messages <= MAX_MESSAGES, "protocol message budget exhausted")
        record = json.dumps({"direction": direction,
                             "elapsed_seconds": time.monotonic() - self.started,
                             "message": message}, allow_nan=False) + "\n"
        self.protocol_bytes += len(record)  # ensure_ascii=True makes characters equal bytes.
        require(self.protocol_bytes <= MAX_PROTOCOL_BYTES, "protocol byte budget exhausted")
        self.transcript.write(record)
        self.transcript.flush()

    def send(self, message):
        deadline = min(self.deadline, time.monotonic() + self.timeout)
        data = memoryview(encode_frame({"jsonrpc": "2.0", **message}))
        self._record("send", {"jsonrpc": "2.0", **message})
        fd = self.process.stdin.fileno()
        while data:
            remaining = deadline - time.monotonic()
            require(remaining > 0, "timeout writing LSP request")
            _, writable, _ = select.select([], [fd], [], remaining)
            require(bool(writable), "timeout writing LSP request")
            try:
                count = os.write(fd, data)
            except BlockingIOError:
                continue
            except BrokenPipeError as error:
                raise WorkloadError("server closed stdin") from error
            require(count > 0, "server stdin accepted zero bytes")
            data = data[count:]

    def notify(self, method, params):
        self.send({"method": method, "params": params})

    def begin(self, method, params):
        identifier = self.next_id
        self.next_id += 1
        self.pending[identifier] = (method, time.monotonic())
        self.send({"id": identifier, "method": method, "params": params})
        return identifier

    def _server_request(self, message):
        method, params = message["method"], message.get("params", {})
        if method == "workspace/configuration":
            result = []
            for item in params["items"]:
                section = item.get("section", "")
                parts = section.split(".") if section else []
                if parts[:1] == ["rust-analyzer"]:
                    parts.pop(0)
                value = self.config
                for part in parts:
                    value = value.get(part) if isinstance(value, dict) else None
                result.append(value)
        elif method == "workspace/workspaceFolders":
            result = [{"uri": self.workspace.as_uri(), "name": "analyzer_workspace"}]
        elif method in ("window/workDoneProgress/create", "client/registerCapability",
                        "client/unregisterCapability"):
            # Registrations are acknowledged, but fixture files never change on disk.
            result = None
        elif method == "workspace/applyEdit":
            result = {"applied": False, "failureReason": "workload never applies unsolicited edits"}
        elif method == "window/showMessageRequest":
            result = None
        else:
            self.send({"id": message["id"], "error": {"code": -32601,
                       "message": "Method not supported by workload client"}})
            return
        self.send({"id": message["id"], "result": result})

    def pump(self, deadline, eof_ok=False):
        remaining = min(deadline, self.deadline) - time.monotonic()
        require(remaining > 0, "LSP wait deadline exceeded")
        try:
            message = self.inbox.get(timeout=remaining)
        except queue.Empty as error:
            raise WorkloadError("timeout awaiting LSP message") from error
        if isinstance(message, Exception):
            raise WorkloadError(f"LSP reader failure: {message}") from message
        if message is None:
            require(eof_ok, "unexpected EOF from analyzer")
            return False
        self._record("receive", message)
        if "method" in message:
            if "id" in message:
                self._server_request(message)
            else:
                self.notifications.append(message)
                if message["method"] == "experimental/serverStatus":
                    self.status = message["params"]
                    require(self.status.get("health") != "error", f"server health error: {self.status}")
        else:
            identifier = message["id"]
            require(identifier in self.pending, f"unexpected/duplicate response id: {identifier}")
            method, started = self.pending.pop(identifier)
            self.timings.append({"method": method, "id": identifier,
                                 "elapsed_seconds": time.monotonic() - started,
                                 "error_code": message.get("error", {}).get("code")})
            self.responses[identifier] = message
        return True

    def finish(self, identifier, allow_cancel=False):
        require(identifier in self.pending or identifier in self.responses, "unknown request id")
        started = self.pending[identifier][1] if identifier in self.pending else time.monotonic()
        while identifier not in self.responses:
            self.pump(started + self.timeout)
        message = self.responses.pop(identifier)
        if "error" in message:
            if allow_cancel and message["error"]["code"] == -32800:
                return message
            raise WorkloadError(f"request {identifier} failed: {message['error']}")
        return message if allow_cancel else message["result"]

    def request(self, method, params):
        return self.finish(self.begin(method, params))

    def notification(self, method, predicate, after=0):
        deadline = time.monotonic() + self.timeout
        index = after
        while True:
            while index < len(self.notifications):
                message = self.notifications[index]
                index += 1
                if message["method"] == method and predicate(message.get("params", {})):
                    return message["params"]
            self.pump(deadline)

    def _terminate_group(self):
        try:
            os.killpg(self.process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except PermissionError:
            if sys.platform != "darwin":
                raise
            # Darwin reports EPERM for a group containing only zombies. Keep
            # the leader unreaped while confirming that no live member is denied.
            states = subprocess.run(
                ["/bin/ps", "-o", "stat=", "-g", str(self.process.pid)],
                check=True, capture_output=True, text=True, timeout=2,
            ).stdout.split()
            if not states or any(not state.startswith("Z") for state in states):
                raise

    def reap(self, timeout, *, terminate=False):
        if self.returncode is not None:
            return
        if terminate:
            self._terminate_group()
        deadline = time.monotonic() + timeout
        while True:
            status = os.waitid(os.P_PID, self.process.pid,
                               os.WEXITED | os.WNOHANG | os.WNOWAIT)
            if status is not None:
                self.exited = time.monotonic()
                # Keep the leader waitable until its remaining group is stopped.
                # Reaping first would permit PID/group-ID reuse before signalling.
                if not terminate:
                    self._terminate_group()
                _, status, usage = os.wait4(self.process.pid, 0)
                self.returncode = os.waitstatus_to_exitcode(status)
                self.process.returncode = self.returncode
                self.rusage = usage
                return
            if time.monotonic() >= deadline:
                raise WorkloadError("timeout awaiting analyzer exit")
            time.sleep(0.01)

    def close(self):
        if self.closed:
            return
        self.closed = True
        self.stop.set()
        self.reap(5, terminate=True)
        self.process.stdin.close()
        if self.reader.ident is not None:
            self.reader.join(timeout=2)
        if self.stderr_reader.ident is not None:
            self.stderr_reader.join(timeout=2)
        require(not self.reader.is_alive() and not self.stderr_reader.is_alive(),
                "protocol reader survived process-group cleanup")
        self.process.stdout.close()
        self.process.stderr.close()
        self.transcript.close()
        self.stderr.close()
        require(self.stderr_error is None, f"stderr capture failed: {self.stderr_error}")

    def measurement(self):
        rss = None
        unit = None
        if self.rusage is not None:
            if sys.platform == "darwin":
                rss, unit = self.rusage.ru_maxrss, "bytes"
            elif sys.platform.startswith("linux"):
                rss, unit = self.rusage.ru_maxrss * 1024, "bytes"
        return {"requests": self.timings,
                "process_elapsed_seconds": self.exited - self.started if self.exited is not None else None,
                "returncode": self.returncode, "peak_rss": rss, "peak_rss_unit": unit,
                "rss_source": "wait4.ru_maxrss" if rss is not None else None,
                "rss_scope": "OS wait4 child accounting; not a process-tree aggregate or Python RSS",
                "stderr_bytes": self.stderr_bytes, "stderr_truncated": self.stderr_bytes > MAX_STDERR}


def position(line, character):
    return {"line": line, "character": character}


def span(line, start, end):
    return {"start": position(line, start), "end": position(line, end)}


ADD_DEFINITION = span(3, 7, 10)
ADD_REFERENCES = [ADD_DEFINITION, span(8, 16, 19), span(10, 4, 7)]
TYPE_ERROR = span(9, 21, 25)


def check_hover(result):
    require(isinstance(result, dict), "hover is not an object")
    text = json.dumps(result.get("contents"), ensure_ascii=False)
    require("fn add" in text and "left: i32" in text and "right: i32" in text
            and "-> i32" in text and "Adds two signed integers." in text,
            f"hover lacks the fixture signature/documentation: {result}")
    require(result.get("range") == ADD_REFERENCES[1], "hover range differs from call identifier")


def check_references(result, uri):
    expected = [{"uri": uri, "range": value} for value in ADD_REFERENCES]
    require(isinstance(result, list) and len(result) == len(expected)
            and all(value in result for value in expected), f"incorrect references: {result}")


def check_definition(result, uri):
    values = result if isinstance(result, list) else [result]
    require(len(values) == 1 and isinstance(values[0], dict), f"incorrect definition: {result}")
    value = values[0]
    if "targetUri" in value:
        require(value["targetUri"] == uri and value.get("targetSelectionRange") == ADD_DEFINITION,
                f"incorrect definition link: {result}")
        target = value.get("targetRange", {})
        require(target.get("start") in (position(2, 0), position(3, 0))
                and target.get("end") == position(5, 1), "definition body range differs")
        require(value.get("originSelectionRange") == ADD_REFERENCES[1],
                "definition origin range differs from call identifier")
    else:
        require(value == {"uri": uri, "range": ADD_DEFINITION}, f"incorrect definition: {result}")


def check_rename(result, uri):
    require(isinstance(result, dict), "rename did not return a WorkspaceEdit")
    edits = []
    if "changes" in result:
        require(set(result["changes"]) == {uri}, "rename edits outside fixture")
        edits.extend(result["changes"][uri])
    if "documentChanges" in result:
        for change in result["documentChanges"]:
            require("kind" not in change and change.get("textDocument", {}).get("uri") == uri,
                    "rename attempted a resource operation or another document")
            require(change["textDocument"].get("version") in (None, 1), "rename has incorrect version")
            edits.extend(change["edits"])
    expected = [{"range": value, "newText": "sum_pair"} for value in ADD_REFERENCES]
    require(len(edits) == 3 and all(value in edits for value in expected),
            f"rename edits differ from three identifier replacements: {result}")


def check_completion(result):
    items = result.get("items") if isinstance(result, dict) else result
    require(isinstance(items, list), "completion did not return items")
    matches = [item for item in items if item.get("label", "").split("(")[0] == "add"]
    require(bool(matches), "completion lacks add")
    for item in matches:
        edit = item.get("textEdit", {})
        replacement = edit.get("range", edit.get("replace"))
        if (item.get("kind") == 3 and replacement == ADD_REFERENCES[1]
                and edit.get("newText") == "add"):
            return
    raise WorkloadError(f"completion lacks expected function edit at call: {matches}")


def check_diagnostics(params):
    diagnostics = params.get("diagnostics", [])
    matches = [item for item in diagnostics if item.get("code") in ("E0308", "type-mismatch")]
    require(len(matches) == 1, f"expected exactly one type mismatch: {diagnostics}")
    error = matches[0]
    require(error.get("range") == TYPE_ERROR and error.get("severity") == 1
            and error.get("message") == "expected i32, found bool",
            f"type error contents differ: {error}")
    require(len(diagnostics) == 1, f"unexpected additional fixture diagnostics: {diagnostics}")


def exercise(session, workspace, source, expected_revision=UPSTREAM_REVISION):
    uri = (workspace / "lib.rs").as_uri()
    results = {}
    initialized = session.request("initialize", {
        "processId": os.getpid(), "rootUri": workspace.as_uri(),
        "workspaceFolders": [{"uri": workspace.as_uri(), "name": "analyzer_workspace"}],
        "capabilities": {
            "workspace": {"configuration": True, "workspaceFolders": True,
                          "workspaceEdit": {"documentChanges": True}},
            "window": {"workDoneProgress": True},
            "textDocument": {"publishDiagnostics": {"versionSupport": True},
                             "hover": {"contentFormat": ["markdown"]},
                             "definition": {"linkSupport": True},
                             "completion": {"completionItem": {"snippetSupport": False}}},
            "experimental": {"serverStatusNotification": True}},
        "initializationOptions": session.config,
        "clientInfo": {"name": "lyra-analyzer-workload", "version": "1"}})
    require(isinstance(initialized, dict) and isinstance(initialized.get("capabilities"), dict),
            "initialize lacks capabilities")
    info = initialized.get("serverInfo", {})
    revision = re.search(r"\(([0-9a-f]{7,40}) \d{4}-\d{2}-\d{2}\)", info.get("version", ""))
    require(info.get("name") == "rust-analyzer" and revision is not None
            and expected_revision.startswith(revision.group(1)),
            f"analyzer does not advertise expected revision {expected_revision}: {info}")
    capabilities = initialized["capabilities"]
    require(capabilities.get("positionEncoding", "utf-16") == "utf-16", "unexpected position encoding")
    for name in ("completionProvider", "hoverProvider", "definitionProvider", "referencesProvider", "renameProvider"):
        require(name in capabilities and capabilities[name] is not False and capabilities[name] is not None,
                f"server lacks {name}")
    sync = capabilities.get("textDocumentSync")
    require((sync.get("change") if isinstance(sync, dict) else sync) == 2,
            "server does not support incremental synchronization")
    results["initialize"] = initialized
    session.notify("initialized", {})
    ready = session.notification("experimental/serverStatus", lambda value: value.get("quiescent") is True)
    require(ready.get("health") == "ok", f"workspace readiness is unhealthy: {ready}")
    startup = time.monotonic() - session.started
    after = len(session.notifications)
    opened = time.monotonic()
    session.notify("textDocument/didOpen", {"textDocument": {
        "uri": uri, "languageId": "rust", "version": 1, "text": source}})
    diagnostics = session.notification("textDocument/publishDiagnostics",
        lambda value: value.get("uri") == uri and value.get("version") == 1
        and bool(value.get("diagnostics")), after)
    check_diagnostics(diagnostics)
    results["diagnostics_before"] = diagnostics
    diagnostic_seconds = time.monotonic() - opened
    text_position = {"textDocument": {"uri": uri}, "position": position(8, 17)}
    completion = session.request("textDocument/completion", {
        **text_position, "position": position(8, 19), "context": {"triggerKind": 1}})
    check_completion(completion)
    results["completion"] = completion
    hover = session.request("textDocument/hover", text_position)
    check_hover(hover)
    results["hover"] = hover
    definition = session.request("textDocument/definition", text_position)
    check_definition(definition, uri)
    results["definition"] = definition
    references = session.request("textDocument/references", {
        **text_position, "context": {"includeDeclaration": True}})
    check_references(references, uri)
    results["references"] = references
    rename = session.request("textDocument/rename", {**text_position, "newName": "sum_pair"})
    check_rename(rename, uri)
    results["rename"] = rename
    cancelled = session.begin("textDocument/hover", text_position)
    session.notify("$/cancelRequest", {"id": cancelled})
    cancellation = session.finish(cancelled, allow_cancel=True)
    if "result" in cancellation:
        check_hover(cancellation["result"])
    # A successful response may win the race. Only -32800 is accepted as cancellation.
    after = len(session.notifications)
    changed = time.monotonic()
    session.notify("textDocument/didChange", {"textDocument": {"uri": uri, "version": 2},
        "contentChanges": [{"range": TYPE_ERROR, "rangeLength": 4, "text": "0"}]})
    # A real query after the incremental edit also proves the connection still works.
    fixed_hover = session.request("textDocument/hover", text_position)
    check_hover(fixed_hover)
    results["hover_after"] = fixed_hover
    cleared = session.notification("textDocument/publishDiagnostics",
        lambda value: value.get("uri") == uri and value.get("version") == 2, after)
    require(cleared.get("diagnostics") == [], f"incremental fix did not clear diagnostics: {cleared}")
    results["diagnostics_after"] = cleared
    fix_seconds = time.monotonic() - changed
    fixed_references = session.request("textDocument/references", {
        **text_position, "context": {"includeDeclaration": True}})
    check_references(fixed_references, uri)
    results["references_after"] = fixed_references
    session.notify("textDocument/didClose", {"textDocument": {"uri": uri}})
    require(session.request("shutdown", None) is None, "shutdown result must be null")
    session.notify("exit", None)
    session.process.stdin.close()
    exit_deadline = time.monotonic() + session.timeout
    while session.pump(exit_deadline, eof_ok=True):
        pass
    session.reap(min(session.timeout, max(0, session.deadline - time.monotonic())))
    require(session.returncode == 0, f"analyzer exit code: {session.returncode}")
    return {"results": normalize(results, workspace),
            "startup_ready_seconds": startup, "open_diagnostics_seconds": diagnostic_seconds,
            "incremental_fix_seconds": fix_seconds,
            "cancellation": normalize(cancellation, workspace)}


def config_for(workspace):
    return {"linkedProjects": [str(workspace / "rust-project.json")],
            "cargo": {"sysroot": None, "buildScripts": {"enable": False}},
            "checkOnSave": False, "procMacro": {"enable": False},
            "diagnostics": {"enable": True, "experimental": {"enable": True}},
            "files": {"watcher": "client"}, "cachePriming": {"enable": False}}


def run_case(binary, directory, timeout, total_timeout, expected_revision=UPSTREAM_REVISION):
    directory.mkdir()
    workspace = directory / "workspace"
    workspace.mkdir()
    # Explicit file allowlist: never recursively copy arbitrary or private input.
    for name in ("lib.rs", "rust-project.json"):
        original = FIXTURE / name
        require(original.is_file() and not original.is_symlink(), f"unsafe fixture input: {name}")
        with (workspace / name).open("xb") as target:
            target.write(original.read_bytes())
    source = (workspace / "lib.rs").read_text(encoding="utf-8")
    row = {"passed": False, "artifacts": directory.name, "expected_source_revision": expected_revision}
    session = None
    try:
        session = Session([str(binary)], workspace, directory, timeout, total_timeout, config_for(workspace))
        row.update(exercise(session, workspace, source, expected_revision))
        row["passed"] = True
    except (Exception, KeyboardInterrupt) as error:
        row["failure"] = {"type": type(error).__name__, "message": str(error)}
        if isinstance(error, KeyboardInterrupt):
            row["interrupted"] = True
    finally:
        if session is not None:
            try:
                session.close()
            except Exception as error:
                row["passed"] = False
                row["cleanup_failure"] = {"type": type(error).__name__, "message": str(error)}
            row["measurement"] = session.measurement()
        save_json(directory / "result.json", row)
    return row


def overlaps(left, right):
    return left == right or left in right.parents or right in left.parents


def prepare_output(path, binaries, private_roots):
    output = path.resolve()
    protected = [FIXTURE.resolve(), *(binary.parent for binary in binaries),
                 *(root.resolve() for root in private_roots)]
    require(not path.is_symlink() and not path.exists(), "output already exists or is a symlink")
    require(all(not overlaps(output, root) for root in protected),
            "output overlaps a fixture, binary directory, or protected private root")
    # Parent must exist. No recursive creation, deletion, or clobbering.
    output.mkdir(mode=0o700)
    return output


def differences(expected, actual, path="", limit=64):
    """Preserve values/order; report a bounded list of actual differing locations."""
    if expected == actual:
        return []
    if isinstance(expected, dict) and isinstance(actual, dict):
        found = []
        for key in sorted(set(expected) | set(actual)):
            location = f"{path}/{key}"
            if key not in expected or key not in actual:
                found.append(location)
            else:
                found.extend(differences(expected[key], actual[key], location, limit))
            if len(found) >= limit:
                break
        return found[:limit]
    if isinstance(expected, list) and isinstance(actual, list) and len(expected) == len(actual):
        found = []
        for index, (left, right) in enumerate(zip(expected, actual)):
            found.extend(differences(left, right, f"{path}/{index}", limit))
            if len(found) >= limit:
                break
        return found[:limit]
    return [path or "/"]


def parse_binary(value):
    label, separator, filename = value.partition("=")
    if not separator or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}", label):
        raise argparse.ArgumentTypeError("binary must be LABEL=PATH with a safe unique label")
    path = Path(filename).resolve()
    if not path.is_file() or not os.access(path, os.X_OK):
        raise argparse.ArgumentTypeError(f"binary is not an executable file: {path}")
    return label, path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--build-inputs", action="store_true", help="print pinned build contract; execute nothing")
    parser.add_argument("--binary", action="append", type=parse_binary, default=[], metavar="LABEL=PATH")
    parser.add_argument("--baseline", default="plain")
    parser.add_argument("--expected-revision", default=UPSTREAM_REVISION, metavar="FULL_SHA",
                        help="expected source commit; a non-pinned revision is labeled harness-smoke only")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--private-root", action="append", type=Path, default=[],
                        help="forbid output overlap; private roots are never read or copied")
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--timeout", type=float, default=20, help="per-request/readiness deadline in seconds")
    parser.add_argument("--total-timeout", type=float, default=90, help="maximum seconds per analyzer session")
    args = parser.parse_args(argv)
    if args.build_inputs:
        print(json.dumps(build_inputs(), indent=2))
        return 0
    if os.name != "posix" or not all(hasattr(os, name) for name in ("wait4", "waitid", "WNOWAIT")):
        parser.error("this harness requires POSIX process groups, wait4 and waitid(WNOWAIT); Windows is unsupported")
    if args.output is None or not args.binary:
        parser.error("--output and at least one --binary are required")
    if not re.fullmatch(r"[0-9a-f]{40}", args.expected_revision):
        parser.error("--expected-revision must be a full lowercase 40-character source commit")
    if not 1 <= args.runs <= 20 or not all(math.isfinite(value) and 0 < value <= 300
                                         for value in (args.timeout, args.total_timeout)):
        parser.error("runs must be 1..20 and finite timeouts must be >0 and <=300 seconds")
    binaries = dict(args.binary)
    if len(binaries) != len(args.binary) or args.baseline not in binaries:
        parser.error("binary labels must be unique and include the baseline")
    try:
        output = prepare_output(args.output, binaries.values(), args.private_root)
    except (OSError, WorkloadError) as error:
        parser.error(str(error))
    report = {"schema_version": 1, "build_inputs": build_inputs(),
              "expected_source_revision": args.expected_revision,
              "qualification_scope": ("pinned-source" if args.expected_revision == UPSTREAM_REVISION
                                      else "alternate-revision-harness-smoke"),
              "host": {"platform": platform.platform(), "python": sys.version},
              "policy": {"baseline": args.baseline, "runs": args.runs,
                         "request_timeout_seconds": args.timeout, "total_timeout_seconds": args.total_timeout,
                         "order_seed": 0, "cache": "fresh process; OS caches uncontrolled; no warmup discard",
                         "normalization": "only the owned workspace path/URI; no response content fields dropped",
                         "comparison": "full normalized query results and versioned diagnostics; cancellation race and async notification ordering excluded",
                         "network": "no downloads requested; Cargo offline, auto-install disabled; not an OS sandbox"},
              "fixture_sha256": {name: sha256(FIXTURE / name) for name in ("lib.rs", "rust-project.json")},
              "binaries": {label: {"path": str(path), "size_bytes": path.stat().st_size,
                                    "sha256": sha256(path)} for label, path in binaries.items()},
              "rows": []}
    save_json(output / "inputs.json", {key: value for key, value in report.items() if key != "rows"})
    rng = random.Random(0)
    interrupted = False
    for run in range(args.runs):
        order = list(binaries)
        rng.shuffle(order)
        for label in order:
            row = run_case(binaries[label], output / f"{run:02d}-{label}", args.timeout,
                           args.total_timeout, args.expected_revision)
            row.update({"label": label, "run": run})
            report["rows"].append(row)
            if row.get("interrupted"):
                interrupted = True
                break
        if interrupted:
            break
    baselines = [row for row in report["rows"] if row["label"] == args.baseline and row["passed"]]
    reference = baselines[0]["results"] if baselines else None
    for row in report["rows"]:
        row["equivalent_to_baseline"] = row["passed"] and reference is not None and row["results"] == reference
        if row["passed"] and reference is not None:
            row["differing_locations"] = differences(reference, row["results"])
    report["summary"] = {}
    for label in binaries:
        samples = [row for row in report["rows"] if row["label"] == label and row["passed"]]
        report["summary"][label] = {
            "passed_samples": len(samples),
            "startup_ready_median_seconds": statistics.median(row["startup_ready_seconds"] for row in samples) if samples else None,
            "process_elapsed_median_seconds": statistics.median(row["measurement"]["process_elapsed_seconds"] for row in samples) if samples else None}
    report["passed"] = (not interrupted and len(report["rows"]) == args.runs * len(binaries)
                        and all(row["equivalent_to_baseline"] for row in report["rows"]))
    save_json(output / "report.json", report)
    print(json.dumps({"passed": report["passed"], "report": str(output / "report.json")}))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
