# Copyright (c) 2026 Hakai Offensive Security.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Isolated protocol/cleanup regressions; fake children are not analyzer acceptance."""

import io
import os
from pathlib import Path
import signal
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import analyzer_workload as workload


# No analyzer imports, toolchain access, network, or user workspace access.
CHILD = r'''
import json
import subprocess
import sys
import time


def receive():
    headers = {}
    while True:
        line = sys.stdin.buffer.readline()
        if line == b"\r\n":
            break
        if not line:
            sys.exit(0)
        key, value = line.decode().split(":", 1)
        headers[key.lower()] = value.strip()
    return json.loads(sys.stdin.buffer.read(int(headers["content-length"])))


def send(message):
    body = json.dumps({"jsonrpc": "2.0", **message}).encode()
    sys.stdout.buffer.write(b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
    sys.stdout.buffer.flush()


mode = sys.argv[1]
request = receive()
if mode == "stall":
    time.sleep(60)
elif mode == "eof":
    sys.exit(0)
elif mode == "malformed":
    sys.stdout.buffer.write(b"Content-Length: 20\r\n\r\n{}")
    sys.stdout.buffer.flush()
elif mode == "duplicate":
    send({"id": request["id"], "result": 42})
    send({"id": request["id"], "result": 43})
    time.sleep(60)
elif mode == "stderr":
    sys.stderr.buffer.write(b"e" * 512)
    sys.stderr.buffer.flush()
    send({"id": request["id"], "result": "captured"})
elif mode == "descendant":
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    send({"id": request["id"], "result": child.pid})
    time.sleep(60)
elif mode == "server_requests":
    send({"id": "configuration", "method": "workspace/configuration", "params": {
        "items": [{"section": "rust-analyzer.checkOnSave"}, {"section": "rust-analyzer"},
                  {"section": "unavailable"}]}})
    answer = receive()
    assert answer["id"] == "configuration"
    assert answer["result"] == [False, {"checkOnSave": False}, None], answer
    send({"method": "window/logMessage", "params": {"type": 3, "message": "ready"}})
    send({"id": "unknown", "method": "private/unsupported", "params": {}})
    answer = receive()
    assert answer["id"] == "unknown" and answer["error"]["code"] == -32601, answer
    send({"id": "edit", "method": "workspace/applyEdit", "params": {"edit": {}}})
    answer = receive()
    assert answer["result"]["applied"] is False, answer
    send({"id": request["id"], "result": {"value": "requests handled"}})
elif mode in ("cancelled", "cancel_race", "internal_error"):
    cancellation = receive()
    assert cancellation["method"] == "$/cancelRequest"
    assert cancellation["params"]["id"] == request["id"]
    if mode == "cancel_race":
        send({"id": request["id"], "result": {"value": "completed before cancellation"}})
    else:
        code = -32800 if mode == "cancelled" else -32603
        send({"id": request["id"], "error": {"code": code, "message": mode}})
elif mode == "flood":
    for _ in range(200):
        send({"method": "window/logMessage", "params": {"type": 3, "message": "x" * 200}})
    time.sleep(60)
else:
    raise AssertionError(mode)
'''


class FragmentedStream(io.BytesIO):
    def read(self, count=-1):
        return super().read(min(count, 2) if count >= 0 else 2)


class FramingTests(unittest.TestCase):
    def test_excessive_json_nesting_reports_protocol_failure(self):
        depth = workload.MAX_JSON_DEPTH
        body = b'{"jsonrpc":"2.0","id":1,"result":' + b"[" * depth + b"0" + b"]" * depth + b"}"
        frame = f"Content-Length: {len(body)}\r\n\r\n".encode() + body
        with self.assertRaisesRegex(workload.WorkloadError, "invalid JSON payload"):
            workload.read_frame(io.BytesIO(frame))

    def test_json_at_depth_budget_is_preserved(self):
        depth = workload.MAX_JSON_DEPTH - 1
        body = b'{"jsonrpc":"2.0","id":1,"result":' + b"[" * depth + b"7" + b"]" * depth + b"}"
        frame = f"Content-Length: {len(body)}\r\n\r\n".encode() + body
        result = workload.read_frame(io.BytesIO(frame))["result"]
        for _ in range(depth):
            result = result[0]
        self.assertEqual(result, 7)

    def test_fragmented_utf8_payload_and_back_to_back_frames(self):
        first = {"jsonrpc": "2.0", "id": 4, "result": "λ🙂"}
        second = {"jsonrpc": "2.0", "method": "ready", "params": {}}
        stream = FragmentedStream(workload.encode_frame(first) + workload.encode_frame(second))
        self.assertEqual(workload.read_frame(stream), first)
        self.assertEqual(workload.read_frame(stream), second)
        self.assertIsNone(workload.read_frame(stream))

    def test_malformed_frames_fail_without_accepting_partial_data(self):
        invalid = [
            b"Content-Length: 2\n\n{}",
            b"Content-Length: 2\r\n",
            b"Content-Length: 3\r\n\r\n{}",
            b"Content-Length: -1\r\n\r\n",
            b"Content-Length: 0\r\n\r\n",
            b"Content-Length: 2\r\ncontent-length: 2\r\n\r\n{}",
            b"Other: 2\r\n\r\n{}",
            b"Content-Length: 999999999999\r\n\r\n",
            b"x" * (workload.MAX_HEADER + 1),
            b"Content-Length: 1\r\n\r\n\xff",
        ]
        for data in invalid:
            with self.subTest(data=data[:100]), self.assertRaises(workload.WorkloadError):
                workload.read_frame(io.BytesIO(data))

    def test_invalid_json_rpc_envelopes_are_rejected(self):
        bodies = [
            b'[]', b'{"jsonrpc":"1.0","id":1,"result":null}',
            b'{"jsonrpc":"2.0","id":1}',
            b'{"jsonrpc":"2.0","id":1,"result":1,"error":{}}',
            b'{"jsonrpc":"2.0","id":true,"result":null}',
            b'{"jsonrpc":"2.0","id":1,"result":NaN}',
            b'{"jsonrpc":"2.0","id":1,"id":2,"result":null}',
            b'{"jsonrpc":"2.0","id":1,"error":{"code":"bad","message":"bad"}}',
        ]
        for body in bodies:
            frame = f"Content-Length: {len(body)}\r\n\r\n".encode() + body
            with self.subTest(body=body), self.assertRaises(workload.WorkloadError):
                workload.read_frame(io.BytesIO(frame))


@unittest.skipUnless(os.name == "posix"
                     and all(hasattr(os, name) for name in ("wait4", "waitid", "WNOWAIT")),
                     "POSIX lifecycle contract")
class ProcessTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()

    def session(self, mode, timeout=2):
        artifacts = self.root / mode
        artifacts.mkdir()
        session = workload.Session([sys.executable, "-c", CHILD, mode], self.workspace,
                                   artifacts, timeout, 8, {"checkOnSave": False})
        self.addCleanup(session.close)
        return session

    def test_server_requests_notifications_and_method_errors(self):
        session = self.session("server_requests")
        self.assertEqual(session.request("test", {}), {"value": "requests handled"})
        self.assertEqual(session.notifications[0]["params"]["message"], "ready")
        session.reap(2)
        self.assertEqual(session.returncode, 0)

    def test_group_cleanup_never_signals_a_released_child_identity(self):
        session = self.session("stderr")
        self.assertEqual(session.request("test", {}), "captured")
        owned_at_signal = []
        original_killpg = os.killpg

        def guarded_killpg(group, sig):
            try:
                os.waitid(os.P_PID, session.process.pid,
                          os.WEXITED | os.WNOHANG | os.WNOWAIT)
            except ChildProcessError:
                owned_at_signal.append(False)
                return  # Never send a real signal through a potentially reused ID.
            owned_at_signal.append(True)
            original_killpg(group, sig)

        with patch.object(workload.os, "killpg", side_effect=guarded_killpg):
            session.reap(2)
            session.close()
        self.assertEqual(session.returncode, 0)
        self.assertTrue(owned_at_signal)
        self.assertTrue(all(owned_at_signal), "cleanup signalled after releasing child identity")
        with self.assertRaises(ChildProcessError):
            os.waitpid(session.process.pid, os.WNOHANG)

    def test_permission_denial_for_a_live_group_is_not_suppressed(self):
        session = self.session("stall")
        with patch.object(workload.os, "killpg", side_effect=PermissionError("denied")):
            with self.assertRaises(PermissionError):
                session._terminate_group()
        session.close()
        self.assertEqual(session.returncode, -signal.SIGKILL)

    def test_unexpected_eof_and_truncated_payload_have_failure_evidence(self):
        for mode, fragment in (("eof", "EOF"), ("malformed", "payload")):
            with self.subTest(mode=mode):
                session = self.session(mode)
                with self.assertRaisesRegex(workload.WorkloadError, fragment):
                    session.request("test", {})
                session.close()
                self.assertIsNotNone(session.returncode)
                transcript = (self.root / mode / "protocol.jsonl").read_text()
                self.assertIn('"method": "test"', transcript)

    def test_timeout_kills_and_reaps_child_and_closes_streams(self):
        session = self.session("stall", timeout=0.15)
        with self.assertRaisesRegex(workload.WorkloadError, "timeout"):
            session.request("test", {})
        session.close()
        self.assertEqual(session.returncode, -signal.SIGKILL)
        with self.assertRaises(ChildProcessError):
            os.waitpid(session.process.pid, os.WNOHANG)
        self.assertFalse(session.reader.is_alive())
        self.assertFalse(session.stderr_reader.is_alive())
        self.assertTrue(session.transcript.closed)
        self.assertTrue(session.stderr.closed)
        self.assertTrue(session.process.stdin.closed)

    def test_duplicate_response_is_not_reused(self):
        session = self.session("duplicate")
        self.assertEqual(session.request("test", {}), 42)
        with self.assertRaisesRegex(workload.WorkloadError, "duplicate"):
            session.pump(time.monotonic() + 2)

    def test_cancellation_race_accepts_success_or_only_request_cancelled(self):
        for mode in ("cancelled", "cancel_race", "internal_error"):
            with self.subTest(mode=mode):
                session = self.session(mode)
                identifier = session.begin("test", {})
                session.notify("$/cancelRequest", {"id": identifier})
                if mode == "internal_error":
                    with self.assertRaisesRegex(workload.WorkloadError, "-32603"):
                        session.finish(identifier, allow_cancel=True)
                else:
                    response = session.finish(identifier, allow_cancel=True)
                    if mode == "cancelled":
                        self.assertEqual(response["error"]["code"], -32800)
                    else:
                        self.assertEqual(response["result"]["value"], "completed before cancellation")

    def test_cleanup_kills_descendants_holding_protocol_pipes(self):
        session = self.session("descendant")
        child_pid = session.request("test", {})
        self.assertNotEqual(child_pid, session.process.pid)
        session.close()
        # EOF and joined readers prove the descendant no longer holds inherited pipes.
        self.assertFalse(session.reader.is_alive())
        self.assertFalse(session.stderr_reader.is_alive())
        self.assertEqual(session.returncode, -signal.SIGKILL)

    def test_stderr_is_drained_but_artifact_is_bounded(self):
        with patch.object(workload, "MAX_STDERR", 32):
            session = self.session("stderr")
            self.assertEqual(session.request("test", {}), "captured")
            session.reap(2)
            session.close()
            self.assertEqual((self.root / "stderr" / "stderr.log").read_bytes(), b"e" * 32)
            measurement = session.measurement()
            self.assertEqual(measurement["stderr_bytes"], 512)
            self.assertTrue(measurement["stderr_truncated"])

    def test_spawn_failure_closes_artifact_handles(self):
        artifacts = self.root / "missing"
        artifacts.mkdir()
        handles = []
        original_open = Path.open

        def tracked_open(path, *args, **kwargs):
            handle = original_open(path, *args, **kwargs)
            handles.append(handle)
            return handle

        with patch.object(Path, "open", tracked_open), self.assertRaises(FileNotFoundError):
            workload.Session([str(self.root / "does-not-exist")], self.workspace,
                             artifacts, 1, 2, {})
        self.assertEqual(len(handles), 2)
        self.assertTrue(all(handle.closed for handle in handles))

    def test_failed_pipe_setup_still_kills_and_reaps_child(self):
        artifacts = self.root / "setup-failure"
        artifacts.mkdir()
        processes = []
        original_popen = workload.subprocess.Popen

        def spawn(*args, **kwargs):
            process = original_popen(*args, **kwargs)
            processes.append(process)
            return process

        with patch.object(workload.subprocess, "Popen", spawn), \
                patch.object(workload.os, "set_blocking", side_effect=OSError("pipe setup failed")):
            with self.assertRaisesRegex(OSError, "pipe setup"):
                workload.Session([sys.executable, "-c", CHILD, "stall"], self.workspace,
                                 artifacts, 1, 2, {})
        self.assertEqual(len(processes), 1)
        self.assertEqual(processes[0].returncode, -signal.SIGKILL)
        with self.assertRaises(ChildProcessError):
            os.waitpid(processes[0].pid, os.WNOHANG)
        self.assertTrue(processes[0].stdout.closed)

    def test_notification_flood_stops_at_byte_budget(self):
        with patch.object(workload, "MAX_PROTOCOL_BYTES", 1024):
            session = self.session("flood")
            with self.assertRaisesRegex(workload.WorkloadError, "byte budget"):
                session.request("test", {})
            session.close()
        self.assertLessEqual((self.root / "flood" / "protocol.jsonl").stat().st_size, 1024)
        self.assertEqual(session.returncode, -signal.SIGKILL)


class SemanticTests(unittest.TestCase):
    def test_diagnostics_must_identify_expected_type_error_at_expected_range(self):
        diagnostic = {"code": "E0308", "severity": 1, "range": workload.TYPE_ERROR,
                      "message": "expected i32, found bool"}
        workload.check_diagnostics({"diagnostics": [diagnostic]})
        for change in ({"message": "unrelated failure"}, {"message": "expected bool, found i32"},
                       {"range": workload.ADD_DEFINITION}, {"severity": 2}, {"code": "E0425"}):
            with self.subTest(change=change), self.assertRaises(workload.WorkloadError):
                workload.check_diagnostics({"diagnostics": [{**diagnostic, **change}]})
        with self.assertRaises(workload.WorkloadError):
            workload.check_diagnostics({"diagnostics": []})

    def test_rename_rejects_missing_or_external_edits(self):
        uri = "file:///fixture/lib.rs"
        edits = [{"range": value, "newText": "sum_pair"} for value in workload.ADD_REFERENCES]
        workload.check_rename({"changes": {uri: edits}}, uri)
        for edit in ({"changes": {uri: edits[:2]}},
                     {"changes": {"file:///private.rs": edits}},
                     {"documentChanges": [{"kind": "delete", "uri": uri}]}):
            with self.subTest(edit=edit), self.assertRaises(workload.WorkloadError):
                workload.check_rename(edit, uri)

    def test_references_reject_duplicate_or_wrong_location(self):
        uri = "file:///fixture/lib.rs"
        correct = [{"uri": uri, "range": value} for value in workload.ADD_REFERENCES]
        workload.check_references(correct, uri)
        with self.assertRaises(workload.WorkloadError):
            workload.check_references([correct[0], correct[0], correct[2]], uri)
        with self.assertRaises(workload.WorkloadError):
            workload.check_references([{**value, "uri": "file:///other.rs"} for value in correct], uri)

    def test_normalization_does_not_hide_semantic_fields_or_order(self):
        workspace = Path("/owned/fixture")
        first = {"uri": workspace.as_uri() + "/lib.rs", "id": 7, "items": ["add", "other"]}
        normalized = workload.normalize(first, workspace)
        self.assertEqual(normalized["uri"], "file:///<workspace>/lib.rs")
        self.assertEqual(normalized["id"], 7)
        changed = {**normalized, "id": 8, "items": ["other", "add"]}
        self.assertEqual(workload.differences(normalized, changed), ["/id", "/items/0", "/items/1"])
        similar = {"uri": "file:///owned/fixture-other/lib.rs"}
        self.assertEqual(workload.normalize(similar, workspace), similar)

    def test_completion_rejects_wrong_inserted_identifier(self):
        item = {"label": "add", "kind": 3,
                "textEdit": {"range": workload.ADD_REFERENCES[1], "newText": "add"}}
        workload.check_completion([item])
        wrong = {**item, "textEdit": {**item["textEdit"], "newText": "add_wrong"}}
        with self.assertRaises(workload.WorkloadError):
            workload.check_completion([wrong])


class OutputSafetyTests(unittest.TestCase):
    def test_existing_output_and_reports_are_never_overwritten(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "output"
            output.mkdir()
            sentinel = output / "report.json"
            sentinel.write_text("private content")
            with self.assertRaises(workload.WorkloadError):
                workload.prepare_output(output, [], [])
            with self.assertRaises(FileExistsError):
                workload.save_json(sentinel, {"replacement": True})
            self.assertEqual(sentinel.read_text(), "private content")

    def test_output_cannot_overlap_private_or_binary_input_roots(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            private = root / "private"
            private.mkdir()
            binary = root / "binaries" / "analyzer"
            binary.parent.mkdir()
            for output, binaries, protected in (
                    (private / "output", [], [private]),
                    (root / "new", [], [root / "new" / "private"]),
                    (binary.parent / "output", [binary], [])):
                with self.subTest(output=output), self.assertRaises(workload.WorkloadError):
                    workload.prepare_output(output, binaries, protected)
                self.assertFalse(output.exists())

    @unittest.skipUnless(os.name == "posix", "symlink semantics")
    def test_symlink_output_and_private_root_alias_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            private = root / "private"
            private.mkdir()
            alias = root / "alias"
            alias.symlink_to(private, target_is_directory=True)
            with self.assertRaises(workload.WorkloadError):
                workload.prepare_output(alias, [], [])
            with self.assertRaises(workload.WorkloadError):
                workload.prepare_output(alias / "output", [], [private])
            self.assertFalse((private / "output").exists())


if __name__ == "__main__":
    unittest.main()
