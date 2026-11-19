"""Behavior and redaction tests for the forensic instrumentation."""

import inspect
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from forensics import forensic
import parser


class ForensicsTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.log = Path(self.directory.name) / "audit.jsonl"
        self.environment = patch.dict(os.environ, {
            "SQA_FORENSICS_LOG": str(self.log), "SQA_RUN_ID": "test-run"
        })
        self.environment.start()
        self.addCleanup(self.environment.stop)

    def records(self):
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]

    def test_return_and_correlated_records_without_values(self):
        secret = "private-token-123"
        result = parser.keyMiner({"password": secret}, secret)
        self.assertEqual(result, ["password", secret])
        records = self.records()
        self.assertEqual([r["event"] for r in records], ["start", "return"])
        self.assertEqual(records[0]["call_id"], records[1]["call_id"])
        self.assertEqual(records[0]["run_id"], "test-run")
        self.assertIn("+00:00", records[0]["timestamp_utc"])
        self.assertGreaterEqual(records[1]["duration_ms"], 0)
        text = self.log.read_text(encoding="utf-8")
        self.assertNotIn(secret, text)
        self.assertNotIn("password", text)

    def test_error_keeps_original_exception_and_redacts_message(self):
        error = ValueError("sensitive-exception-message")

        @forensic
        def failure(value):
            raise error

        with self.assertRaises(ValueError) as raised:
            failure("sensitive-input")
        self.assertIs(raised.exception, error)
        records = self.records()
        self.assertEqual([r["event"] for r in records], ["start", "error"])
        self.assertEqual(records[-1]["exception_type"], "ValueError")
        self.assertNotIn("sensitive", self.log.read_text(encoding="utf-8"))

    def test_generator_is_lazy_and_records_exhaustion(self):
        self.assertTrue(inspect.isgeneratorfunction(parser.getValuesRecursively))
        values = parser.getValuesRecursively({"one": [1, {"two": 2}]})
        self.assertEqual(self.records(), [])
        self.assertEqual(list(values), [1, 2])
        records = self.records()
        self.assertEqual([r["event"] for r in records], ["start", "return"])
        self.assertEqual(records[-1]["yielded_count"], 2)
        self.assertEqual(records[-1]["outcome"], "exhausted")

    def test_generator_close_records_partial_execution(self):
        values = parser.getValuesRecursively([1, 2])
        self.assertEqual(next(values), 1)
        values.close()
        records = self.records()
        self.assertEqual([r["event"] for r in records], ["start", "return"])
        self.assertEqual(records[-1]["yielded_count"], 1)
        self.assertEqual(records[-1]["outcome"], "closed")

    def test_generator_send_throw_and_return_protocol(self):
        @forensic
        def conversation():
            reply = yield "ready"
            try:
                yield reply
            except ValueError:
                yield "handled"
            return 42

        generator = conversation()
        self.assertEqual(next(generator), "ready")
        self.assertEqual(generator.send("sent"), "sent")
        self.assertEqual(generator.throw(ValueError("message")), "handled")
        with self.assertRaises(StopIteration) as done:
            next(generator)
        self.assertEqual(done.exception.value, 42)
        self.assertEqual(self.records()[-1]["yielded_count"], 3)

    def test_generator_error_is_observed_when_iterated(self):
        @forensic
        def broken():
            yield 1
            raise RuntimeError("do-not-record")

        generator = broken()
        self.assertEqual(next(generator), 1)
        with self.assertRaises(RuntimeError):
            next(generator)
        self.assertEqual(self.records()[-1]["event"], "error")
        self.assertEqual(self.records()[-1]["exception_type"], "RuntimeError")
        self.assertNotIn("do-not-record", self.log.read_text(encoding="utf-8"))

    def test_suspended_generator_does_not_suppress_another_call(self):
        first = parser.getValuesRecursively([1, 2])
        self.assertEqual(next(first), 1)
        self.assertEqual(list(parser.getValuesRecursively([3])), [3])
        first.close()
        starts = [r for r in self.records() if r["event"] == "start"]
        self.assertEqual(len(starts), 2)
        self.assertNotEqual(starts[0]["call_id"], starts[1]["call_id"])

    def test_logging_failure_does_not_change_return(self):
        # A directory cannot be opened as an append-only text file.
        with patch.dict(os.environ, {"SQA_FORENSICS_LOG": self.directory.name}):
            self.assertEqual(parser.keyMiner({"key": 7}, 7), ["key", 7])

    def test_unconfigured_logging_writes_nothing(self):
        with patch.dict(os.environ, {"SQA_FORENSICS_LOG": ""}):
            self.assertEqual(list(parser.getValuesRecursively([1, 2])), [1, 2])
            self.assertFalse(parser.checkIfWeirdYAML("pod.yaml"))
        self.assertEqual(self.records(), [])


if __name__ == "__main__":
    unittest.main()
