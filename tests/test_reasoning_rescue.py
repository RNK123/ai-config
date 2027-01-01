#!/usr/bin/env python3
"""Targeted regression tests for reasoning-only response rescue in bench."""

from __future__ import annotations

import pathlib
import sys
import unittest
from unittest import mock

SRC_DIR = pathlib.Path(__file__).resolve().parents[1] / "free-router" / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import bench


class _FakeClient:
    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = []

    def call(self, model, prompt, max_tokens, tools=None, reasoning_effort=None):
        self.calls.append({
            "model": model,
            "prompt": prompt,
            "max_tokens": max_tokens,
            "tools": tools,
            "reasoning_effort": reasoning_effort,
        })
        if not self._responses:
            raise RuntimeError("no more fake responses")
        return self._responses.pop(0)


class ReasoningTextTests(unittest.TestCase):
    def test_recognizes_reasoning_content(self):
        self.assertEqual(bench._reasoning_text({"reasoning_content": "  think  "}), "  think  ")

    def test_recognizes_reasoning(self):
        self.assertEqual(bench._reasoning_text({"reasoning": "r"}), "r")

    def test_prefers_reasoning_content(self):
        self.assertEqual(bench._reasoning_text({"reasoning_content": "a", "reasoning": "b"}), "a")

    def test_ignores_empty_none_nondict(self):
        self.assertEqual(bench._reasoning_text({}), "")
        self.assertEqual(bench._reasoning_text({"reasoning_content": ""}), "")
        self.assertEqual(bench._reasoning_text({"reasoning_content": None}), "")
        self.assertEqual(bench._reasoning_text(None), "")
        self.assertEqual(bench._reasoning_text("x"), "")
        self.assertEqual(bench._reasoning_text([]), "")


class ReasoningRescueTests(unittest.TestCase):
    def test_content_filled_single_call(self):
        resp = {"ok": True, "deferred": False, "msg": {"content": "code", "reasoning": "x"}, "latency_s": 1.0}
        client = _FakeClient([resp])
        out = bench._call_with_reasoning_rescue(client, "m", "p", 1024)
        self.assertIs(out, resp)
        self.assertEqual(len(client.calls), 1)

    def test_empty_content_with_reasoning_retries_and_returns_second(self):
        r1 = {"ok": True, "deferred": False, "msg": {"content": "", "reasoning": "thinking"}, "latency_s": 1.0}
        r2 = {"ok": True, "deferred": False, "msg": {"content": "fixed code", "reasoning": ""}, "latency_s": 2.0}
        client = _FakeClient([r1, r2])
        out = bench._call_with_reasoning_rescue(client, "m", "p", 1024, tools=[{"t": 1}])
        self.assertIs(out, r2)
        self.assertEqual(len(client.calls), 2)
        c2 = client.calls[1]
        self.assertEqual(c2["reasoning_effort"], "low")
        self.assertGreaterEqual(c2["max_tokens"], 8192)
        self.assertEqual(c2["tools"], [{"t": 1}])

    def test_empty_content_no_reasoning_single_call(self):
        r1 = {"ok": True, "deferred": False, "msg": {"content": "", "reasoning": ""}, "latency_s": 1.0}
        client = _FakeClient([r1])
        out = bench._call_with_reasoning_rescue(client, "m", "p", 1024)
        self.assertIs(out, r1)
        self.assertEqual(len(client.calls), 1)

    def test_second_call_fails_returns_first(self):
        r1 = {"ok": True, "deferred": False, "msg": {"content": "", "reasoning": "thinking"}, "latency_s": 1.0}
        r2 = {"ok": False, "deferred": False, "msg": {}, "err": "boom", "latency_s": 0.5}
        client = _FakeClient([r1, r2])
        out = bench._call_with_reasoning_rescue(client, "m", "p", 1024)
        self.assertIs(out, r1)
        self.assertEqual(len(client.calls), 2)

    def test_deferred_first_returns_immediately(self):
        r1 = {"ok": False, "deferred": True, "msg": {}, "defer_reason": "x", "latency_s": 0.0}
        client = _FakeClient([r1])
        out = bench._call_with_reasoning_rescue(client, "m", "p", 1024)
        self.assertIs(out, r1)
        self.assertEqual(len(client.calls), 1)

    def test_failed_first_returns_immediately(self):
        r1 = {"ok": False, "deferred": False, "msg": {}, "err": "http_404", "latency_s": 0.5}
        client = _FakeClient([r1])
        self.assertIs(bench._call_with_reasoning_rescue(client, "m", "p", 1024), r1)


if __name__ == "__main__":
    unittest.main()
