#!/usr/bin/env python3
"""Unit tests for free-router reliability scoring, cooldown escalation, and SSE streaming."""

from __future__ import annotations

import io
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

_REPO_SRC = Path(__file__).resolve().parents[1] / "free-router" / "src"
_LIVE_SRC = Path.home() / ".gemini" / "config" / "free-router"
_ENV_SRC = os.environ.get("FREE_ROUTER_SRC")
if _ENV_SRC:
    sys.path.insert(0, _ENV_SRC)
elif _LIVE_SRC.exists():
    sys.path.insert(0, str(_LIVE_SRC))
else:
    sys.path.insert(0, str(_REPO_SRC))

import router  # noqa: E402
import server  # noqa: E402


class FakeResp:
    def __init__(self, lines: list[bytes], content_type: str = "text/event-stream", clock: list[float] | None = None, step_s: float = 0.0):
        self._lines = list(lines)
        self._idx = 0
        self.headers = {"Content-Type": content_type}
        self.status = 200
        self.fp = None
        self._clock = clock
        self._step_s = step_s

    def readline(self) -> bytes:
        if self._clock is not None and self._step_s:
            self._clock[0] += self._step_s
        if self._idx >= len(self._lines):
            return b""
        val = self._lines[self._idx]
        self._idx += 1
        return val

    def read(self, _n: int = -1) -> bytes:
        if self._idx >= len(self._lines):
            return b""
        out = b"".join(self._lines[self._idx :])
        self._idx = len(self._lines)
        return out

    def __enter__(self) -> FakeResp:
        return self

    def __exit__(self, *_args) -> bool:
        return False


class RouterReliabilityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.st = self.tmp / "router-state.json"
        self.lk = self.tmp / "router-state.lock"

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_reliability_beats_lru_and_preserves_healthy_spread(self) -> None:
        now = 1_700_000_000.0
        state = router._empty_state()
        state["stats"]["tokenlab/broken"] = {"ok": 2, "err": 28, "avg_s": 14.0, "last_ok": now - 5000}
        state["model_failures"]["tokenlab/broken"] = 1
        state["last_used"]["tokenlab/broken"] = now - 4000

        state["stats"]["opencode-go/flaky"] = {"ok": 0, "err": 2, "avg_s": 0.0, "last_ok": 0.0}
        state["model_failures"]["opencode-go/flaky"] = 1
        state["last_used"]["opencode-go/flaky"] = now - 3000

        state["stats"]["apinex/mid"] = {"ok": 18, "err": 8, "avg_s": 20.0, "last_ok": now - 100}
        state["last_used"]["apinex/mid"] = now - 2000

        state["stats"]["infron/good"] = {"ok": 34, "err": 0, "avg_s": 12.0, "last_ok": now - 10}
        state["last_used"]["infron/good"] = now - 10

        self.st.write_text(json.dumps(state))

        primaries = [
            "tokenlab/broken",
            "opencode-go/flaky",
            "apinex/mid",
            "infron/good",
            "opencode-go/brandnew",
        ]
        plan, claimed = router.plan_and_claim_first(
            primaries, [], {}, state_path=self.st, lock_path=self.lk, now=now, quota_snapshot={}
        )
        ordered = [lbl for lbl, _, _ in plan]
        self.assertEqual(
            ordered,
            ["opencode-go/brandnew", "infron/good", "apinex/mid", "opencode-go/flaky", "tokenlab/broken"],
        )
        self.assertEqual(claimed, "opencode-go/brandnew")

    def test_fallback_preserves_order_for_healthy_demotes_broken(self) -> None:
        now = 1_700_000_000.0
        state = router._empty_state()
        state["stats"]["tokenlab/bad_fb"] = {"ok": 1, "err": 15, "avg_s": 10.0, "last_ok": now - 5000}
        self.st.write_text(json.dumps(state))

        plan, _ = router.plan_and_claim_first(
            [],
            ["tokenlab/bad_fb", "apinex/fb1", "infron/fb2"],
            {},
            state_path=self.st,
            lock_path=self.lk,
            now=now,
            quota_snapshot={},
        )
        self.assertEqual([lbl for lbl, _, _ in plan], ["apinex/fb1", "infron/fb2", "tokenlab/bad_fb"])

    def test_streak_gradual_decay_on_success(self) -> None:
        now = 1_700_000_000.0
        for i in range(5):
            router.record_failure(
                "prov/m", "timeout", kind="timeout", state_path=self.st, lock_path=self.lk, now=now + i
            )
        self.assertEqual(json.loads(self.st.read_text())["model_failures"]["prov/m"], 5)

        router.record_success("prov/m", 2.0, state_path=self.st, lock_path=self.lk, now=now + 10)
        self.assertEqual(json.loads(self.st.read_text())["model_failures"]["prov/m"], 2)

        router.record_success("prov/m", 2.0, state_path=self.st, lock_path=self.lk, now=now + 20)
        self.assertEqual(json.loads(self.st.read_text())["model_failures"]["prov/m"], 1)

        router.record_success("prov/m", 2.0, state_path=self.st, lock_path=self.lk, now=now + 30)
        self.assertNotIn("prov/m", json.loads(self.st.read_text())["model_failures"])

    def test_cooldown_escalation_and_chronic_floor(self) -> None:
        now = 1_700_000_000.0
        state = router._empty_state()
        state["stats"]["prov/normal"] = {"ok": 20, "err": 0, "avg_s": 5.0, "last_ok": now}
        state["stats"]["prov/chronic"] = {"ok": 2, "err": 28, "avg_s": 14.0, "last_ok": now - 1000}
        self.st.write_text(json.dumps(state))

        expected = [90.0, 180.0, 360.0, 720.0, 1440.0, 1800.0, 1800.0]
        for i, exp_cd in enumerate(expected):
            t = now + i * 2000
            router.record_failure(
                "prov/normal", "timeout", kind="timeout", state_path=self.st, lock_path=self.lk, now=t
            )
            cd = json.loads(self.st.read_text())["model_cooldowns"]["prov/normal"]["until"] - t
            self.assertAlmostEqual(cd, exp_cd, delta=0.2)

        router.record_failure("prov/chronic", "timeout", kind="timeout", state_path=self.st, lock_path=self.lk, now=now)
        cd1 = json.loads(self.st.read_text())["model_cooldowns"]["prov/chronic"]["until"] - now
        self.assertAlmostEqual(cd1, 900.0, delta=0.2)

        router.record_failure(
            "prov/chronic", "timeout", kind="timeout", state_path=self.st, lock_path=self.lk, now=now + 1000
        )
        cd2 = json.loads(self.st.read_text())["model_cooldowns"]["prov/chronic"]["until"] - (now + 1000)
        self.assertAlmostEqual(cd2, 1800.0, delta=0.2)


class ServerStreamingTests(unittest.TestCase):
    def test_sse_parsing_with_reasoning_usage_and_keepalive(self) -> None:
        lines = [
            b": OPENROUTER PROCESSING\n",
            b"\n",
            b'data: {"choices":[{"delta":{"reasoning_content":"think "}}]}\n',
            b'data: {"choices":[{"delta":{"content":"Hello "}}]}\n',
            b'data: {"choices":[{"delta":{"content":"world"}}],"usage":{"prompt_tokens":100,"completion_tokens":20}}\n',
            b"data: [DONE]\n",
        ]
        resp = FakeResp(lines)
        data = server._read_openai_sse_with_deadline(resp, time.monotonic() + 30.0, 30, 10, "m1")
        self.assertEqual(data["choices"][0]["message"]["content"], "Hello world")
        self.assertEqual(data["choices"][0]["message"]["reasoning_content"], "think ")
        self.assertEqual(data["usage"]["prompt_tokens"], 100)

    def test_sse_non_stream_json_fallback(self) -> None:
        body = json.dumps({"choices": [{"message": {"content": "plain json"}}]}).encode()
        resp = FakeResp([body], content_type="application/json")
        data = server._read_openai_sse_with_deadline(resp, time.monotonic() + 30.0, 30, 10, "m1")
        self.assertEqual(data["choices"][0]["message"]["content"], "plain json")

    def test_sse_midstream_error(self) -> None:
        lines = [b'data: {"error":{"message":"rate limit hit","code":429}}\n']
        resp = FakeResp(lines)
        with self.assertRaises(server.LLMCallError) as ctx:
            server._read_openai_sse_with_deadline(resp, time.monotonic() + 30.0, 30, 10, "m1")
        self.assertEqual(ctx.exception.kind, "rate_limit")

    def test_sse_ttft_timeout_fires_before_total_timeout(self) -> None:
        clock = [1000.0]
        resp = FakeResp([b": ping\n"] * 20, clock=clock, step_s=3.0)
        with mock.patch("server.time.monotonic", side_effect=lambda: clock[0]):
            with self.assertRaises(TimeoutError) as ctx:
                server._read_openai_sse_with_deadline(resp, 1050.0, 50, 10, "m1")
        self.assertIn("TTFT timeout", str(ctx.exception))
        self.assertLess(clock[0] - 1000.0, 20.0)

    def test_sse_content_ttft_timeout_aborts_runaway_reasoning(self) -> None:
        clock = [1000.0]
        rline = b'data: {"choices":[{"delta":{"reasoning_content":"still thinking... "}}]}\n'
        resp = FakeResp([rline] * 25, clock=clock, step_s=2.0)
        with mock.patch("server.time.monotonic", side_effect=lambda: clock[0]):
            with self.assertRaises(TimeoutError) as ctx:
                server._read_openai_sse_with_deadline(resp, 1050.0, 50, 10, "m1", require_content=True)
        self.assertIn("Content TTFT timeout", str(ctx.exception))
        # Default content_ttft_timeout is ttft_timeout + 20s (=30s), well before 50s wall-clock
        self.assertGreaterEqual(clock[0] - 1000.0, 30.0)
        self.assertLess(clock[0] - 1000.0, 40.0)

        # Explicit content_ttft_timeout override (e.g. 45s on 50s attempt) lets 34s reasoning finish once content arrives
        clock_ok = [1000.0]
        cline = b'data: {"choices":[{"delta":{"content":"final answer"}}]}\n'
        resp_ok = FakeResp([rline] * 17 + [cline, b"data: [DONE]\n"], clock=clock_ok, step_s=2.0)
        with mock.patch("server.time.monotonic", side_effect=lambda: clock_ok[0]):
            data_ok = server._read_openai_sse_with_deadline(
                resp_ok, 1050.0, 50, 25, "m1", require_content=True, content_ttft_timeout=45.0
            )
        self.assertEqual(data_ok["choices"][0]["message"]["content"], "final answer")

        # With require_content=False, reasoning-only stream finishes cleanly before req_deadline
        clock2 = [1000.0]
        resp2 = FakeResp([rline] * 10 + [b"data: [DONE]\n"], clock=clock2, step_s=2.0)
        with mock.patch("server.time.monotonic", side_effect=lambda: clock2[0]):
            data = server._read_openai_sse_with_deadline(resp2, 1050.0, 50, 10, "m1", require_content=False)
        self.assertIn("still thinking", data["choices"][0]["message"]["reasoning_content"])

    def test_http_400_retries_without_reasoning_effort_and_stream(self) -> None:
        seen_payloads = []

        def fake_urlopen(req, timeout=None):
            p = json.loads(req.data.decode())
            seen_payloads.append(p)
            if "reasoning_effort" in p:
                raise urllib.error.HTTPError(
                    req.full_url, 400, "Bad Request", {},
                    io.BytesIO(b'{"error":"Unknown field reasoning_effort"}'),
                )
            if p.get("stream"):
                raise urllib.error.HTTPError(
                    req.full_url, 400, "Bad Request", {},
                    io.BytesIO(b'{"error":"stream is not supported"}'),
                )
            return FakeResp(
                [json.dumps({"choices": [{"message": {"content": "recovered"}}]}).encode()],
                content_type="application/json",
            )

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            out = server._call_openai_once(
                "http://127.0.0.1:11434/v1", "local", "test-model",
                [{"role": "user", "content": "hi"}], 2048, 30,
                cfg={"DEEPSEEK_STREAM": "1"}, ttft_timeout=10, reasoning_effort="low",
            )
        self.assertEqual(out, "recovered")
        self.assertEqual(len(seen_payloads), 3)
        self.assertIn("reasoning_effort", seen_payloads[0])
        self.assertNotIn("reasoning_effort", seen_payloads[1])
        self.assertTrue(seen_payloads[1].get("stream"))
        self.assertNotIn("stream", seen_payloads[2])

    def test_call_openai_http_passes_ttft_and_reasoning_effort(self) -> None:
        captured: list[dict] = []

        def fake_call_once(*_args, **kwargs):
            captured.append(kwargs)
            return "ok"

        cfg = {
            "DEEPSEEK_TIMEOUT": "50",
            "DEEPSEEK_TOTAL_TIMEOUT": "145",
            "DEEPSEEK_SMART_ROUTING": "0",
        }
        pool = ([("http://127.0.0.1:11434/v1", "local", "m1", "local/m1")], [])
        with (
            mock.patch.object(server, "_resolve_http_pools", return_value=pool),
            mock.patch.object(server, "load_opencode_providers", return_value={}),
            mock.patch.object(server, "_call_openai_once", side_effect=fake_call_once),
        ):
            server.call_openai_http([{"role": "user", "content": "hi"}], 4096, cfg, reasoning_effort="low")
            server.call_openai_http(
                [{"role": "user", "content": "hi"}], 4096, cfg,
                per_attempt_timeout_override=90, reasoning_effort="low",
            )
        self.assertEqual(captured[0]["ttft_timeout"], 25)
        self.assertEqual(captured[0]["content_ttft_timeout"], 45)
        self.assertEqual(captured[0]["reasoning_effort"], "low")
        self.assertEqual(captured[1]["ttft_timeout"], 40)
        self.assertEqual(captured[1]["content_ttft_timeout"], 70)
        self.assertEqual(captured[1]["reasoning_effort"], "low")

    def test_call_openai_http_skips_fallback_when_remaining_below_min_budget(self) -> None:
        clock = [1000.0]
        attempted: list[str] = []

        def fake_call_once(_base, _key, model, *_args, **_kwargs):
            attempted.append(model)
            # First attempt consumes 133s out of 145s, leaving only 12s (< 18s min_remaining)
            clock[0] += 133.0
            raise server.LLMCallError("timeout", kind="timeout")

        cfg = {
            "DEEPSEEK_TIMEOUT": "50",
            "DEEPSEEK_TOTAL_TIMEOUT": "145",
            "DEEPSEEK_SMART_ROUTING": "0",
        }
        pool = (
            [
                ("http://127.0.0.1:11434/v1", "local", "m1", "local/m1"),
                ("http://127.0.0.1:11434/v1", "local", "m2", "local/m2"),
            ],
            [],
        )
        with (
            mock.patch("server.time.monotonic", side_effect=lambda: clock[0]),
            mock.patch.object(server, "_resolve_http_pools", return_value=pool),
            mock.patch.object(server, "load_opencode_providers", return_value={}),
            mock.patch.object(server, "_call_openai_once", side_effect=fake_call_once),
        ):
            with self.assertRaises(RuntimeError) as ctx:
                server.call_openai_http([{"role": "user", "content": "hi"}], 4096, cfg)
        self.assertEqual(attempted, ["m1"])
        self.assertIn("Budget global (145s) atteint avant local/m2", str(ctx.exception))

    def test_runaway_reasoning_models_clamp_low_to_none_and_send_none(self) -> None:
        seen_payloads: list[dict] = []

        def fake_urlopen(req, timeout=0):
            seen_payloads.append(json.loads(req.data.decode("utf-8")))
            return FakeResp(
                [json.dumps({"choices": [{"message": {"content": "ok"}}]}).encode("utf-8")],
                content_type="application/json",
            )

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            out1 = server._call_openai_once(
                "https://opencode.ai/zen/go/v1",
                "real-key",
                "hy4-flash",
                [{"role": "user", "content": "hi"}],
                2048,
                30,
                allow_reasoning_fallback=False,
                cfg={"DEEPSEEK_STREAM": "0"},
                provider_name="opencode-go",
                reasoning_effort="low",
            )
            out2 = server._call_openai_once(
                "https://opencode.ai/zen/go/v1",
                "real-key",
                "mimo-v2.6-flash",
                [{"role": "user", "content": "hi"}],
                2048,
                30,
                allow_reasoning_fallback=False,
                cfg={"DEEPSEEK_STREAM": "0"},
                provider_name="opencode-go",
                reasoning_effort="low",
            )
            out3 = server._call_openai_once(
                "https://opencode.ai/zen/go/v1",
                "real-key",
                "deepseek-v4.1-flash",
                [{"role": "user", "content": "hi"}],
                2048,
                30,
                allow_reasoning_fallback=False,
                cfg={"DEEPSEEK_STREAM": "0"},
                provider_name="opencode-go",
                reasoning_effort="none",
            )
            out4 = server._call_openai_once(
                "https://opencode.ai/zen/go/v1",
                "real-key",
                "deepseek-v4.1-flash",
                [{"role": "user", "content": "hi"}],
                2048,
                30,
                allow_reasoning_fallback=False,
                cfg={"DEEPSEEK_STREAM": "0"},
                provider_name="opencode-go",
                reasoning_effort="off",
            )
        self.assertEqual((out1, out2, out3, out4), ("ok", "ok", "ok", "ok"))
        self.assertEqual(seen_payloads[0].get("reasoning_effort"), "none")
        self.assertEqual(seen_payloads[1].get("reasoning_effort"), "none")
        self.assertEqual(seen_payloads[2].get("reasoning_effort"), "none")
        self.assertNotIn("reasoning_effort", seen_payloads[3])

    def test_empty_reasoning_retries_with_none_and_downgrades_400_to_minimal(self) -> None:
        seen_payloads: list[dict] = []

        def fake_urlopen(req, timeout=0):
            body = json.loads(req.data.decode("utf-8"))
            seen_payloads.append(body)
            eff = body.get("reasoning_effort")
            if eff == "low":
                return FakeResp(
                    [json.dumps({
                        "choices": [{"message": {"content": "", "reasoning_content": "long thought..."}}],
                        "usage": {"prompt_tokens": 100, "completion_tokens": 2048},
                    }).encode("utf-8")],
                    content_type="application/json",
                )
            if eff == "none":
                raise urllib.error.HTTPError(
                    req.full_url,
                    400,
                    "Bad Request",
                    {},
                    io.BytesIO(b'{"error":{"message":"reasoning_effort \'none\' is not supported. Supported values: [minimal, low, medium]"}}'),
                )
            return FakeResp(
                [json.dumps({
                    "choices": [{"message": {"content": "final answer"}}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 50},
                }).encode("utf-8")],
                content_type="application/json",
            )

        usage: dict[str, int] = {}
        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            out = server._call_openai_once(
                "https://opencode.ai/zen/go/v1",
                "real-key",
                "muse-ember-1.1",
                [{"role": "user", "content": "hi"}],
                2048,
                50,
                allow_reasoning_fallback=False,
                cfg={"DEEPSEEK_STREAM": "0"},
                provider_name="opencode-go",
                usage_out=usage,
                reasoning_effort="low",
            )
        self.assertEqual(out, "final answer")
        self.assertEqual([p.get("reasoning_effort") for p in seen_payloads], ["low", "none", "minimal"])
        self.assertEqual(usage, {"in": 200, "out": 2098})

    def test_empty_reasoning_does_not_loop_back_to_low_when_only_low_supported(self) -> None:
        seen_payloads: list[dict] = []

        def fake_urlopen(req, timeout=0):
            body = json.loads(req.data.decode("utf-8"))
            seen_payloads.append(body)
            if body.get("reasoning_effort") == "low":
                return FakeResp(
                    [json.dumps({
                        "choices": [{"message": {"content": "", "reasoning_content": "exhausted thinking"}}],
                    }).encode("utf-8")],
                    content_type="application/json",
                )
            raise urllib.error.HTTPError(
                req.full_url,
                400,
                "Bad Request",
                {},
                io.BytesIO(b'{"error":{"message":"does not support reasoning_effort=\'none\'; supported values: low, medium, high."}}'),
            )

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            with self.assertRaises(server.LLMCallError) as ctx:
                server._call_openai_once(
                    "https://opencode.ai/zen/go/v1",
                    "real-key",
                    "iceman-contributor-free",
                    [{"role": "user", "content": "hi"}],
                    2048,
                    50,
                    allow_reasoning_fallback=False,
                    cfg={"DEEPSEEK_STREAM": "0"},
                    provider_name="opencode-go",
                    reasoning_effort="low",
                )
        self.assertEqual(ctx.exception.kind, "empty")
        self.assertEqual([p.get("reasoning_effort") for p in seen_payloads], ["low", "none"])


if __name__ == "__main__":
    unittest.main()
