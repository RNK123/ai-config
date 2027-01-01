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
elif _REPO_SRC.exists():
    sys.path.insert(0, str(_REPO_SRC))
else:
    sys.path.insert(0, str(_LIVE_SRC))

import bench  # noqa: E402
import benchmarks  # noqa: E402
import catalog  # noqa: E402
import common  # noqa: E402
import opencode_catalog  # noqa: E402
import optimize  # noqa: E402
import qualify  # noqa: E402
import quota  # noqa: E402
import router  # noqa: E402
import server  # noqa: E402
import symbiosis  # noqa: E402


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

        state["stats"]["infron/good:free"] = {"ok": 34, "err": 0, "avg_s": 12.0, "last_ok": now - 10}
        state["last_used"]["infron/good:free"] = now - 10

        self.st.write_text(json.dumps(state))

        primaries = [
            "tokenlab/broken",
            "opencode-go/flaky",
            "apinex/mid",
            "infron/good:free",
            "opencode-go/brandnew",
        ]
        plan, claimed = router.plan_and_claim_first(
            primaries, [], {}, state_path=self.st, lock_path=self.lk, now=now, quota_snapshot={}
        )
        ordered = [lbl for lbl, _, _ in plan]
        self.assertEqual(
            ordered,
            ["opencode-go/brandnew", "infron/good:free", "apinex/mid", "opencode-go/flaky", "tokenlab/broken"],
        )
        self.assertEqual(claimed, "opencode-go/brandnew")

    def test_fallback_preserves_order_for_healthy_demotes_broken(self) -> None:
        now = 1_700_000_000.0
        state = router._empty_state()
        state["stats"]["tokenlab/bad_fb"] = {"ok": 1, "err": 15, "avg_s": 10.0, "last_ok": now - 5000}
        self.st.write_text(json.dumps(state))

        plan, _ = router.plan_and_claim_first(
            [],
            ["tokenlab/bad_fb", "groq/fb1", "infron/fb2:free"],
            {},
            state_path=self.st,
            lock_path=self.lk,
            now=now,
            quota_snapshot={},
        )
        self.assertEqual([lbl for lbl, _, _ in plan], ["groq/fb1", "infron/fb2:free", "tokenlab/bad_fb"])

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

    def test_transient_failure_recovers_after_decay_window_without_starvation(self) -> None:
        now = 1_700_000_000.0
        router.record_success("opencode-go/beam-contributor", 3.0, state_path=self.st, lock_path=self.lk, now=now)
        router.record_success("opencode-go/glm-5.3", 4.0, state_path=self.st, lock_path=self.lk, now=now)
        # Single transient timeout on glm-5.3
        router.record_failure("opencode-go/glm-5.3", "timeout", kind="timeout", state_path=self.st, lock_path=self.lk, now=now + 10)
        # Chronic model with 2 ok / 28 err
        state = json.loads(self.st.read_text())
        state["stats"]["tokenlab/ChronicBad"] = {"ok": 2, "err": 28, "avg_s": 15.0, "last_ok": now - 1000, "last_err": now + 10}
        state["model_failures"]["tokenlab/ChronicBad"] = 1
        self.st.write_text(json.dumps(state))

        # 5 min later (cooldown expired, still inside 30m decay window): beam-contributor leads ahead of glm-5.3
        plan_early, _ = router.plan_and_claim_first(
            ["opencode-go/glm-5.3", "opencode-go/beam-contributor", "tokenlab/ChronicBad"],
            [],
            state_path=self.st,
            lock_path=self.lk,
            now=now + 300,
        )
        self.assertEqual(plan_early[0][0], "opencode-go/beam-contributor")

        # 35 min later (past 30m decay window): glm-5.3 recovers to tier 0 and beats recently-used beam-contributor,
        # while chronically broken 2/30 model remains demoted behind both.
        plan_recovered, _ = router.plan_and_claim_first(
            ["opencode-go/glm-5.3", "opencode-go/beam-contributor", "tokenlab/ChronicBad"],
            [],
            state_path=self.st,
            lock_path=self.lk,
            now=now + 10 + router.FAILURE_STREAK_DECAY_S + 300,
        )
        self.assertEqual(plan_recovered[0][0], "opencode-go/glm-5.3")
        self.assertEqual(plan_recovered[-1][0], "tokenlab/ChronicBad")

        # 65 min later (past 60m prune window): stale streak=1 is pruned from state file automatically
        router.plan_and_claim_first(
            ["opencode-go/glm-5.3", "opencode-go/beam-contributor"],
            [],
            state_path=self.st,
            lock_path=self.lk,
            now=now + 10 + router.FAILURE_STREAK_PRUNE_S + 300,
        )
        pruned_state = json.loads(self.st.read_text())
        self.assertNotIn("opencode-go/glm-5.3", pruned_state["model_failures"])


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
            "DEEPSEEK_TIMEOUT": "75",
            "DEEPSEEK_TOTAL_TIMEOUT": "180",
            "DEEPSEEK_SMART_ROUTING": "0",
        }
        pool = ([("http://127.0.0.1:11434/v1", "local", "m1", "local/m1")], [])
        with (
            tempfile.TemporaryDirectory() as td,
            mock.patch.object(router, "STATE_DIR", Path(td)),
            mock.patch.object(server, "_resolve_http_pools", return_value=pool),
            mock.patch.object(server, "load_opencode_providers", return_value={}),
            mock.patch.object(server, "_call_openai_once", side_effect=fake_call_once),
        ):
            server.call_openai_http([{"role": "user", "content": "hi"}], 4096, cfg, reasoning_effort="low")
            server.call_openai_http(
                [{"role": "user", "content": "hi"}], 4096, cfg,
                per_attempt_timeout_override=90, reasoning_effort="low",
            )
        self.assertEqual(captured[0]["ttft_timeout"], 35)
        self.assertEqual(captured[0]["content_ttft_timeout"], 25)
        self.assertEqual(captured[0]["reasoning_effort"], "low")
        self.assertEqual(captured[1]["ttft_timeout"], 45)
        self.assertEqual(captured[1]["content_ttft_timeout"], 30)
        self.assertEqual(captured[1]["reasoning_effort"], "low")

    def test_stream_options_stripped_on_400_and_timeout_env_loaded(self) -> None:
        seen_payloads: list[dict] = []

        def fake_urlopen(req, timeout=None):
            p = json.loads(req.data.decode("utf-8"))
            seen_payloads.append(p)
            if "stream_options" in p:
                raise urllib.error.HTTPError(
                    req.full_url, 400, "Bad Request", {},
                    io.BytesIO(b'{"error":"Unknown field stream_options"}'),
                )
            return FakeResp([
                b'data: {"choices":[{"delta":{"content":"ok"}}]}\n',
                b'data: [DONE]\n',
            ])

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            out = server._call_openai_once(
                "http://127.0.0.1:11434/v1", "local", "test-model",
                [{"role": "user", "content": "hi"}], 2048, 30,
                cfg={"DEEPSEEK_STREAM": "1"}, ttft_timeout=15,
            )
        self.assertEqual(out, "ok")
        self.assertEqual(len(seen_payloads), 2)
        self.assertEqual(seen_payloads[0].get("stream_options"), {"include_usage": True})
        self.assertTrue(seen_payloads[1].get("stream"))
        self.assertNotIn("stream_options", seen_payloads[1])

        with tempfile.TemporaryDirectory() as td:
            env_f = Path(td) / "free-router.env"
            env_f.write_text(
                "DEEPSEEK_TTFT_TIMEOUT=42\n"
                "DEEPSEEK_CONTENT_TTFT_TIMEOUT=68\n"
                "DEEPSEEK_ROUTEWAY_PRIMARY_RPD=150\n",
                encoding="utf-8",
            )
            with mock.patch.object(server, "ENV_PATH", env_f), mock.patch.object(server, "discover_local_provider_keys", return_value={}):
                loaded = server.load_config()
        self.assertEqual(loaded["DEEPSEEK_TTFT_TIMEOUT"], "42")
        self.assertEqual(loaded["DEEPSEEK_CONTENT_TTFT_TIMEOUT"], "68")
        self.assertEqual(loaded["DEEPSEEK_ROUTEWAY_PRIMARY_RPD"], "150")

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
            tempfile.TemporaryDirectory() as td,
            mock.patch.object(router, "STATE_DIR", Path(td)),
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

    def test_is_degenerate_repetition_catches_multiline_and_counter_loops_without_false_positives(self) -> None:
        # 1. Single-line exact loop (including blank-line separated)
        single_line = "Let me double-check the exact routing order in optimize.py."
        self.assertTrue(server._is_degenerate_repetition("\n\n".join([single_line] * 12)))
        self.assertFalse(server._is_degenerate_repetition("\n".join([single_line] * 11)))

        # 2. Multi-line exact block loops (>= 6 consecutive repeats)
        block2 = "Checking optimize.py primary routing bucket ordering.\nReviewing fallback chain priority."
        self.assertTrue(server._is_degenerate_repetition("\n\n".join([block2] * 6)))
        self.assertFalse(server._is_degenerate_repetition("\n\n".join([block2] * 5)))

        block3 = (
            "Step A: Inspect free-router/src/server.py line 573\n"
            "Step B: Verify repetition detector threshold\n"
            "Step C: Confirm fallback model retry"
        )
        self.assertTrue(server._is_degenerate_repetition("\n".join([block3] * 6)))

        # 3. Incrementing-counter periodic multi-line block loop (>= 10 repeats,
        #    verbatim substantive line >= 24 chars, >= 45% coverage, with intro & truncated tail)
        counter_blocks = ["Brief analysis intro line one.", "Brief analysis intro line two."]
        for idx in range(1, 12):
            counter_blocks.append(f"### Iteration {idx}")
            counter_blocks.append("Wait, let me verify the exact line numbers in free-router/src/optimize.py.")
        counter_blocks.append("### Iteration 12")
        counter_blocks.append("Wait, let me verif")  # truncated mid-line at max_tokens
        self.assertTrue(server._is_degenerate_repetition("\n".join(counter_blocks)))

        # 4. Single-line numbered prose loop (>= 10 repeats, verbatim body >= 24 chars, >= 45% coverage)
        numbered_loop = "\n".join(
            f"{i}. Wait, let me double check optimize.py before making any edit."
            for i in range(1, 12)
        )
        self.assertTrue(server._is_degenerate_repetition(numbered_loop))

        # 5. Zero false positives on normal Markdown tables (distinct rows & numeric rows)
        md_table = "\n".join(
            ["| # | File | Lines | Status |", "| --- | --- | --- | --- |"]
            + [f"| {i} | module_{i}.py | {100 + i * 7} | PASS |" for i in range(1, 18)]
        )
        self.assertFalse(server._is_degenerate_repetition(md_table))

        numeric_table = "\n".join(
            ["| Run | Score | Latency | HTTP |", "| --- | --- | --- | --- |"]
            + [f"| {i} | 0.{80 + (i % 19)} | {110 + i * 3}ms | 200 |" for i in range(1, 22)]
        )
        self.assertFalse(server._is_degenerate_repetition(numeric_table))

        # 6. Zero false positives on normal repetitive code
        py_code = "\n".join(
            [f"assert computed_results[{i}] == expected_outputs[{i}]" for i in range(15)]
        )
        self.assertFalse(server._is_degenerate_repetition(py_code))

        py_funcs = "\n".join(
            f"def test_case_{i}(self):\n    self.assertEqual(transform({i}), {i * 2})"
            for i in range(1, 14)
        )
        self.assertFalse(server._is_degenerate_repetition(py_funcs))

        # 7. Zero false positives on low coverage (< 45%) or short verbatim lines (< 24 chars)
        long_prose = [f"Unique substantive analysis finding number {i} covering file_{i}.py." for i in range(45)]
        small_counter = []
        for i in range(1, 11):
            small_counter.append(f"Check {i}:")
            small_counter.append("Repeated substantive verification note inside long report.")
        # 20 loop lines out of 65 total = 30.8% < 45%
        self.assertFalse(server._is_degenerate_repetition("\n".join(long_prose + small_counter)))

        short_verbatim = "\n".join(
            f"Case {i}:\nstatus: ok" for i in range(1, 15)
        )
        self.assertFalse(server._is_degenerate_repetition(short_verbatim))

        borders = "\n".join(["| --- | --- | --- | --- | --- |"] * 15)
        self.assertFalse(server._is_degenerate_repetition(borders))

    def test_call_openai_http_retries_next_healthy_model_on_minimax_loop(self) -> None:
        loop_text = "\n".join(
            f"Step {i}:\nWait, let me re-check the exact lines in free-router/src/server.py carefully."
            for i in range(1, 13)
        )
        seen_models: list[str] = []

        def fake_urlopen(req, timeout=0):
            body = json.loads(req.data.decode("utf-8"))
            model = body.get("model", "")
            seen_models.append(model)
            if "minimax" in model:
                return FakeResp(
                    [json.dumps({"choices": [{"message": {"content": loop_text}}]}).encode("utf-8")],
                    content_type="application/json",
                )
            return FakeResp(
                [json.dumps({"choices": [{"message": {"content": "Clean analysis from healthy Go model."}}]}).encode("utf-8")],
                content_type="application/json",
            )

        pools = (
            [
                ("https://apinex.example/v1", "real-key", "free/minimax-m3.1-flash", "apinex/free/minimax-m3.1-flash"),
                ("https://opencode.ai/zen/go/v1", "real-key", "beam-contributor", "opencode-go/beam-contributor"),
            ],
            [],
        )
        cfg = {
            "DEEPSEEK_SMART_ROUTING": "0",
            "DEEPSEEK_STREAM": "0",
            "DEEPSEEK_TIMEOUT": "60",
            "DEEPSEEK_TOTAL_TIMEOUT": "120",
            "DEEPSEEK_GROQ_MAX_TPM": "0",
        }
        with tempfile.TemporaryDirectory() as td, mock.patch.object(
            server.smart_router, "STATE_DIR", Path(td)
        ), mock.patch("urllib.request.urlopen", side_effect=fake_urlopen), mock.patch.object(
            server, "_resolve_http_pools", return_value=pools
        ), mock.patch.object(
            server, "load_opencode_providers", return_value={}
        ), mock.patch.object(
            server.smart_router, "record_failure"
        ), mock.patch.object(
            server.smart_router, "record_success"
        ):
            reply, label = server.call_openai_http(
                [{"role": "user", "content": "analyze server.py"}], 1024, cfg, allow_paid=False
            )
        self.assertEqual(reply, "Clean analysis from healthy Go model.")
        self.assertEqual(label, "opencode-go/beam-contributor")
        self.assertEqual(seen_models, ["free/minimax-m3.1-flash", "beam-contributor"])


class UpstreamBannerTests(unittest.TestCase):
    def test_identity_stubs_detected_in_common_server_and_bench(self) -> None:
        self.assertFalse(hasattr(server, "_UPSTREAM_BANNER_PATTERNS"))
        stubs = [
            "Name's DeepSeek. I come from DeepSeek.",
            "Name’s DeepSeek. I come from DeepSeek.",
            "I'm DeepSeek, made by DeepSeek.",
            "I am Qwen, an AI created by Alibaba.",
            "You're talking to GLM, from Zhipu AI.",
            "DeepSeek here. DeepSeek AI built me.",
        ]
        for s in stubs:
            self.assertEqual(server._is_upstream_error_banner(s), "upstream_identity_stub", msg=s)
            self.assertTrue(bench.is_upstream_banner(s), msg=s)
            self.assertIsNotNone(common.UPSTREAM_BANNER_RE.search(s), msg=s)

    def test_real_responses_not_false_positive(self) -> None:
        real_texts = [
            "Name's DeepSeek. I come from DeepSeek.\n\nHere is the analysis of your file:\n" + ("Line detail. " * 20),
            "I'm DeepSeek, made by DeepSeek. Below are the 3 bugs I found in `router.py`.",
            "```python\nprint(\"Name's DeepSeek. I come from DeepSeek.\")\n```",
            "x" * 900,
            "The API returned a summary of 42 functions with no syntax issues.",
        ]
        for s in real_texts:
            self.assertIsNone(server._is_upstream_error_banner(s), msg=s[:80])
            self.assertFalse(bench.is_upstream_banner(s), msg=s[:80])

    def test_call_openai_http_falls_back_on_identity_stub_without_record_success(self) -> None:
        stub_resp = FakeResp(
            [json.dumps({"choices": [{"message": {"content": "Name's DeepSeek. I come from DeepSeek."}}]}).encode("utf-8")],
            content_type="application/json",
        )
        ok_resp = FakeResp(
            [json.dumps({"choices": [{"message": {"content": "Real analysis result."}}]}).encode("utf-8")],
            content_type="application/json",
        )
        pool = (
            [("https://apinex.example/v1", "real-apinex-key", "free/deepseek-v4.1-flash-1214", "apinex/free/deepseek-v4.1-flash-1214")],
            [("https://tokenlab.example/v1", "real-tokenlab-key", "DeepSeek-V4.1-Flash", "tokenlab/DeepSeek-V4.1-Flash")],
        )
        cfg = {
            "DEEPSEEK_SMART_ROUTING": "1",
            "DEEPSEEK_STREAM": "0",
            "DEEPSEEK_TIMEOUT": "30",
            "DEEPSEEK_TOTAL_TIMEOUT": "60",
            "DEEPSEEK_ASK_PRIMARY": "apinex/free/deepseek-v4.1-flash-1214",
        }
        with (
            tempfile.TemporaryDirectory() as td,
            mock.patch.object(router, "STATE_DIR", Path(td)),
            mock.patch.object(server, "_resolve_http_pools", return_value=pool),
            mock.patch.object(server, "load_opencode_providers", return_value={}),
            mock.patch("urllib.request.urlopen", side_effect=[stub_resp, ok_resp]),
            mock.patch.object(router, "try_claim_candidate", return_value=True),
            mock.patch.object(router, "plan_and_claim_first", return_value=(
                [
                    ("apinex/free/deepseek-v4.1-flash-1214", True, False),
                    ("tokenlab/DeepSeek-V4.1-Flash", False, False),
                ],
                "apinex/free/deepseek-v4.1-flash-1214",
            )),
            mock.patch.object(router, "record_success") as m_ok,
            mock.patch.object(router, "record_failure") as m_fail,
        ):
            text, used = server.call_openai_http(
                [{"role": "user", "content": "Analyze"}],
                1024,
                cfg,
                chain_key="DEEPSEEK_ASK_MODELS",
                primary_key="DEEPSEEK_ASK_PRIMARY",
            )
        self.assertEqual(text, "Real analysis result.")
        self.assertEqual(used, "tokenlab/DeepSeek-V4.1-Flash")
        m_fail.assert_called_once()
        self.assertEqual(m_fail.call_args.args[0], "apinex/free/deepseek-v4.1-flash-1214")
        self.assertEqual(m_fail.call_args.kwargs.get("kind"), "upstream_error")
        m_ok.assert_called_once()
        self.assertEqual(m_ok.call_args.args[0], "tokenlab/DeepSeek-V4.1-Flash")


class BenchAndOptimizeTests(unittest.TestCase):
    def test_ok_tasks_uses_explicit_http_ok_for_non_prefixed_errors(self) -> None:
        errs = [
            "SSLError:certificate verify failed",
            "ConnectionResetError:reset by peer",
            "JSONDecodeError:Expecting value",
            "retry_exhausted",
        ]
        for err in errs:
            fake_client = mock.Mock()
            fake_client.name = "tokenlab"
            fake_client.call.return_value = {"ok": False, "latency_s": 0.5, "err": err, "msg": {}, "usage": None}
            res = bench.bench_model(fake_client, "DeepSeek-V4.1-Flash", quick=False)
            self.assertEqual(res["ok_tasks"], 0, msg=err)
            for t in res["tasks"].values():
                self.assertFalse(t["http_ok"], msg=err)

    def test_quick_mode_leaves_unrun_scores_none_and_safe_in_optimize(self) -> None:
        fake_client = mock.Mock()
        fake_client.name = "tokenlab"
        fake_client.call.return_value = {
            "ok": True,
            "latency_s": 1.2,
            "err": "",
            "msg": {"content": "def select_top_k(records, k, seen=None, weights=None, now=0.0): return []"},
            "usage": {},
        }
        with mock.patch.object(bench, "run_python_harness", return_value=(6, 6, "")):
            quick_res = bench.bench_model(fake_client, "DeepSeek-V4.1-Flash", quick=True)
        self.assertEqual(quick_res["ok_tasks"], 2)
        self.assertEqual(quick_res["total_tasks"], 2)
        self.assertIsNone(quick_res["reasoning"])
        self.assertIsNone(quick_res["analyze"])
        self.assertIsNone(quick_res["agent"])
        self.assertEqual(quick_res["overall"], quick_res["coding"])

        # print_leaderboard handles None scores cleanly
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            bench.print_leaderboard([quick_res])
        self.assertIn("TOP CODING / DRAFT", buf.getvalue())

        # optimize compacts None safely and skips None in rolling weighted average
        compact_quick = optimize._compact_entry(quick_res)
        self.assertIsNone(compact_quick["reasoning"])
        self.assertIsNone(compact_quick["analyze"])
        self.assertIsNone(compact_quick["agent"])

        compact_full = {
            "overall": 0.8,
            "coding": 0.9,
            "reasoning": 0.7,
            "analyze": 0.6,
            "agent": 0.5,
            "avg_latency_s": 2.0,
            "ok_tasks": 4,
            "total_tasks": 4,
            "clean_rate": 1.0,
            "errors": [],
        }
        history = {
            "runs": [
                {"timestamp": "2026-12-22T00:00:00Z", "models": {"m/a": compact_full}},
                {"timestamp": "2026-12-23T00:00:00Z", "models": {"m/a": compact_quick}},
            ]
        }
        prof = optimize.compute_rolling_profiles(history)["m/a"]
        self.assertEqual(prof["reasoning"], 0.7)
        self.assertEqual(prof["analyze"], 0.6)
        self.assertEqual(prof["agent"], 0.5)


class BenchmarksAndQualifyTests(unittest.TestCase):
    def test_aider_slug_normalization_preserves_vendor_names(self) -> None:
        fake_yml = """
- model: deepseek-r1 (diff)
  pass_rate_2: 71.5
- model: openai o3 api
  pass_rate_2: 65.0
- model: alibaba qwen3-coder whole no think
  pass_rate_2: 60.0
"""
        with mock.patch.object(benchmarks, "_http_get", return_value=fake_yml):
            scores, err = benchmarks._fetch_aider()
        self.assertIsNone(err)
        self.assertIn("deepseek-r1", scores)
        self.assertIn("openai-o3", scores)
        self.assertIn("alibaba-qwen3-coder", scores)
        self.assertFalse(any("diff" in k or "whole" in k for k in scores), msg=scores)

    def test_collect_active_free_labels_matches_free_provider_rules(self) -> None:
        oc_data = {
            "provider": {
                "openrouter": {
                    "models": {
                        "meta/a:free": {},
                        "anthropic/claude-haiku-5.5": {},
                    }
                },
                "infron": {
                    "models": {
                        "z-ai/glm:free": {},
                        "paid/model": {},
                    }
                },
                "apinex": {
                    "models": {
                        "free/deepseek-v4.1-flash": {},
                        "paid/gpt-6": {},
                    }
                },
                "groq": {
                    "models": {
                        "openai/gpt-oss-120b": {},
                        "old-model": {"status": "deprecated"},
                    }
                },
                "unknown_paid": {
                    "models": {"foo": {}},
                },
            }
        }
        labels = benchmarks._collect_active_free_labels(oc_data)
        self.assertEqual(
            sorted(labels),
            [
                "apinex/free/deepseek-v4.1-flash",
                "groq/openai/gpt-oss-120b",
                "infron/z-ai/glm:free",
                "openrouter/meta/a:free",
            ],
        )

    def test_classify_cli_err_anchors_http_codes(self) -> None:
        self.assertEqual(qualify._classify_cli_err("line 500: syntax error"), "cli_error")
        self.assertEqual(qualify._classify_cli_err("processed 500 items successfully"), "cli_error")
        self.assertEqual(qualify._classify_cli_err("model has 404 parameters"), "cli_error")
        self.assertEqual(qualify._classify_cli_err("HTTP 502 Bad Gateway"), "http_502")
        self.assertEqual(qualify._classify_cli_err("HTTP/1.1 429 Too Many Requests"), "http_429")
        self.assertEqual(qualify._classify_cli_err("status: 500"), "http_500")
        self.assertEqual(qualify._classify_cli_err("API Error (401): invalid key"), "http_401")
        self.assertEqual(qualify._classify_cli_err("503 Service Unavailable"), "http_503")
        self.assertEqual(qualify._classify_cli_err("HTTP 504 Gateway Timeout"), "http_504")
        self.assertEqual(qualify._classify_cli_err("504 Gateway Timeout"), "http_504")

    def test_list_opencode_models_cache_is_locked_and_fetches_once(self) -> None:
        import concurrent.futures

        self.assertIsNotNone(getattr(qualify, "_OPENCODE_MODELS_LOCK", None))
        calls = 0

        def fake_run(*_args, **_kwargs):
            nonlocal calls
            calls += 1
            time.sleep(0.05)
            return mock.Mock(returncode=0, stdout="opencode/alpha-free\nopencode-go/beta\n")

        old_cache = qualify._OPENCODE_MODELS_CACHE
        qualify._OPENCODE_MODELS_CACHE = None
        try:
            with mock.patch("subprocess.run", side_effect=fake_run):
                with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
                    res = list(ex.map(lambda _: qualify.list_opencode_models(), range(4)))
        finally:
            qualify._OPENCODE_MODELS_CACHE = old_cache
        self.assertEqual(calls, 1)
        for zen, go in res:
            self.assertEqual(zen, ["opencode/alpha-free"])
            self.assertEqual(go, ["opencode-go/beta"])


class CatalogParityTests(unittest.TestCase):
    def test_is_allowed_subagent_pair_excludes_groq_and_paid(self) -> None:
        self.assertTrue(catalog._is_allowed_subagent_pair("tokenlab", "DeepSeek-V4.1-Flash"))
        self.assertTrue(catalog._is_allowed_subagent_pair("apinex", "free/deepseek-v4.1-flash"))
        self.assertTrue(catalog._is_allowed_subagent_pair("openrouter", "google/gemma-4-31b-it:free"))
        self.assertTrue(catalog._is_allowed_subagent_pair("infron", "z-ai/glm-5.3-flash-abliterated:free"))
        self.assertFalse(catalog._is_allowed_subagent_pair("apinex", "paid/model"))
        self.assertFalse(catalog._is_allowed_subagent_pair("openrouter", "anthropic/claude-haiku-5.5"))
        self.assertFalse(catalog._is_allowed_subagent_pair("groq", "openai/gpt-oss-120b"))

    def test_sync_free_configs_prunes_retired_models_lingering_only_in_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            env_path = tmp_path / "free-router.env"
            oc_path = tmp_path / "opencode.json"
            cp_path = tmp_path / "cordis.patch.yml"
            env_path.write_text(
                "DEEPSEEK_ASK_MODELS=infron/old:free,infron/live:free\n",
                encoding="utf-8",
            )
            oc_path.write_text(json.dumps({"provider": {"infron": {"models": {"live:free": {}}}}}), encoding="utf-8")
            cp_path.write_text("- id: a\n  name: '@deepseek-ai/dsh-tool-subagent/model-selection-settings'\n  config:\n    allowedModels: []\n", encoding="utf-8")
            with (
                mock.patch.object(catalog, "ENV_FILE", env_path),
                mock.patch.object(catalog, "OPENCODE_JSON", oc_path),
                mock.patch.object(catalog, "CORDIS_YML", cp_path),
                mock.patch.object(catalog, "ROUTES_TS", tmp_path / "routes.ts"),
                mock.patch.object(catalog, "DYNAMIC_ROUTES_JSON", tmp_path / "dynamic-routes.json"),
                mock.patch.object(catalog, "_load_go_models_for_sync", return_value={}),
                mock.patch.object(optimize, "load_history", return_value={"runs": []}),
            ):
                changes = catalog._sync_free_configs(
                    opencode_data={"provider": {"infron": {"models": {"live:free": {}}}}},
                    cordis_docs=[],
                    cordis_header="",
                    catalogs={"infron": {"live:free": {}}},
                    errors={},
                    zen_live=[],
                    env_models={"DEEPSEEK_ASK_MODELS": ["infron/old:free", "infron/live:free"]},
                    dry_run=False,
                )
            self.assertIn("UPDATE free-router.env DEEPSEEK_ASK_MODELS", changes)
            self.assertEqual(env_path.read_text(encoding="utf-8").strip(), "DEEPSEEK_ASK_MODELS=infron/live:free")


class AgentAndCliAskTests(unittest.TestCase):
    def test_handle_tool_call_returns_exception_type_and_message(self) -> None:
        with mock.patch.object(server, "load_config", return_value={"DEEPSEEK_BACKEND": "http"}), mock.patch.object(
            server, "call_llm", side_effect=ValueError("boom")
        ):
            res = server.handle_tool_call("free_ask", {"prompt": "hi"})
        self.assertTrue(res["isError"])
        self.assertEqual(res["content"][0]["text"], "ValueError: boom")

    def test_free_agent_task_includes_model_footer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(server, "call_opencode", return_value=("Applied fix", "opencode-go/glm-5.3")):
                res = server.handle_tool_call(
                    "free_agent_task",
                    {"workspace_dir": tmp, "task": "Update module"},
                )
        self.assertFalse(res["isError"])
        self.assertIn("Applied fix", res["content"][0]["text"])
        self.assertIn("[free-router: opencode-go/glm-5.3]", res["content"][0]["text"])

    def test_tools_advertise_background_agent_and_status(self) -> None:
        names = {tool["name"] for tool in server.TOOLS}
        self.assertIn("free_agent_task", names)
        self.assertIn("free_agent_status", names)
        agent = next(tool for tool in server.TOOLS if tool["name"] == "free_agent_task")
        self.assertIn("background", agent["inputSchema"]["properties"])
        self.assertIn("background:true", agent["description"])

    def test_background_agent_task_returns_job_id_without_blocking_on_opencode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as jobs:
            with mock.patch.dict(os.environ, {"FREE_ROUTER_AGENT_JOBS_DIR": jobs}), mock.patch.object(
                server.subprocess, "Popen"
            ) as popen_mock, mock.patch.object(server, "call_opencode") as opencode_mock:
                popen_mock.return_value = mock.Mock(pid=4242)
                res = server.handle_tool_call(
                    "free_agent_task",
                    {"workspace_dir": tmp, "task": "Refactor three modules and add tests", "background": True},
                    mcp_transport=True,
                )
            self.assertFalse(res["isError"])
            text = res["content"][0]["text"]
            self.assertIn("job_id=", text)
            self.assertIn("free_agent_status", text)
            opencode_mock.assert_not_called()
            popen_mock.assert_called_once()
            worker_argv = popen_mock.call_args[0][0]
            self.assertEqual(worker_argv[1], str(Path(server.__file__).resolve()))
            self.assertEqual(worker_argv[2], "--agent-job")
            job_id = worker_argv[3]
            self.assertRegex(job_id, r"^[a-f0-9]{32}$")
            status_path = Path(jobs) / f"{job_id}.json"
            self.assertTrue(status_path.is_file())
            payload = json.loads(status_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["status"], "running")
            self.assertEqual(payload["timeout_seconds"], 300)
            self.assertTrue(popen_mock.call_args.kwargs.get("start_new_session"))

    def test_background_agent_worker_and_status_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as jobs:
            with mock.patch.dict(os.environ, {"FREE_ROUTER_AGENT_JOBS_DIR": jobs}):
                job_id = "a" * 32
                status_path = Path(jobs) / f"{job_id}.json"
                log_path = Path(jobs) / f"{job_id}.log"
                log_path.write_text("worker starting\n", encoding="utf-8")
                status_path.write_text(
                    json.dumps(
                        {
                            "job_id": job_id,
                            "status": "queued",
                            "workspace_dir": tmp,
                            "task": "Apply mechanical edits",
                            "timeout_seconds": 300,
                            "created_at": time.time(),
                            "log_path": str(log_path),
                        }
                    ),
                    encoding="utf-8",
                )
                with mock.patch.object(server, "call_opencode", return_value=("Edited 3 files", "opencode-go/beam-contributor")), mock.patch.object(
                    server, "load_config", return_value={"DEEPSEEK_BACKEND": "http"}
                ):
                    rc = server.run_agent_job(job_id)
                self.assertEqual(rc, 0)
                done = json.loads(status_path.read_text(encoding="utf-8"))
                self.assertEqual(done["status"], "succeeded")
                self.assertIn("Edited 3 files", done["result"])

                status = server.handle_tool_call("free_agent_status", {"job_id": job_id}, mcp_transport=True)
                self.assertFalse(status["isError"])
                self.assertIn("status=succeeded", status["content"][0]["text"])
                self.assertIn("Edited 3 files", status["content"][0]["text"])

    def test_agent_status_rejects_invalid_or_unknown_job_id(self) -> None:
        bad = server.handle_tool_call("free_agent_status", {"job_id": "../etc/passwd"}, mcp_transport=True)
        self.assertTrue(bad["isError"])
        missing = server.handle_tool_call("free_agent_status", {"job_id": "b" * 32}, mcp_transport=True)
        self.assertTrue(missing["isError"])

    def test_cli_ask_diff_range_and_cwd_flags(self) -> None:
        import importlib.machinery
        import importlib.util

        cli_path = Path(__file__).resolve().parent.parent / "free-router" / "bin" / "free-router"
        loader = importlib.machinery.SourceFileLoader("free_router_cli", str(cli_path))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        cli = importlib.util.module_from_spec(spec)
        loader.exec_module(cli)

        parser = cli.build_parser()
        ns = parser.parse_args(["ask", "--diff-range", "main..HEAD", "-C", "/tmp", "Review changes"])
        self.assertEqual(ns.diff_range, "main..HEAD")
        self.assertEqual(ns.cwd, "/tmp")
        self.assertEqual(ns.max_tokens, 4096)
        agent_ns = parser.parse_args(["agent", "-w", "/tmp", "-T", "edit files", "--background"])
        self.assertTrue(agent_ns.background)
        status_ns = parser.parse_args(["agent-status", "c" * 32])
        self.assertEqual(status_ns.job_id, "c" * 32)

        with mock.patch.object(cli.subprocess, "run") as run_mock:
            run_mock.return_value = mock.Mock(returncode=0, stdout="diff --git a/x b/x\n+ok\n")
            out = cli.read_git_diff(diff_range="main..HEAD", cwd="/tmp")
            self.assertIn("diff --git", out)
            self.assertEqual(run_mock.call_args[0][0], ["git", "-C", "/tmp", "diff", "main..HEAD"])


class SymbiosisTests(unittest.TestCase):
    def test_opencode_catalog_classification_and_allowlist(self) -> None:
        import opencode_catalog as oc

        raw_off = {
            "id": "beam-contributor",
            "type": "chat",
            "limit": {"context": 1048576, "output": 32000},
            "cost": {"text": {"input": {"price": 0, "cache": {"read": 0}}, "output": {"price": 0}}},
            "api": {"chat-completions": {}},
        }
        raw_eco = {
            "id": "glm-5.3",
            "type": "chat",
            "limit": {"context": 1000000, "output": 64000},
            "cost": {"text": {"input": {"price": 1.4, "cache": {"read": 0.26}}, "output": {"price": 4.4}}},
            "go": {"monthly_usage": {"go": 200}, "zdr": True, "featured": True},
            "api": {"chat-completions": {}},
        }
        raw_heavy = {
            "id": "gemini-4-argon",
            "type": "chat",
            "limit": {"context": 1048576, "output": 64000},
            "cost": {"text": {"input": {"price": 4.0, "cache": {"read": 0.2}}, "output": {"price": 20.0}}},
            "go": {"monthly_usage": {"go": 15}},
            "api": {"generate-content": {}},
        }
        raw_embed = {"id": "text-embedding-3-small", "type": "chat", "api": {"embeddings": {}}}

        self.assertEqual(oc.classify_go_model(raw_off)["tier"], "off_quota")
        self.assertEqual(oc.classify_go_model(raw_eco)["tier"], "eco")
        self.assertEqual(oc.classify_go_model(raw_heavy)["tier"], "heavy")
        self.assertIsNone(oc.classify_go_model(raw_embed))

        with tempfile.TemporaryDirectory() as td:
            cp = Path(td) / "oc.json"
            oc.refresh_opencode_catalog(
                force=True,
                cache_path=cp,
                fetcher=lambda url, _t: {"data": [raw_off, raw_eco, raw_heavy, raw_embed]} if "go" in url else {"data": []},
            )
            allow = oc.get_go_allowlist(cache_path=cp)
            self.assertIn("beam-contributor", allow)
            self.assertIn("glm-5.3", allow)
            self.assertNotIn("gemini-4-argon", allow)
            self.assertEqual(oc.get_go_off_quota_ids(cache_path=cp), frozenset({"beam-contributor"}))

    def test_runtime_health_penalizes_degraded_model_and_go_transport_filter(self) -> None:
        import symbiosis

        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "router-state.json"
            lp = Path(td) / ".router.lock"
            now = 1_800_000_000.0
            for _ in range(8):
                router.record_failure("tokenlab/BadModel", "timeout", kind="timeout", state_path=sp, lock_path=lp, now=now)
            router.record_success("tokenlab/BadModel", 2.0, state_path=sp, lock_path=lp, now=now + 1)
            rh = router.get_runtime_health(window_days=3, state_path=sp, now=now + 2)
            self.assertEqual(rh["tokenlab/BadModel"]["total"], 9)
            self.assertGreater(rh["tokenlab/BadModel"]["err_rate"], 0.8)

            profiles = {
                "tokenlab/BadModel": {
                    "overall": 0.95, "coding": 0.95, "reasoning": 0.95, "analyze": 0.95, "agent": 0.95,
                    "clean_rate": 1.0, "consecutive_failures": 0, "status": "healthy", "latest_ok": True, "samples": 3,
                }
            }
            degraded = symbiosis.apply_runtime_reliability(profiles, rh)
            self.assertIn("tokenlab/BadModel", degraded)
            self.assertTrue(profiles["tokenlab/BadModel"]["runtime_degraded"])
            self.assertLess(profiles["tokenlab/BadModel"]["overall"], 0.5)

        cat = {
            "go_models": {
                "beam-contributor": {"tier": "off_quota", "ctx": 1000000, "apis": ["chat-completions"], "featured": False},
                "hy4-flash": {"tier": "eco", "ctx": 1000000, "apis": ["chat-completions"], "featured": True},
                "claude-haiku-5-5": {"tier": "eco", "ctx": 1000000, "apis": ["messages"], "featured": True},
                "gemini-eco": {"tier": "eco", "ctx": 1000000, "apis": ["generate-content"], "featured": True},
                "glm-5.3": {"tier": "eco", "ctx": 1000000, "apis": ["chat-completions"], "featured": True},
            }
        }
        http_go = symbiosis.select_dynamic_go_primaries(cat, {}, ["opencode-go/hy4-flash"], role="analyze", http_only=True)
        self.assertIn("opencode-go/beam-contributor", http_go)
        self.assertIn("opencode-go/glm-5.3", http_go)
        self.assertNotIn("opencode-go/claude-haiku-5-5", http_go)
        self.assertIn("opencode-go/hy4-flash", http_go)
        self.assertNotIn("opencode-go/gemini-eco", http_go)

        cli_go = symbiosis.select_dynamic_go_primaries(cat, {}, [], role="agent", http_only=False)
        self.assertIn("opencode-go/claude-haiku-5-5", cli_go)
        self.assertIn("opencode-go/gemini-eco", cli_go)

    def test_heal_cordis_defaults_real_list_schema_and_role_diverse_dynamic_routes(self) -> None:
        import symbiosis
        import yaml

        with tempfile.TemporaryDirectory() as td:
            cordis_p = Path(td) / "cordis.patch.yml"
            cordis_doc = [
                {"id": "agent-default-model", "config": {"provider": "tokenlab", "model": "DeepSeek-V4.1-Flash"}},
                {
                    "id": "subagent-model-selection-settings",
                    "config": {
                        "enabled": True,
                        "defaultModel": {"provider": "tokenlab", "model": "DeepSeek-V4.1-Flash"},
                        "allowedModels": [
                            {"provider": "tokenlab", "model": "DeepSeek-V4.1-Flash"},
                            {"provider": "tokenlab", "model": "Qwen4-35B-A3B"},
                            {"provider": "apinex", "model": "free/deepseek-v4.1-flash"},
                            {"provider": "cheapllm", "model": "qwen4-35b-a3b"},
                        ],
                    },
                },
            ]
            cordis_p.write_text(yaml.safe_dump(cordis_doc, sort_keys=False), encoding="utf-8")
            meta = {
                "tokenlab/DeepSeek-V4.1-Flash": {"provider": "tokenlab", "paid": False, "uncensored": False, "ctx": 1000000, "vision": False},
                "tokenlab/Qwen4-35B-A3B": {"provider": "tokenlab", "paid": False, "uncensored": False, "ctx": 262144, "vision": True},
                "apinex/free/deepseek-v4.1-flash": {"provider": "apinex", "paid": False, "uncensored": False, "ctx": 1000000, "vision": False},
                "cheapllm/qwen4-35b-a3b": {"provider": "cheapllm", "paid": False, "uncensored": False, "ctx": 1000000, "vision": False},
                "infron/z-ai/glm-5.3-flash-abliterated:free": {"provider": "infron", "paid": False, "uncensored": True, "ctx": 200000, "vision": False},
            }
            profiles = {
                "tokenlab/DeepSeek-V4.1-Flash": {"overall": 0.96, "runtime_degraded": True},
                "tokenlab/Qwen4-35B-A3B": {"overall": 0.99, "runtime_degraded": False},
                "apinex/free/deepseek-v4.1-flash": {"overall": 0.92, "runtime_degraded": False},
                "cheapllm/qwen4-35b-a3b": {"overall": 1.0, "runtime_degraded": False},
            }
            changes = symbiosis.heal_cordis_defaults(cordis_p, meta, profiles, dry_run=False)
            self.assertEqual(len(changes), 2)
            healed = yaml.safe_load(cordis_p.read_text(encoding="utf-8"))
            self.assertEqual(healed[0]["config"], {"provider": "tokenlab", "model": "Qwen4-35B-A3B"})
            self.assertEqual(healed[1]["config"]["defaultModel"], {"provider": "tokenlab", "model": "Qwen4-35B-A3B"})

            dyn_p = Path(td) / "dynamic-routes.json"
            cat = {
                "go_models": {
                    "beam-contributor": {"tier": "off_quota", "ctx": 262144, "vision": False, "has_peak_multiplier": False},
                    "glm-5.3": {"tier": "eco", "ctx": 200000, "vision": False, "has_peak_multiplier": False},
                    "muse-ember-1.1": {"tier": "eco", "ctx": 1000000, "vision": True, "has_peak_multiplier": False},
                    "deepseek-v4.1-flash": {"tier": "eco", "ctx": 1000000, "vision": False, "has_peak_multiplier": True},
                    "deepseek-v4-pro": {"tier": "pro", "ctx": 1000000, "vision": False, "has_peak_multiplier": True},
                }
            }
            from unittest import mock

            with mock.patch.object(symbiosis, "parse_demoted_models", return_value=set()):
                symbiosis.generate_dynamic_routes(
                    {}, meta, profiles, cat, output_path=dyn_p, dry_run=False, router_state={}
                )
            dyn = json.loads(dyn_p.read_text(encoding="utf-8"))
            self.assertIn("opencode-go/deepseek-v4.1-flash", dyn["go_peak_multipliers"])
            self.assertIn("opencode-go/muse-ember-1.1", dyn["suggestion_pools"]["vision"])
            self.assertNotIn("opencode-go/glm-5.3", dyn["suggestion_pools"]["vision"])
            self.assertNotIn("opencode-go/glm-5.3", dyn["suggestion_pools"]["mega"])
            self.assertEqual(dyn["suggestion_pools"]["uncensored"][0], "infron/z-ai/glm-5.3-flash-abliterated:free")
            self.assertNotEqual(dyn["suggestion_pools"]["vision"], dyn["suggestion_pools"]["fast"])


class QuotaPacingTests(unittest.TestCase):
    def test_apinex_rpm_and_groq_leaky_headers_never_trigger_burn(self) -> None:
        import quota

        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "quota-state.json"
            lp = Path(td) / ".quota.lock"
            now = 1_800_000_000.0
            # APInex 5 RPM / 60s window with 3/5 left must stay normal (not burn)
            quota.record_response_headers(
                "apinex",
                {"x-ratelimit-limit": "5", "x-ratelimit-remaining": "3", "x-ratelimit-reset": "56"},
                state_path=sp, lock_path=lp, now=now,
            )
            data = json.loads(sp.read_text())
            self.assertEqual(data["headers"]["apinex"]["mode"], "normal")

            # APInex 2/5 left (40% of a 5-RPM bucket) must stay normal; 1/5 left triggers conserve
            quota.record_response_headers(
                "apinex",
                {"x-ratelimit-limit": "5", "x-ratelimit-remaining": "2", "x-ratelimit-reset": "40"},
                state_path=sp, lock_path=lp, now=now + 1,
            )
            self.assertEqual(json.loads(sp.read_text())["headers"]["apinex"]["mode"], "normal")
            quota.record_response_headers(
                "apinex",
                {"x-ratelimit-limit": "5", "x-ratelimit-remaining": "1", "x-ratelimit-reset": "30"},
                state_path=sp, lock_path=lp, now=now + 2,
            )
            self.assertEqual(json.loads(sp.read_text())["headers"]["apinex"]["mode"], "conserve")

            # Groq leaky bucket (98/100 left, resets in 28m48s) must stay normal (not burn)
            quota.record_response_headers(
                "groq",
                {
                    "x-ratelimit-limit-requests": "100",
                    "x-ratelimit-remaining-requests": "98",
                    "x-ratelimit-reset-requests": "28m48s",
                },
                state_path=sp, lock_path=lp, now=now + 3,
            )
            self.assertEqual(json.loads(sp.read_text())["headers"]["groq"]["mode"], "normal")

    def test_tokenlab_usd_budget_and_routeway_daily_headers(self) -> None:
        import quota

        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "quota-state.json"
            lp = Path(td) / ".quota.lock"
            now = 1_800_000_000.0

            # TokenLab $1.71 / $5.00 remaining -> normal
            quota.record_response_headers(
                "tokenlab",
                {
                    "x-ratelimit-limit-user-rpm": "30",
                    "x-ratelimit-remaining-user-rpm": "29",
                    "x-ratelimit-limit-user-budget-usd": "5.000000",
                    "x-ratelimit-used-user-budget-usd": "3.293708",
                    "x-ratelimit-remaining-user-budget-usd": "1.706292",
                    "x-ratelimit-reset-user-budget-usd": str(int(now + 86400)),
                },
                state_path=sp, lock_path=lp, now=now,
            )
            snap = json.loads(sp.read_text())
            p_ok = quota.get_provider_pacing(snap, "tokenlab", now=now + 1)
            self.assertEqual(p_ok["mode"], "normal")
            self.assertFalse(p_ok["hard_block"])

            # TokenLab $0.60 / $5.00 -> conserve + demote_primary
            quota.record_response_headers(
                "tokenlab",
                {
                    "x-ratelimit-limit-user-budget-usd": "5.000000",
                    "x-ratelimit-remaining-user-budget-usd": "0.600000",
                    "x-ratelimit-reset-user-budget-usd": str(int(now + 86400)),
                },
                state_path=sp, lock_path=lp, now=now + 2,
            )
            p_low = quota.get_provider_pacing(json.loads(sp.read_text()), "tokenlab", now=now + 3)
            self.assertEqual(p_low["mode"], "conserve")
            self.assertTrue(p_low["demote_primary"])
            self.assertFalse(p_low["hard_block"])

            # TokenLab $0.10 / $5.00 -> hard_block
            quota.record_response_headers(
                "tokenlab",
                {
                    "x-ratelimit-limit-user-budget-usd": "5.000000",
                    "x-ratelimit-remaining-user-budget-usd": "0.100000",
                    "x-ratelimit-reset-user-budget-usd": str(int(now + 86400)),
                },
                state_path=sp, lock_path=lp, now=now + 4,
            )
            p_dry = quota.get_provider_pacing(json.loads(sp.read_text()), "tokenlab", now=now + 5)
            self.assertTrue(p_dry["hard_block"])

            # Routeway 5/min + 200/day -> low daily triggers demote_primary, 0 triggers hard_block
            quota.record_response_headers(
                "routeway",
                {
                    "x-ratelimit-limit-minute": "5",
                    "x-ratelimit-remaining-minute": "4",
                    "x-ratelimit-limit-day": "200",
                    "x-ratelimit-remaining-day": "10",
                },
                state_path=sp, lock_path=lp, now=now + 6,
            )
            p_rw = quota.get_provider_pacing(json.loads(sp.read_text()), "routeway", now=now + 7)
            self.assertEqual(p_rw["mode"], "conserve")
            self.assertTrue(p_rw["demote_primary"])

    def test_opencode_go_peak_multiplier_evaluation_and_pacing(self) -> None:
        import datetime as _dt
        import opencode_catalog as oc
        import quota

        mon_peak_ts = _dt.datetime(2026, 12, 21, 8, 30, tzinfo=_dt.timezone.utc).timestamp()  # Mon 08:30 UTC (peak x2)
        mon_off_ts = _dt.datetime(2026, 12, 21, 12, 0, tzinfo=_dt.timezone.utc).timestamp()  # Mon 12:00 UTC (off-peak)
        sun_ts = _dt.datetime(2026, 12, 20, 8, 30, tzinfo=_dt.timezone.utc).timestamp()  # Sun 08:30 UTC (weekend)

        self.assertEqual(oc.eval_peak_multiplier(oc.DEFAULT_GO_PEAK_MULTIPLIERS, now=mon_peak_ts), 2.0)
        self.assertEqual(oc.eval_peak_multiplier(oc.DEFAULT_GO_PEAK_MULTIPLIERS, now=mon_off_ts), 1.0)
        self.assertEqual(oc.eval_peak_multiplier(oc.DEFAULT_GO_PEAK_MULTIPLIERS, now=sun_ts), 1.0)

        with tempfile.TemporaryDirectory() as td:
            cp = Path(td) / "opencode-catalog.json"
            cp.write_text(
                json.dumps({
                    "version": 1,
                    "fetched_at": mon_peak_ts,
                    "go_models": {
                        "beam-contributor": {"id": "beam-contributor", "tier": "off_quota", "has_peak_multiplier": False, "peak_multipliers": []},
                        "glm-5.3": {"id": "glm-5.3", "tier": "eco", "has_peak_multiplier": False, "peak_multipliers": []},
                        "deepseek-v4.1-flash": {
                            "id": "deepseek-v4.1-flash",
                            "tier": "eco",
                            "has_peak_multiplier": True,
                            "peak_multipliers": oc.DEFAULT_GO_PEAK_MULTIPLIERS,
                        },
                    },
                    "zen_free_models": {},
                }),
                encoding="utf-8",
            )
            snap_normal = {"opencode_go": {"fetched_at": mon_peak_ts, "mode": "normal", "reason": "ok", "rate_limited": False}}
            snap_burn = {"opencode_go": {"fetched_at": mon_peak_ts, "mode": "burn", "reason": "rolling low", "rate_limited": False}}
            snap_conserve = {"opencode_go": {"fetched_at": mon_peak_ts, "mode": "conserve", "reason": "rolling high", "rate_limited": False}}
            with mock.patch.object(oc, "OPENCODE_CATALOG_PATH", cp):
                # During peak: deepseek-v4.1-flash gets penalized behind glm-5.3 in normal, burn, and conserve
                p_peak_norm = quota.get_provider_pacing(snap_normal, "opencode-go", "opencode-go/deepseek-v4.1-flash", now=mon_peak_ts)
                p_glm_norm = quota.get_provider_pacing(snap_normal, "opencode-go", "opencode-go/glm-5.3", now=mon_peak_ts)
                self.assertGreater(p_peak_norm["rank"], p_glm_norm["rank"])
                self.assertEqual(p_peak_norm.get("peak_multiplier"), 2.0)

                p_peak_burn = quota.get_provider_pacing(snap_burn, "opencode-go", "opencode-go/deepseek-v4.1-flash", now=mon_peak_ts)
                p_glm_burn = quota.get_provider_pacing(snap_burn, "opencode-go", "opencode-go/glm-5.3", now=mon_peak_ts)
                self.assertEqual(p_glm_burn["rank"], -1)
                self.assertEqual(p_peak_burn["rank"], 0)

                p_peak_cons = quota.get_provider_pacing(snap_conserve, "opencode-go", "opencode-go/deepseek-v4.1-flash", now=mon_peak_ts)
                self.assertTrue(p_peak_cons["demote_primary"])

                # Off-peak: deepseek-v4.1-flash has rank == glm-5.3
                p_off = quota.get_provider_pacing(
                    {"opencode_go": {"fetched_at": mon_off_ts, "mode": "normal", "reason": "ok", "rate_limited": False}},
                    "opencode-go", "opencode-go/deepseek-v4.1-flash", now=mon_off_ts,
                )
                self.assertEqual(p_off["rank"], 0)


class TestRemovedProviderAndTokenWindowGuards(unittest.TestCase):
    def test_removed_provider_is_absent_and_classified_paid(self):
        # Inferaft was removed everywhere functional: no registry entry, no
        # caps, no free allowlist, no default token window, no constants.
        self.assertNotIn("inferaft", common.RENEWING_FREE_PROVIDERS)
        self.assertNotIn("inferaft", common.PROVIDER_POLICIES)
        self.assertNotIn("inferaft", common.DEFAULT_PROVIDER_RPM_CAPS)
        self.assertNotIn("inferaft", common.DEFAULT_PROVIDER_CONCURRENCY_CAPS)
        self.assertNotIn("inferaft", common.FREE_ALLOWLIST_PROVIDERS)
        self.assertEqual(common.DEFAULT_PROVIDER_TOKEN_WINDOWS, {})
        self.assertFalse(hasattr(common, "INFERAFT_DEFAULT_FREE_MODELS"))
        self.assertFalse(hasattr(common, "INFERAFT_HOSTS"))
        self.assertFalse(hasattr(server, "_inferaft_free_models"))
        # Its former free model is now unknown/paid like any other provider.
        self.assertFalse(common.is_free_provider_model("inferaft", "deepseek-v4.1-flash"))
        self.assertEqual(
            common.provider_cost_bucket("inferaft/deepseek-v4.1-flash"),
            common.BUCKET_PAID,
        )
        self.assertTrue(optimize._is_paid_label("inferaft/deepseek-v4.1-flash"))
        self.assertEqual(
            qualify.should_skip_candidate("inferaft", "deepseek-v4.1-flash"),
            "non_free_inferaft",
        )

    def test_configured_5h_and_daily_token_windows(self):
        # No default token-window provider remains: configure infron caps
        # explicitly via the generic DEEPSEEK_<PROV>_*_TOKENS env knobs.
        patcher = mock.patch.dict(
            os.environ,
            {"DEEPSEEK_INFRON_5H_TOKENS": "2000000", "DEEPSEEK_INFRON_DAILY_TOKENS": "5000000"},
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "quota-state.json"
            lp = Path(td) / ".quota-state.lock"
            # Base timestamp: 2026-12-23 10:00:00 UTC
            t0 = 1798020000.0
            quota.record_token_usage("infron", 1_000_000, prompt_tokens=800_000, completion_tokens=200_000, state_path=sp, lock_path=lp, now=t0)
            snap = quota.get_quota_snapshot(refresh_async=False, state_path=sp, lock_path=lp, now=t0)
            p_norm = quota.get_provider_pacing(snap, "infron", "infron/deepseek/deepseek-v4.1-flash:free", now=t0)
            self.assertEqual(p_norm["mode"], "normal")
            self.assertFalse(p_norm["hard_block"])

            # Push to 1.75M / 2.0M in 5h (87.5%) -> conserve + demote_primary
            quota.record_token_usage("infron", 750_000, state_path=sp, lock_path=lp, now=t0 + 600)
            snap = quota.get_quota_snapshot(refresh_async=False, state_path=sp, lock_path=lp, now=t0 + 600)
            p_cons = quota.get_provider_pacing(snap, "infron", "infron/deepseek/deepseek-v4.1-flash:free", now=t0 + 600)
            self.assertEqual(p_cons["mode"], "conserve")
            self.assertTrue(p_cons["demote_primary"])
            self.assertFalse(p_cons["hard_block"])

            # Push to 1.97M / 2.0M in 5h (98.5%) -> hard_block
            quota.record_token_usage("infron", 220_000, state_path=sp, lock_path=lp, now=t0 + 1200)
            snap = quota.get_quota_snapshot(refresh_async=False, state_path=sp, lock_path=lp, now=t0 + 1200)
            p_blk = quota.get_provider_pacing(snap, "infron", "infron/deepseek/deepseek-v4.1-flash:free", now=t0 + 1200)
            self.assertTrue(p_blk["hard_block"])
            fits, _ = quota.can_fit_token_window("infron", 50_000, snapshot=snap, now=t0 + 1200)
            self.assertFalse(fits)

            # 5h + 2m after t0: first 1M rolled off -> 5h drops to 970K (normal), daily stays 1.97M
            t_roll = t0 + 18120
            p_roll = quota.get_provider_pacing(snap, "infron", "infron/deepseek/deepseek-v4.1-flash:free", now=t_roll)
            self.assertEqual(p_roll["mode"], "normal")
            self.assertFalse(p_roll["hard_block"])

            # Add 2.95M more across a second 5h window (same UTC day -> daily 4.92M / 5M = 98.4% -> hard_block!)
            quota.record_token_usage("infron", 1_500_000, state_path=sp, lock_path=lp, now=t_roll)
            quota.record_token_usage("infron", 1_450_000, state_path=sp, lock_path=lp, now=t_roll + 18120)
            snap2 = quota.get_quota_snapshot(refresh_async=False, state_path=sp, lock_path=lp, now=t_roll + 18120)
            p_day_blk = quota.get_provider_pacing(snap2, "infron", "infron/deepseek/deepseek-v4.1-flash:free", now=t_roll + 18120)
            self.assertTrue(p_day_blk["hard_block"])
            self.assertIn("daily", p_day_blk["reason"])

            # Next UTC day (> 5h later): both 5h and daily reset to 0 -> normal
            t_next = t0 + 24 * 3600
            p_next = quota.get_provider_pacing(snap2, "infron", "infron/deepseek/deepseek-v4.1-flash:free", now=t_next)
            self.assertEqual(p_next["mode"], "normal")
            self.assertFalse(p_next["hard_block"])

            # format_quota_lines includes the token-window summary
            lines = quota.format_quota_lines(snap2, now=t_roll + 18120)
            self.assertTrue(any("infron" in ln and "5h=" in ln and "day=" in ln for ln in lines))


class OpencodeHeadlessIsolationTests(unittest.TestCase):
    def test_run_opencode_once_uses_standalone_isolated_xdg_and_forwards_go_key(self) -> None:
        captured: dict = {}

        class FakeProc:
            pid = 424242
            returncode = 0

            def poll(self):
                return 0

            def communicate(self, input=None, timeout=None):
                captured["input"] = input
                captured["timeout"] = timeout
                return ('{"type":"text","part":{"text":"OK"}}\n', "")

        def fake_popen(cmd, **kwargs):
            captured["cmd"] = list(cmd)
            captured["kwargs"] = kwargs
            captured["xdg_data_exists_during_run"] = os.path.isdir(kwargs["env"]["XDG_DATA_HOME"])
            captured["xdg_state_exists_during_run"] = os.path.isdir(kwargs["env"]["XDG_STATE_HOME"])
            return FakeProc()

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("OPENCODE_API_KEY", None)
            with mock.patch.object(server.subprocess, "Popen", side_effect=fake_popen):
                out = server._run_opencode_once(
                    "/usr/bin/opencode",
                    "opencode/deepseek-v4.1-flash-free",
                    "hello",
                    "/tmp",
                    True,
                    30,
                    cfg={"OPENCODE_GO_API_KEY": "sk-test-go-key-123456"},
                )

        self.assertEqual(out, "OK")
        self.assertIn("--standalone", captured["cmd"])
        self.assertIn("--archived", captured["cmd"])
        self.assertIn("--auto", captured["cmd"])
        self.assertTrue(captured["kwargs"].get("start_new_session"))
        env = captured["kwargs"]["env"]
        self.assertEqual(env["OPENCODE_HEADLESS_WORKER"], "1")
        self.assertEqual(env["OPENCODE_API_KEY"], "sk-test-go-key-123456")
        self.assertTrue(captured["xdg_data_exists_during_run"])
        self.assertTrue(captured["xdg_state_exists_during_run"])
        self.assertNotIn(str(Path.home() / ".local" / "share"), env["XDG_DATA_HOME"])
        self.assertFalse(os.path.exists(env["XDG_DATA_HOME"]))
        self.assertFalse(os.path.exists(env["XDG_STATE_HOME"]))

    def test_run_opencode_once_kills_process_group_on_timeout(self) -> None:
        killed_signals: list[tuple[int, int]] = []
        created_xdg: list[str] = []

        class SlowProc:
            pid = 515151
            returncode = None
            _alive = True

            def poll(self):
                return None if self._alive else -9

            def communicate(self, input=None, timeout=None):
                if self._alive:
                    raise server.subprocess.TimeoutExpired(cmd=["opencode"], timeout=timeout or 1)
                return ("", "")

            def wait(self, timeout=None):
                if self._alive:
                    raise server.subprocess.TimeoutExpired(cmd=["opencode"], timeout=timeout or 1)
                return -9

        proc = SlowProc()

        def fake_killpg(pgid, sig):
            killed_signals.append((pgid, sig))
            if sig == server.signal.SIGKILL:
                proc._alive = False

        def fake_popen(cmd, **kwargs):
            created_xdg.append(kwargs["env"]["XDG_DATA_HOME"])
            return proc

        with mock.patch.object(server.subprocess, "Popen", side_effect=fake_popen), \
             mock.patch.object(server.os, "killpg", side_effect=fake_killpg):
            with self.assertRaises(RuntimeError) as ctx:
                server._run_opencode_once(
                    "/usr/bin/opencode",
                    "opencode/deepseek-v4.1-flash-free",
                    "hello",
                    "/tmp",
                    False,
                    1,
                    cfg={},
                )

        self.assertIn("Timeout OpenCode (1s)", str(ctx.exception))
        self.assertEqual(
            killed_signals,
            [(515151, server.signal.SIGTERM), (515151, server.signal.SIGKILL)],
        )
        self.assertTrue(created_xdg)
        self.assertFalse(os.path.exists(created_xdg[0]))


class OpenCodeGoAllowlistGuardTests(unittest.TestCase):
    def _write_catalog(self, path: Path) -> None:
        path.write_text(
            json.dumps(
                {
                    "version": 1,
                    "fetched_at": time.time(),
                    "go_models": {
                        "hy4-flash": {"id": "hy4-flash", "tier": "eco", "turns_5h": 2000},
                        "step-5": {"id": "step-5", "tier": "heavy", "turns_5h": 40},
                    },
                    "zen_free_models": {},
                }
            ),
            encoding="utf-8",
        )

    def test_unset_env_uses_live_catalog_and_excludes_heavy_models(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env_f = Path(td) / "free-router.env"
            env_f.write_text("# no allowlist override\n", encoding="utf-8")
            cat = Path(td) / "opencode-catalog.json"
            self._write_catalog(cat)
            cleaned = {k: v for k, v in os.environ.items() if k != "DEEPSEEK_OPENCODE_GO_ALLOWLIST"}
            with (
                mock.patch.dict(os.environ, cleaned, clear=True),
                mock.patch.object(server, "ENV_PATH", env_f),
                mock.patch.object(server, "discover_local_provider_keys", return_value={}),
                mock.patch.object(opencode_catalog, "OPENCODE_CATALOG_PATH", cat),
            ):
                opencode_catalog._MTIME_CACHE.clear()
                cfg = server.load_config()
                self.assertIsNone(cfg.get("DEEPSEEK_OPENCODE_GO_ALLOWLIST"))
                allow = server._opencode_go_allowlist(cfg)
                self.assertIn("hy4-flash", allow)
                self.assertNotIn("step-5", allow)
                self.assertTrue(server._is_zero_cost_allowed("opencode-go", "hy4-flash", cfg=cfg))
                self.assertFalse(server._is_zero_cost_allowed("opencode-go", "step-5", cfg=cfg))
                self.assertFalse(server._is_opencode_model_allowed("opencode-go/step-5", cfg=cfg))

    def test_explicit_env_override_is_honored(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env_f = Path(td) / "free-router.env"
            env_f.write_text("# no allowlist override\n", encoding="utf-8")
            cat = Path(td) / "opencode-catalog.json"
            self._write_catalog(cat)
            with (
                mock.patch.dict(
                    os.environ,
                    {"DEEPSEEK_OPENCODE_GO_ALLOWLIST": "step-5,hy4-flash"},
                    clear=False,
                ),
                mock.patch.object(server, "ENV_PATH", env_f),
                mock.patch.object(server, "discover_local_provider_keys", return_value={}),
                mock.patch.object(opencode_catalog, "OPENCODE_CATALOG_PATH", cat),
            ):
                opencode_catalog._MTIME_CACHE.clear()
                cfg = server.load_config()
                self.assertEqual(cfg.get("DEEPSEEK_OPENCODE_GO_ALLOWLIST"), "step-5,hy4-flash")
                self.assertTrue(server._is_zero_cost_allowed("opencode-go", "step-5", cfg=cfg))
                self.assertTrue(server._is_zero_cost_allowed("opencode-go", "hy4-flash", cfg=cfg))
                self.assertFalse(server._is_zero_cost_allowed("opencode-go", "glm-5.3", cfg=cfg))


class OverloadCooldownTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.st = self.tmp / "router-state.json"
        self.lk = self.tmp / "router-state.lock"
        self.now = 1_700_000_000.0
        self.label = "opencode-go/iceman-contributor-free"
        self.overload_body = (
            'Rate limit atteint (HTTP 429) sur iceman-contributor-free: '
            '{"error":{"type":"server_error","message":"The inference service is overloaded. Please try again later."}}'
        )

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _state(self) -> dict:
        return json.loads(self.st.read_text(encoding="utf-8"))

    def test_classify_overload_429_as_model_only(self) -> None:
        reason, cooldown, provider_level = router._classify_failure(
            self.overload_body, 429, "rate_limit"
        )
        self.assertEqual(reason, "http_429_overloaded")
        self.assertEqual(cooldown, 60.0)
        self.assertFalse(provider_level)

        reason, _, provider_level = router._classify_failure(
            'HTTP 429 {"type":"server_error","message":"busy"}',
            429,
            "rate_limit",
        )
        self.assertEqual(reason, "http_429_overloaded")
        self.assertFalse(provider_level)

        reason, _, _ = router._classify_failure(
            'HTTP 429 GoUsageLimitError: monthly usage limit reached',
            429,
            "rate_limit",
        )
        self.assertNotEqual(reason, "http_429_overloaded")

    def test_overload_cooldown_escalates_respects_retry_after_and_resets_on_success(self) -> None:
        expected = [60.0, 120.0, 300.0, 600.0, 600.0]
        for i, exp_cd in enumerate(expected):
            t = self.now + i
            router.record_failure(
                self.label,
                self.overload_body + " retryAfterMs: 8000",
                status_code=429,
                kind="rate_limit",
                state_path=self.st,
                lock_path=self.lk,
                now=t,
            )
            state = self._state()
            cd = state["model_cooldowns"][self.label]
            self.assertEqual(cd["reason"], "http_429_overloaded")
            self.assertAlmostEqual(cd["until"] - t, exp_cd, delta=0.2)
            self.assertNotIn("opencode-go", state.get("provider_cooldowns") or {})

        router.record_failure(
            self.label,
            self.overload_body + " retryAfterMs: 90000",
            status_code=429,
            kind="rate_limit",
            state_path=self.st,
            lock_path=self.lk,
            now=self.now + 10,
        )
        cd = self._state()["model_cooldowns"][self.label]
        self.assertAlmostEqual(cd["until"] - (self.now + 10), 600.0, delta=0.2)

        router.record_success(self.label, 1.2, state_path=self.st, lock_path=self.lk, now=self.now + 20)
        state = self._state()
        self.assertNotIn(self.label, state.get("model_cooldowns") or {})
        self.assertNotIn(self.label, state.get("model_failures") or {})

        router.record_failure(
            self.label,
            self.overload_body + " retryAfterMs: 90000",
            status_code=429,
            kind="rate_limit",
            state_path=self.st,
            lock_path=self.lk,
            now=self.now + 30,
        )
        cd = self._state()["model_cooldowns"][self.label]
        self.assertAlmostEqual(cd["until"] - (self.now + 30), 90.0, delta=0.2)
        self.assertEqual(self._state().get("provider_cooldowns") or {}, {})

    def test_plain_http_429_respects_retry_after_when_larger_than_base(self) -> None:
        router.record_failure(
            "tokenlab/DeepSeek-V4.1-Flash",
            "HTTP 429 Too Many Requests retry-after: 120",
            status_code=429,
            kind="rate_limit",
            state_path=self.st,
            lock_path=self.lk,
            now=self.now,
        )
        cd = self._state()["model_cooldowns"]["tokenlab/DeepSeek-V4.1-Flash"]
        self.assertEqual(cd["reason"], "http_429")
        self.assertAlmostEqual(cd["until"] - self.now, 120.0, delta=0.2)

    def test_plan_skips_cooling_overloaded_model_when_healthy_candidate_exists(self) -> None:
        router.record_failure(
            self.label,
            self.overload_body,
            status_code=429,
            kind="rate_limit",
            state_path=self.st,
            lock_path=self.lk,
            now=self.now,
        )
        plan, claimed = router.plan_and_claim_first(
            [self.label, "opencode-go/beam-contributor"],
            [],
            {},
            state_path=self.st,
            lock_path=self.lk,
            now=self.now + 1,
            quota_snapshot={},
        )
        labels = [lbl for lbl, _, _ in plan]
        self.assertEqual(claimed, "opencode-go/beam-contributor")
        self.assertEqual(labels[0], "opencode-go/beam-contributor")
        self.assertNotIn(self.label, labels)


class OpenCodeSharedCooldownTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.st = self.tmp / "router-state.json"
        self.lk = self.tmp / "router-state.lock"
        self.oc = self.tmp / "opencode-cooldowns.json"
        self.now = 1_800_000_000.0
        self.st.write_text(json.dumps(router._empty_state()))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_plan_respects_active_opencode_model_and_provider_cooldowns(self) -> None:
        self.oc.write_text(
            json.dumps(
                {
                    "model_cooldowns": {
                        "opencode-go/beam-contributor": {
                            "until": self.now + 180,
                            "reason": "transient-429",
                        }
                    },
                    "provider_cooldowns": {
                        "infron": {"until": self.now + 180, "reason": "infron-rate-limit"}
                    },
                }
            ),
            encoding="utf-8",
        )
        plan, claimed = router.plan_and_claim_first(
            [
                "opencode-go/beam-contributor",
                "infron/deepseek/deepseek-v4.1-flash:free",
                "tokenlab/DeepSeek-V4.1-Flash",
            ],
            [],
            {},
            state_path=self.st,
            lock_path=self.lk,
            now=self.now,
            quota_snapshot={},
        )
        labels = [lbl for lbl, _, _ in plan]
        self.assertEqual(claimed, "tokenlab/DeepSeek-V4.1-Flash")
        self.assertEqual(labels[0], "tokenlab/DeepSeek-V4.1-Flash")
        self.assertNotEqual(labels[0], "opencode-go/beam-contributor")
        self.assertNotIn("infron/deepseek/deepseek-v4.1-flash:free", labels[:1])

    def test_expired_missing_and_malformed_opencode_cooldowns_are_ignored(self) -> None:
        plan_missing, claimed_missing = router.plan_and_claim_first(
            ["opencode-go/beam-contributor", "tokenlab/DeepSeek-V4.1-Flash"],
            [],
            {},
            state_path=self.st,
            lock_path=self.lk,
            now=self.now,
            quota_snapshot={},
        )
        self.assertEqual(claimed_missing, "opencode-go/beam-contributor")
        self.assertEqual(plan_missing[0][0], "opencode-go/beam-contributor")

        self.st.write_text(json.dumps(router._empty_state()))
        self.oc.write_text("{not-json", encoding="utf-8")
        _, claimed_bad = router.plan_and_claim_first(
            ["opencode-go/beam-contributor", "tokenlab/DeepSeek-V4.1-Flash"],
            [],
            {},
            state_path=self.st,
            lock_path=self.lk,
            now=self.now + 1,
            quota_snapshot={},
        )
        self.assertEqual(claimed_bad, "opencode-go/beam-contributor")

        self.st.write_text(json.dumps(router._empty_state()))
        self.oc.write_text(
            json.dumps(
                {
                    "model_cooldowns": {
                        "opencode-go/beam-contributor": {
                            "until": self.now - 10,
                            "reason": "transient-429",
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        _, claimed_expired = router.plan_and_claim_first(
            ["opencode-go/beam-contributor", "tokenlab/DeepSeek-V4.1-Flash"],
            [],
            {},
            state_path=self.st,
            lock_path=self.lk,
            now=self.now + 2,
            quota_snapshot={},
        )
        self.assertEqual(claimed_expired, "opencode-go/beam-contributor")

    def test_cheapllm_is_a_capped_rpm_provider(self) -> None:
        import policy

        self.assertIn("cheapllm", policy.CAPPED_RPM_PROVIDERS)
        self.assertIn("cheapllm", common.CAPPED_RPM_PROVIDERS)
        self.assertIn("cheapllm", router.CAPPED_RPM_PROVIDERS)


if __name__ == "__main__":
    unittest.main()
