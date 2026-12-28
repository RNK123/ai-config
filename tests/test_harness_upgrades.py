"""Offline unit tests for Step 5 (Track B) harness upgrades."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "free-router" / "src"
CLI_PATH = ROOT / "free-router" / "bin" / "free-router"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import bench  # noqa: E402
import router  # noqa: E402
import server  # noqa: E402
import symbiosis  # noqa: E402


def _load_cli_module():
    loader = importlib.machinery.SourceFileLoader("free_router_cli", str(CLI_PATH))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class TestRouterLatencyAndFailureCost(unittest.TestCase):
    def test_records_latency_and_failure_cost_in_runtime_health(self):
        with tempfile.TemporaryDirectory() as tmp:
            sp = Path(tmp) / "router-state.json"
            lp = Path(tmp) / ".router-state.lock"
            now = 1_700_000_000.0
            router.record_success(
                "prov/m1",
                2.0,
                input_tokens=100,
                output_tokens=50,
                state_path=sp,
                lock_path=lp,
                now=now,
            )
            router.record_failure(
                "prov/m1",
                "http_504 gateway timeout",
                status_code=504,
                kind="timeout",
                latency_s=30.0,
                input_tokens=200,
                output_tokens=10,
                state_path=sp,
                lock_path=lp,
                now=now + 1.0,
            )
            rh = router.get_runtime_health(state_path=sp, now=now + 2.0)
            row = rh["prov/m1"]
            self.assertEqual(row["ok"], 1)
            self.assertEqual(row["err"], 1)
            self.assertEqual(row["total"], 2)
            self.assertAlmostEqual(row["err_s"], 30.0, places=2)
            self.assertEqual(row["err_tok"], 210)
            self.assertAlmostEqual(row["max_s"], 2.0, places=3)
            self.assertAlmostEqual(row["p95_s"], 2.0, places=3)
            self.assertEqual(row["lat_sample_count"], 1)
            self.assertAlmostEqual(row["wasted_time_ratio"], round(30.0 / 32.0, 4), places=4)

            state = json.loads(sp.read_text(encoding="utf-8"))
            st = state["stats"]["prov/m1"]
            self.assertEqual(st["err_in_tok"], 200)
            self.assertEqual(st["err_out_tok"], 10)
            self.assertAlmostEqual(st["err_s"], 30.0, places=2)

    def test_non_polluting_concurrency_429_does_not_bump_failure_cost(self):
        with tempfile.TemporaryDirectory() as tmp:
            sp = Path(tmp) / "router-state.json"
            lp = Path(tmp) / ".router-state.lock"
            now = 1_700_000_000.0
            router.record_failure(
                "prov/m2",
                "HTTP 429 too many concurrent requests",
                status_code=429,
                kind="rate_limit",
                latency_s=15.0,
                input_tokens=500,
                output_tokens=50,
                state_path=sp,
                lock_path=lp,
                now=now,
            )
            state = json.loads(sp.read_text(encoding="utf-8"))
            st = (state.get("stats") or {}).get("prov/m2") or {}
            self.assertEqual(float(st.get("err_s", 0.0)), 0.0)
            self.assertEqual(int(st.get("err_in_tok", 0)), 0)
            self.assertEqual(int(st.get("err_out_tok", 0)), 0)

    def test_model_health_tier_bumps_for_slow_or_wasteful_models(self):
        fast_state = {
            "stats": {
                "p/fast": {"ok": 3, "err": 0, "avg_s": 2.0, "p95_s": 3.0, "err_s": 0.0},
            },
            "model_failures": {},
        }
        tier_fast, _er, _st = router._model_health(fast_state, "p/fast")
        self.assertEqual(tier_fast, 0)

        heavy_state = {"stats": {"p/heavy": {"ok": 5, "err": 0, "avg_s": 40.0, "p95_s": 75.0, "lat_sample_count": 5, "err_s": 0.0}}, "model_failures": {}}
        self.assertEqual(router._model_health(heavy_state, "p/heavy")[0], 0)

        slow_state = {"stats": {"p/slow": {"ok": 5, "err": 0, "avg_s": 60.0, "p95_s": 135.0, "lat_sample_count": 5, "err_s": 0.0}}, "model_failures": {}}
        tier_slow, _er, _st = router._model_health(slow_state, "p/slow")
        self.assertGreaterEqual(tier_slow, 1)

        wasteful_state = {"stats": {"p/waste": {"ok": 2, "err": 2, "avg_s": 5.0, "sum_s": 10.0, "p95_s": 10.0, "err_s": 40.0}}, "model_failures": {}}
        tier_waste, _er, _st = router._model_health(wasteful_state, "p/waste")
        self.assertGreaterEqual(tier_waste, 1)

    def test_nearest_rank_p95_and_twenty_sample_cap(self):
        entry: dict = {}
        for i in range(1, 26):
            router._update_latency_samples(entry, float(i))
        self.assertEqual(len(entry["lat_samples"]), 20)
        self.assertEqual(entry["lat_samples"][0], 6.0)
        self.assertEqual(entry["lat_samples"][-1], 25.0)
        # Nearest-rank 95th percentile of 20 values [6..25]: index ceil(0.95*20)-1 = 18 -> 24.0
        self.assertAlmostEqual(entry["p95_s"], 24.0, places=3)
        self.assertAlmostEqual(entry["max_s"], 25.0, places=3)


class TestSymbiosisRuntimeHealthLatency(unittest.TestCase):
    def test_error_streak_case_remains_045(self):
        mult, degraded, *_ = symbiosis._evaluate_runtime_health(
            {"ok": 0, "err": 3, "total": 3, "err_rate": 1.0, "fail_streak": 3}
        )
        self.assertAlmostEqual(mult, 0.45, places=4)
        self.assertTrue(degraded)

    def test_high_p95_caps_multiplier_to_072(self):
        self.assertAlmostEqual(symbiosis._evaluate_runtime_health({"ok": 5, "err": 0, "total": 5, "err_rate": 0.0, "fail_streak": 0, "p95_s": 75.0, "lat_sample_count": 5, "wasted_time_ratio": 0.0})[0], 1.0, places=4)
        self.assertAlmostEqual(symbiosis._evaluate_runtime_health({"ok": 4, "err": 0, "total": 4, "err_rate": 0.0, "fail_streak": 0, "p95_s": 150.0, "lat_sample_count": 4, "wasted_time_ratio": 0.0})[0], 1.0, places=4)
        mult, *_ = symbiosis._evaluate_runtime_health({"ok": 5, "err": 0, "total": 5, "err_rate": 0.0, "fail_streak": 0, "p95_s": 135.0, "lat_sample_count": 5, "wasted_time_ratio": 0.0})
        self.assertAlmostEqual(mult, 0.72, places=4)

    def test_high_wasted_time_ratio_caps_multiplier_to_072(self):
        mult, *_ = symbiosis._evaluate_runtime_health({"ok": 2, "err": 2, "total": 4, "err_rate": 0.5, "fail_streak": 0, "p95_s": 10.0, "lat_sample_count": 2, "wasted_time_ratio": 0.6})
        self.assertLessEqual(mult, 0.72)

    def test_total_below_three_ignores_high_p95(self):
        mult, *_ = symbiosis._evaluate_runtime_health({"ok": 2, "err": 0, "total": 2, "err_rate": 0.0, "fail_streak": 0, "p95_s": 150.0, "lat_sample_count": 2, "wasted_time_ratio": 0.9})
        self.assertAlmostEqual(mult, 1.0, places=4)

    def test_high_error_rate_with_enough_samples_stays_035(self):
        mult, degraded, *_ = symbiosis._evaluate_runtime_health(
            {"ok": 1, "err": 5, "total": 6, "err_rate": 0.8333, "fail_streak": 0, "p95_s": 80.0}
        )
        self.assertAlmostEqual(mult, 0.35, places=4)
        self.assertTrue(degraded)


class TestServerSecretHardening(unittest.TestCase):
    def test_protected_secret_paths(self):
        for rel in (
            "~/.aws/credentials",
            "~/.kube/config",
            "~/.gnupg/secring.gpg",
            "~/.gnupg/private-keys-v1.d/abc.key",
            "~/.docker/config.json",
            "~/.npmrc",
            "~/.pypirc",
        ):
            with self.subTest(path=rel):
                self.assertTrue(server._is_protected_secret_path(Path(rel)))

    def test_allowed_paths(self):
        for raw in ("/tmp/project/.env.example", "~/.ssh/id_ed25519.pub"):
            with self.subTest(path=raw):
                self.assertFalse(server._is_protected_secret_path(Path(raw)))


class TestServerCriticModeAndToolCount(unittest.TestCase):
    def test_exact_five_tools_and_free_ask_schema(self):
        self.assertEqual(len(server.TOOLS), 5)
        names = {t["name"] for t in server.TOOLS}
        self.assertEqual(
            names,
            {"free_analyze_files", "free_write_draft", "free_agent_task", "free_agent_status", "free_ask"},
        )
        ask_tool = next(t for t in server.TOOLS if t["name"] == "free_ask")
        props = ask_tool["inputSchema"]["properties"]
        self.assertEqual(props["mode"]["enum"], ["default", "critic"])
        self.assertIn("exclude_model", props)

    def test_free_ask_critic_mode_passes_adversarial_prompt_and_excluded_model(self):
        captured = {}

        def fake_call_llm(messages, **kwargs):
            captured["messages"] = messages
            captured["kwargs"] = kwargs
            return "CRITIC OUTPUT [VERDICT: PASS]", "prov/good-model"

        with tempfile.TemporaryDirectory() as td:
            tmp_state = Path(td) / "router-state.json"
            orig_record = router.record_critic_verdict

            def _isolated_record(model, verdict, **kwargs):
                kwargs["state_path"] = tmp_state
                return orig_record(model, verdict, **kwargs)

            with (
                mock.patch.object(router, "STATE_PATH", tmp_state),
                mock.patch.object(router, "record_critic_verdict", side_effect=_isolated_record),
                mock.patch.object(server, "call_llm", side_effect=fake_call_llm),
            ):
                result = server.handle_tool_call(
                    "free_ask",
                    {"prompt": "diff --git a/x b/x", "mode": "critic", "exclude_model": "prov/bad-model"},
                )
        self.assertFalse(result["isError"])
        self.assertIn("CRITIC OUTPUT", json.dumps(result))
        sys_msg = captured["messages"][0]["content"]
        usr_msg = captured["messages"][1]["content"]
        self.assertIn("adversarial", sys_msg.lower())
        self.assertIn("VERDICT: PASS", usr_msg)
        self.assertIn("CHANGES_REQUESTED", usr_msg)
        self.assertEqual(captured["kwargs"].get("exclude_models"), {"prov/bad-model"})

    def test_free_ask_default_mode_omits_exclude_models_and_plain_prompt(self):
        captured = {}

        def fake_call_llm(messages, **kwargs):
            captured["messages"] = messages
            captured["kwargs"] = kwargs
            return "DEFAULT OUTPUT", "prov/m1"

        with mock.patch.object(server, "call_llm", side_effect=fake_call_llm):
            result = server.handle_tool_call("free_ask", {"prompt": "hello world"})
        self.assertFalse(result["isError"])
        self.assertIn("DEFAULT OUTPUT", json.dumps(result))
        self.assertEqual(captured["messages"], [{"role": "user", "content": "hello world"}])
        self.assertNotIn("exclude_models", captured["kwargs"])


class _FakeClient:
    def __init__(self):
        self.name = "mock"
        self.prompts: list[str] = []

    def call(self, model_id, prompt, max_tokens=1024, tools=None):
        self.prompts.append(prompt)
        if tools is not None:
            return {
                "ok": True,
                "latency_s": 0.5,
                "usage": {},
                "msg": {"content": "", "tool_calls": []},
            }
        if "Review the following git diff" in prompt:
            content = json.dumps({
                "bugs": [
                    {"id": "shell-bypass", "severity": "high", "fix": "Use argv list and avoid shell=True regex bypass"},
                    {"id": "lock-leak", "severity": "high", "fix": "Release flock and close file handle in finally block"},
                ],
                "verdict": "CHANGES_REQUESTED",
            })
        elif "filter_free_defaults" in prompt:
            content = (
                "def filter_free_defaults(candidates, cooldowns, now):\n"
                "    return [\n"
                "        c['name'] for c in candidates\n"
                "        if c['tier'] in {'FREE', 'GO_ECO'} and cooldowns.get(c['name'], 0.0) <= now\n"
                "    ]\n\n"
                "def update_cooldown_on_result(state, name, ok, now, duration_s=30.0):\n"
                "    if ok:\n"
                "        state['cooldowns'].pop(name, None)\n"
                "        state['fail_streak'][name] = 0\n"
                "    else:\n"
                "        state['fail_streak'][name] = state['fail_streak'].get(name, 0) + 1\n"
                "        state['cooldowns'][name] = now + duration_s\n"
                "    return state\n"
            )
        else:
            content = ""
        return {"ok": True, "latency_s": 0.5, "usage": {}, "msg": {"content": content}}


class TestBenchRealRegressionTasks(unittest.TestCase):
    def test_eval_real_diff_review_scoring(self):
        good = json.dumps({
            "bugs": [
                {"id": "regex_bypass", "severity": "high", "fix": "avoid shell=True and anchor validation"},
                {"id": "flock_leak", "severity": "high", "fix": "release flock in finally block"},
            ],
            "verdict": "CHANGES_REQUESTED",
        })
        p, t, clean, err = bench.eval_real_diff_review(good)
        self.assertEqual((p, t, clean, err), (4, 4, True, ""))

        partial = json.dumps({
            "bugs": [{"id": "regex_bypass", "severity": "high", "fix": "avoid shell=True"}],
            "verdict": "CHANGES_REQUESTED",
        })
        p2, t2, *_ = bench.eval_real_diff_review(partial)
        self.assertEqual(t2, 4)
        self.assertLess(p2, 4)

        p3, t3, *_ = bench.eval_real_diff_review("not json at all")
        self.assertEqual((p3, t3), (0, 4))

    def test_bench_model_quick_runs_two_tasks(self):
        client = _FakeClient()
        res = bench.bench_model(client, "m1", quick=True)
        self.assertEqual(res["ok_tasks"], 2)
        self.assertEqual(res["total_tasks"], 2)
        self.assertIsNone(res["reasoning"])
        self.assertIsNone(res["analyze"])
        self.assertIsNone(res["agent"])
        self.assertEqual(res["overall"], res["coding"])
        self.assertNotIn("real_regression", res)

    def test_bench_model_non_quick_without_real_tasks_runs_four_tasks(self):
        client = _FakeClient()
        res = bench.bench_model(client, "m1", quick=False, include_real_tasks=False)
        self.assertEqual(res["total_tasks"], 4)
        self.assertNotIn("real_regression", res)
        self.assertNotIn("real_diff_review", res["tasks"])

    def test_bench_model_with_real_tasks_runs_six_tasks_and_scores_regression(self):
        client = _FakeClient()
        res = bench.bench_model(client, "m1", quick=False, include_real_tasks=True)
        self.assertEqual(res["total_tasks"], 6)
        self.assertIn("real_diff_review", res["tasks"])
        self.assertIn("real_policy_fix", res["tasks"])
        self.assertEqual(res["tasks"]["real_diff_review"]["score"], 1.0)
        self.assertEqual(res["tasks"]["real_policy_fix"]["score"], 1.0)
        expected = round(
            (res["tasks"]["real_diff_review"]["score"] + res["tasks"]["real_policy_fix"]["score"]) / 2.0,
            4,
        )
        self.assertEqual(res["real_regression"], expected)


class TestCliParser(unittest.TestCase):
    def setUp(self):
        self.cli = _load_cli_module()

    def test_review_and_bench_real_tasks_args(self):
        parser = self.cli.build_parser()
        ns1 = parser.parse_args(["review", "--diff", "--exclude-model", "foo/bar"])
        self.assertEqual(ns1.command, "review")
        self.assertTrue(ns1.diff)
        self.assertEqual(ns1.exclude_model, "foo/bar")

        ns2 = parser.parse_args(["bench", "--real-tasks"])
        self.assertEqual(ns2.command, "bench")
        self.assertTrue(ns2.real_tasks)

        ns3 = parser.parse_args(["review", "--cached", "--files", "a.py", "b.py"])
        self.assertEqual(ns3.command, "review")
        self.assertTrue(ns3.cached)
        self.assertEqual(ns3.files, ["a.py", "b.py"])

    def test_cmd_status_prints_p95_and_err_s_when_present(self):
        fake_snap = {
            "today": "2026-12-27",
            "quota": None,
            "providers": {},
            "cooldowns": {},
            "stats": {
                "prov/m1": {"ok": 5, "err": 2, "avg_s": 3.4, "p95_s": 12.5, "err_s": 40.0},
            },
        }
        ns = self.cli.build_parser().parse_args(["status"])
        buf = io.StringIO()
        with mock.patch.object(router, "get_status_snapshot", return_value=fake_snap), redirect_stdout(buf):
            self.cli.cmd_status(ns)
        out = buf.getvalue()
        self.assertIn("p95=12.5s", out)
        self.assertIn("err_s=40.0s", out)


if __name__ == "__main__":
    unittest.main()
