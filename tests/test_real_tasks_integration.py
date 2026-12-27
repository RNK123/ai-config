"""Offline integration tests for real-task benchmark & p95 routing pipeline."""
from __future__ import annotations

import inspect
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

SRC_DIR = Path(__file__).resolve().parent.parent / "free-router" / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import bench  # noqa: E402
import optimize  # noqa: E402
import qualify  # noqa: E402
import symbiosis  # noqa: E402


class TestRealTasksPipelineIntegration(unittest.TestCase):
    def test_bench_opencode_model_real_tasks_flag(self):
        def fake_prompt(label: str, prompt: str, timeout: int = 55):
            return True, "def f(): pass", 1.2, ""

        def fake_harness(code: str, harness: str, total: int):
            if harness is bench.REAL_POLICY_FIX_HARNESS:
                return 5, 6, ""
            return total, total, ""

        with (
            mock.patch.object(qualify, "_run_opencode_prompt", side_effect=fake_prompt),
            mock.patch.object(bench, "run_python_harness", side_effect=fake_harness),
            mock.patch.object(bench, "eval_real_diff_review", return_value=(3, 4, True, "")),
        ):
            r_std = qualify.bench_opencode_model("opencode/test-m", include_real_tasks=False)
            self.assertEqual(r_std["total_tasks"], 2)
            self.assertNotIn("real_regression", r_std)

            r_real = qualify.bench_opencode_model("opencode/test-m", include_real_tasks=True)
            self.assertEqual(r_real["total_tasks"], 4)
            self.assertIn("real_diff_review", r_real["tasks"])
            self.assertIn("real_policy_fix", r_real["tasks"])
            expected = round((round(3 / 4, 4) + round(5 / 6, 4)) / 2.0, 4)
            self.assertEqual(r_real["real_regression"], expected)

    def test_optimize_compact_entry_and_rolling_profiles_real_regression(self):
        base_res = {"overall": 0.9, "coding": 0.9, "avg_latency_s": 2.0, "ok_tasks": 4, "total_tasks": 4, "clean_rate": 1.0, "tasks": {}}
        e_none = optimize._compact_entry(base_res)
        self.assertIsNone(e_none["real_regression"])

        e_old = optimize._compact_entry({**base_res, "real_regression": 0.40})
        e_new = optimize._compact_entry({**base_res, "real_regression": 0.90})
        self.assertEqual(e_new["real_regression"], 0.90)

        history = {
            "runs": [
                {"ts": "2026-12-20T00:00:00Z", "models": {"p/no-real": e_none, "p/with-real": e_old}},
                {"ts": "2026-12-27T00:00:00Z", "models": {"p/no-real": e_none, "p/with-real": e_new}},
            ]
        }
        profiles = optimize.compute_rolling_profiles(history)
        self.assertIsNone(profiles["p/no-real"]["real_regression"])
        expected_rr = round((0.55 * 0.90 + 0.30 * 0.40) / (0.55 + 0.30), 4)
        self.assertEqual(profiles["p/with-real"]["real_regression"], expected_rr)

    def test_draft_live_score_and_blend_real_regression(self):
        p_none = {"coding": 0.90, "overall": 0.85, "clean_rate": 1.0, "real_regression": None}
        base = 0.60 * 0.90 + 0.25 * 0.85 + 0.15 * 1.0
        self.assertAlmostEqual(optimize.draft_live_score(p_none), base, places=6)

        p_low = {**p_none, "real_regression": 0.20}
        p_high = {**p_none, "real_regression": 1.00}
        self.assertAlmostEqual(optimize.draft_live_score(p_low), 0.78 * base + 0.22 * 0.20, places=6)
        self.assertGreater(optimize.draft_live_score(p_high), optimize.draft_live_score(p_low))

    def test_symbiosis_runtime_scaling_and_go_primary_ranking_use_real_regression(self):
        profiles = {
            "prov/m": {
                "overall": 1.0,
                "coding": 1.0,
                "reasoning": 1.0,
                "analyze": 1.0,
                "agent": 1.0,
                "real_regression": 1.0,
            }
        }
        rh = {
            "prov/m": {
                "p95_s": 135.0,
                "lat_sample_count": 6,
                "total": 6,
                "err": 0,
                "ok": 6,
                "err_rate": 0.0,
                "fail_streak": 0,
                "wasted_time_ratio": 0.0,
            }
        }
        symbiosis.apply_runtime_reliability(profiles, rh)
        self.assertAlmostEqual(profiles["prov/m"]["real_regression"], 0.72, places=3)

        # Verify select_dynamic_go_primaries does not double-penalize live scores when overall_raw is set
        catalog_dp = {
            "go_models": {
                "m-scaled": {"tier": "eco", "apis": ["chat-completions"], "featured": True},
                "m-baseline": {"tier": "eco", "apis": ["chat-completions"], "featured": True},
            }
        }
        # m-scaled had raw coding=1.0 -> scaled by 0.72 -> 0.72 (with overall_raw=1.0);
        # m-baseline has raw coding=0.60, rr=1.0. Without double-penalty:
        # m-scaled = 0.65*0.72 + (0.35*0.50 + 0.04)*0.72 = 0.468 + 0.1548 = 0.6228
        # m-baseline = 0.65*0.60 + 0.35*0.50 + 0.04 = 0.6050 -> m-scaled MUST stay ahead!
        dp_profiles = {
            "opencode-go/m-scaled": {"overall": 0.72, "overall_raw": 1.0, "coding": 0.72, "runtime_reliability": 0.72},
            "opencode-go/m-baseline": {"overall": 0.60, "coding": 0.60, "runtime_reliability": 1.0},
        }
        ranked_dp = symbiosis.select_dynamic_go_primaries(
            catalog_dp,
            dp_profiles,
            ["opencode-go/m-baseline", "opencode-go/m-scaled"],
            role="draft",
            demoted=set(),
            pub_scores={},
        )
        self.assertEqual(ranked_dp[0], "opencode-go/m-scaled")

        catalog = {
            "go_models": {
                "m-weak": {"tier": "eco", "apis": ["chat-completions"], "featured": True},
                "m-strong": {"tier": "eco", "apis": ["chat-completions"], "featured": True},
            }
        }
        go_profiles = {
            "opencode-go/m-weak": {"overall": 0.90, "coding": 0.90, "real_regression": 0.25, "runtime_reliability": 1.0},
            "opencode-go/m-strong": {"overall": 0.90, "coding": 0.90, "real_regression": 0.95, "runtime_reliability": 1.0},
        }
        ranked = symbiosis.select_dynamic_go_primaries(
            catalog,
            go_profiles,
            ["opencode-go/m-weak", "opencode-go/m-strong"],
            role="draft",
            demoted=set(),
            pub_scores={},
        )
        self.assertEqual(ranked[0], "opencode-go/m-strong")

    def test_run_bench_and_maintain_real_tasks_and_p95_trigger(self):
        fake_res = {
            "label": "opencode/test-model",
            "provider": "opencode",
            "model": "test-model",
            "overall": 0.95,
            "coding": 0.95,
            "reasoning": 0.95,
            "analyze": 0.95,
            "agent": 0.95,
            "real_regression": 0.80,
            "avg_latency_s": 2.1,
            "ok_tasks": 4,
            "total_tasks": 4,
            "clean_rate": 1.0,
            "tasks": {
                "bugfix": {"passed": 6, "total": 6, "err": ""},
                "codegen": {"passed": 8, "total": 8, "err": ""},
            },
        }
        with tempfile.TemporaryDirectory() as td:
            out_path = Path(td) / "bench-results.json"
            buf = io.StringIO()
            with (
                mock.patch.object(bench, "load_free_targets", return_value=({}, {})),
                mock.patch.object(qualify, "list_opencode_free_models", return_value=["opencode/test-model"]),
                mock.patch.object(qualify, "bench_opencode_model", return_value=fake_res) as m_oc,
                redirect_stdout(buf),
            ):
                rc = bench.run_bench(
                    output=str(out_path),
                    quick=False,
                    include_opencode=True,
                    include_real_tasks=True,
                )
            self.assertEqual(rc, 0)
            m_oc.assert_called_once_with("opencode/test-model", timeout=55, include_real_tasks=True)
            saved = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertTrue(saved["include_real_tasks"])
            self.assertIn("TOP REAL-TASK REGRESSION", buf.getvalue())

        src = inspect.getsource(optimize.run_maintain)
        self.assertIn("include_real_tasks=True", src)
        self.assertIn("_evaluate_runtime_health", src)


if __name__ == "__main__":
    unittest.main()
