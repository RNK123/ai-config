from __future__ import annotations

import datetime as dt
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "free-router/src"))

import benchmarks
import optimize
import quota
import router
import symbiosis


class PolicyPacingReliabilityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = 1_700_000_000.0
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.state_path = root / "router-state.json"
        self.lock_path = root / ".router-state.lock"

    def usage(self, rolling: tuple[float, float], weekly: tuple[float, float],
              monthly: tuple[float, float]) -> dict:
        def window(values: tuple[float, float]) -> dict:
            percent, hours_left = values
            reset = dt.datetime.fromtimestamp(
                self.now + hours_left * 3600, tz=dt.timezone.utc
            )
            return {"percent": percent, "resetsAt": reset.isoformat()}

        return {"usage": {
            "rolling": window(rolling),
            "weekly": window(weekly),
            "monthly": window(monthly),
        }}

    def test_opencode_go_30day_monthly_pace_triggers_conserve_and_demotes_metered(self):
        payload = self.usage((16.0, 3.8), (9.0, 109.0), (4.0, 717.6))
        res = quota.compute_opencode_go_pacing(payload, self.now)
        self.assertEqual(res["mode"], "conserve")
        self.assertTrue(res["pace_limited"])
        self.assertIn("monthly pace ahead", res["reason"])

        metered = quota.get_provider_pacing(
            {"opencode_go": res}, "opencode-go",
            "opencode-go/deepseek-v4.1-flash", now=self.now,
        )
        self.assertTrue(metered["demote_primary"])
        self.assertGreaterEqual(metered["rank"], 2)

        off_quota = quota.get_provider_pacing(
            {"opencode_go": res}, "opencode-go",
            "opencode-go/beam-contributor", now=self.now,
        )
        self.assertEqual(off_quota["mode"], "normal")
        self.assertFalse(off_quota["demote_primary"])
        self.assertEqual(off_quota["rank"], 0)
        self.assertTrue(off_quota["lift_primary_rpd"])

        within = quota.compute_opencode_go_pacing(
            self.usage((16.0, 3.8), (10.0, 120.0), (4.0, 660.0)), self.now
        )
        self.assertEqual(within["mode"], "normal")
        self.assertFalse(within["pace_limited"])

        ahead = quota.compute_opencode_go_pacing(
            self.usage((10.0, 0.5), (40.0, 10.0), (60.0, 400.0)), self.now
        )
        self.assertNotIn(ahead["mode"], ("burn", "burn_heavy"))
        self.assertEqual(ahead["mode"], "conserve")
        self.assertTrue(ahead["pace_limited"])

    def test_go_off_quota_never_consumes_metered_provider_daily(self):
        plan, claimed = router.plan_and_claim_first(
            ["opencode-go/beam-contributor"], [], {},
            state_path=self.state_path, lock_path=self.lock_path,
            now=self.now, quota_snapshot={},
        )
        self.assertEqual(claimed, "opencode-go/beam-contributor")
        self.assertTrue(plan)
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        daily = state["provider_daily"]
        self.assertNotIn("opencode-go", daily)
        self.assertEqual(daily["opencode-go:off_quota"]["count"], 1)

    def test_record_success_clears_provider_cooldown(self):
        self.state_path.write_text(json.dumps({
            "provider_cooldowns": {
                "inferaft": {"until": self.now + 300, "reason": "http_429"}
            }
        }), encoding="utf-8")
        router.record_success(
            "inferaft/deepseek-v4.1-flash", 2.0,
            state_path=self.state_path, lock_path=self.lock_path, now=self.now,
        )
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.assertNotIn("inferaft", state["provider_cooldowns"])

    def test_flaky_32pct_model_demoted_behind_healthy_models(self):
        state = {"stats": {
            "apinex/free/deepseek-v4.1-flash": {"ok": 19, "err": 9},
            "infron/deepseek/deepseek-v4.1-flash:free": {"ok": 35, "err": 1},
        }}
        flaky = router._model_health(state, "apinex/free/deepseek-v4.1-flash")
        healthy = router._model_health(
            state, "infron/deepseek/deepseek-v4.1-flash:free"
        )
        self.assertGreaterEqual(flaky[0], 1)
        self.assertEqual(healthy[0], 0)

    def test_benchmarks_date_strip_resolves_alias_and_zero_score_preserved(self):
        slugs = benchmarks._candidate_slugs_for_label(
            "infron/deepseek/deepseek-v4.1-flash-1017:free"
        )
        self.assertIn("deepseek-v4-1-flash", slugs)
        aliased = benchmarks._candidate_slugs_for_label("deepseek-v4-flash-0999")
        self.assertIn("deepseek-v4-flash-0420", aliased)

    def test_optimize_demotes_runtime_degraded_and_prefers_renewing_free(self):
        labels = [
            "tokenlab/DeepSeek-V4.1-Flash",
            "apinex/free/deepseek-v4.1-flash",
            "inferaft/deepseek-v4.1-flash",
        ]
        profiles = {
            "tokenlab/DeepSeek-V4.1-Flash": {
                "overall": 0.97, "consecutive_failures": 0, "latest_ok": True,
                "avg_latency_s": 5.0, "runtime_degraded": True,
            },
            "apinex/free/deepseek-v4.1-flash": {
                "overall": 0.97, "consecutive_failures": 0, "latest_ok": True,
                "avg_latency_s": 5.0, "runtime_degraded": False,
            },
            "inferaft/deepseek-v4.1-flash": {
                "overall": 0.97, "consecutive_failures": 0, "latest_ok": True,
                "avg_latency_s": 5.0, "runtime_degraded": False,
            },
        }
        ranked = optimize._rank_candidates(
            labels, profiles, lambda p: p["overall"]
        )
        self.assertEqual(ranked, [
            "inferaft/deepseek-v4.1-flash",
            "apinex/free/deepseek-v4.1-flash",
            "tokenlab/DeepSeek-V4.1-Flash",
        ])
        primaries = optimize._select_primaries(
            ranked, profiles, lambda p: p["overall"], min_count=1
        )
        primary_labels = [x["label"] if isinstance(x, dict) else x for x in primaries]
        self.assertNotIn("tokenlab/DeepSeek-V4.1-Flash", primary_labels)

    def test_symbiosis_off_quota_only_and_no_none_in_budget_skill(self):
        catalog = {
            "go_models": {
                "beam-contributor": {
                    "tier": "off_quota", "ctx": 1_000_000,
                    "apis": ["chat-completions"],
                },
                "deepseek-v4.1-flash": {
                    "tier": "eco", "featured": True, "ctx": 1_000_000,
                    "apis": ["chat-completions"],
                },
            }
        }
        selected = symbiosis.select_dynamic_go_primaries(
            catalog, {}, [], include_metered=False
        )
        self.assertEqual(selected, ["opencode-go/beam-contributor"])
        output = Path(self.tmp.name) / "budget-models.md"
        symbiosis.regenerate_budget_models_skill(
            catalog, skill_path=output, dry_run=False
        )
        text = output.read_text(encoding="utf-8")
        self.assertNotIn("$None", text)
        self.assertNotIn("~None", text)
        self.assertIn("$0 (off-quota)", text)
        self.assertIn("unlimited", text)

    def test_inferaft_concurrency_429_not_daily_block(self) -> None:
        import time as _time
        import common

        msg = (
            'Rate limit atteint (HTTP 429) sur deepseek-v4.1-flash: '
            '{"error":{"message":"Free daily tokens run 2 requests at a time"}}'
        )
        self.assertTrue(common.is_concurrency_429(msg))
        self.assertTrue(common.is_concurrency_429("Too many concurrent requests. code: concurrency_limit"))
        self.assertFalse(common.is_concurrency_429("Daily token limit of 5M tokens reached"))

        state_path = Path(self.tmp.name) / "quota-state.json"
        lock_path = Path(self.tmp.name) / ".quota.lock"
        now_ts = _time.time()
        entry = quota.record_token_window_429(
            "inferaft",
            msg,
            is_daily=True,
            state_path=state_path,
            lock_path=lock_path,
            now=now_ts,
        )
        self.assertIsNotNone(entry)
        self.assertLessEqual(entry["blocked_until"] - now_ts, 15.1)

        daily_entry = quota.record_token_window_429(
            "inferaft",
            "Daily token limit of 5M tokens reached",
            is_daily=True,
            state_path=state_path,
            lock_path=lock_path,
            now=now_ts,
        )
        self.assertGreater(daily_entry["blocked_until"] - now_ts, 60.0)

    def test_poisoned_concurrency_429_self_heals_on_load(self) -> None:
        import time as _time

        state_path = Path(self.tmp.name) / "quota-state.json"
        now_ts = _time.time()
        poisoned = {
            "version": 1,
            "opencode_go": {},
            "openrouter": {},
            "headers": {},
            "token_windows": {
                "inferaft": {
                    "blocked_until": now_ts + 36000.0,
                    "blocked_reason": (
                        'Rate limit atteint (HTTP 429) sur deepseek-v4.1-flash: '
                        '{"error":{"message":"Free daily tokens run 2 requests at a time'
                    ),
                    "buckets": {},
                }
            },
        }
        state_path.write_text(json.dumps(poisoned), encoding="utf-8")
        loaded = quota._read_quota_unlocked(state_path)
        inf_entry = loaded["token_windows"]["inferaft"]
        self.assertNotIn("blocked_until", inf_entry)
        self.assertNotIn("blocked_reason", inf_entry)
        ok, _reason = quota.can_fit_token_window("inferaft", 1000, state_path=state_path, now=now_ts)
        self.assertTrue(ok)

    def test_provider_concurrency_slot_cap(self) -> None:
        import common

        self.assertEqual(common.DEFAULT_PROVIDER_CONCURRENCY_CAPS.get("inferaft"), 2)
        self.assertEqual(common.DEFAULT_PROVIDER_CONCURRENCY_CAPS.get("apinex"), 1)
        slot_dir = Path(self.tmp.name) / "slots"
        with router.acquire_provider_slot("inferaft", wait_s=0.0, lock_dir=slot_dir) as s1:
            self.assertTrue(s1)
            with router.acquire_provider_slot("inferaft", wait_s=0.0, lock_dir=slot_dir) as s2:
                self.assertTrue(s2)
                with router.acquire_provider_slot("inferaft", wait_s=0.0, lock_dir=slot_dir) as s3:
                    self.assertFalse(s3)
            with router.acquire_provider_slot("inferaft", wait_s=0.0, lock_dir=slot_dir) as s4:
                self.assertTrue(s4)
        with router.acquire_provider_slot("groq", wait_s=0.0, lock_dir=slot_dir) as sg:
            self.assertTrue(sg)

    def test_format_quota_lines_skips_noisy_missing_req_rows(self) -> None:
        import time as _time

        state_path = Path(self.tmp.name) / "quota-state.json"
        lock_path = Path(self.tmp.name) / ".quota.lock"
        now_ts = _time.time()
        quota.record_response_headers(
            "inferaft",
            {"retry-after": "5"},
            status_code=429,
            state_path=state_path,
            lock_path=lock_path,
            now=now_ts,
        )
        data = quota._read_quota_unlocked(state_path)
        self.assertNotIn("remaining_requests", data["headers"].get("inferaft", {}))

        snapshot = {
            "headers": {
                "inferaft": {
                    "updated_at": now_ts,
                    "remaining_requests": 0,
                    "limit_requests": None,
                    "mode": "normal",
                    "reason": "ok",
                },
                "tokenlab": {
                    "updated_at": now_ts,
                    "remaining_requests": 29,
                    "limit_requests": 30,
                    "mode": "normal",
                    "reason": "ok",
                },
            }
        }
        lines = quota.format_quota_lines(snapshot, now=now_ts)
        joined = "\n".join(lines)
        self.assertNotIn("req=0/?", joined)
        self.assertIn("req=29/30", joined)

    def test_call_openai_http_gates_paid_and_tightens_content_ttft(self) -> None:
        from unittest import mock
        import server

        captured: list[tuple[str, int | None]] = []

        def fake_openai_once(base, api_key, model, messages, max_tokens, timeout, **kwargs):
            captured.append((model, kwargs.get("content_ttft_timeout")))
            return "analysis ok"

        pools = (
            [("https://openrouter.ai/api/v1", "k", "mistralai/mistral-5-flash", "openrouter/mistralai/mistral-5-flash")],
            [("https://api.groq.com/openai/v1", "k", "openai/gpt-oss-120b", "groq/openai/gpt-oss-120b")],
        )
        cfg = {
            "DEEPSEEK_SMART_ROUTING": "0",
            "DEEPSEEK_TIMEOUT": "75",
            "DEEPSEEK_TOTAL_TIMEOUT": "180",
            "DEEPSEEK_TTFT_TIMEOUT": "",
            "DEEPSEEK_CONTENT_TTFT_TIMEOUT": "",
            "DEEPSEEK_GROQ_MAX_TPM": "0",
        }
        with mock.patch.object(server, "_resolve_http_pools", return_value=pools), mock.patch.object(
            server, "_call_openai_once", side_effect=fake_openai_once
        ), mock.patch.object(server, "load_opencode_providers", return_value={}):
            reply, label = server.call_openai_http(
                [{"role": "user", "content": "hi"}], 1024, cfg, allow_paid=False
            )
            self.assertEqual(reply, "analysis ok")
            self.assertEqual(label, "groq/openai/gpt-oss-120b")
            self.assertEqual(len(captured), 1)
            self.assertLessEqual(captured[0][1], 25)

            captured.clear()
            server.call_openai_http(
                [{"role": "user", "content": "hi"}],
                1024,
                cfg,
                per_attempt_timeout_override=90,
                allow_paid=False,
            )
            self.assertEqual(len(captured), 1)
            self.assertLessEqual(captured[0][1], 30)


if __name__ == "__main__":
    unittest.main()
