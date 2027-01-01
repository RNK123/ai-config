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
        # Sustainable early usage (4% with 29.9d left) stays normal under calibrated 8% margin + sustainable rate
        healthy_early = quota.compute_opencode_go_pacing(
            self.usage((16.0, 3.8), (9.0, 109.0), (4.0, 717.6)), self.now
        )
        self.assertEqual(healthy_early["mode"], "normal")
        self.assertFalse(healthy_early["pace_limited"])

        # Early-cycle spike (<10% elapsed, >20% used) triggers soft conserve (rank=1, no demotion)
        early_spike = quota.compute_opencode_go_pacing(
            self.usage((16.0, 3.8), (9.0, 109.0), (25.0, 717.6)), self.now
        )
        self.assertEqual(early_spike["mode"], "conserve")
        self.assertFalse(early_spike["pace_limited"])
        spike_metered = quota.get_provider_pacing(
            {"opencode_go": early_spike}, "opencode-go",
            "opencode-go/deepseek-v4.1-flash", now=self.now,
        )
        self.assertFalse(spike_metered["demote_primary"])
        self.assertEqual(spike_metered["rank"], 1)

        # Unsustainable monthly pace (<2.2%/d remaining rate) triggers hard conserve and demotes metered Go
        payload = self.usage((16.0, 3.8), (9.0, 109.0), (45.0, 717.6))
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
            self.usage((10.0, 0.5), (40.0, 10.0), (70.0, 400.0)), self.now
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
                "infron": {"until": self.now + 300, "reason": "http_429"}
            }
        }), encoding="utf-8")
        router.record_success(
            "infron/deepseek/deepseek-v4.1-flash:free", 2.0,
            state_path=self.state_path, lock_path=self.lock_path, now=self.now,
        )
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.assertNotIn("infron", state["provider_cooldowns"])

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
            "infron/deepseek/deepseek-v4.1-flash:free",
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
            "infron/deepseek/deepseek-v4.1-flash:free": {
                "overall": 0.97, "consecutive_failures": 0, "latest_ok": True,
                "avg_latency_s": 5.0, "runtime_degraded": False,
            },
        }
        ranked = optimize._rank_candidates(
            labels, profiles, lambda p: p["overall"]
        )
        self.assertEqual(ranked, [
            "infron/deepseek/deepseek-v4.1-flash:free",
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

    def test_token_window_concurrency_429_not_daily_block(self) -> None:
        import time as _time
        import common

        msg = (
            'Rate limit atteint (HTTP 429) sur deepseek-v4.1-flash: '
            '{"error":{"message":"Free daily tokens run 2 requests at a time"}}'
        )
        self.assertTrue(common.is_concurrency_429(msg))
        self.assertTrue(common.is_concurrency_429("Too many concurrent requests. code: concurrency_limit"))
        self.assertFalse(common.is_concurrency_429("Daily token limit reached"))

        state_path = Path(self.tmp.name) / "quota-state.json"
        lock_path = Path(self.tmp.name) / ".quota.lock"
        now_ts = _time.time()
        entry = quota.record_token_window_429(
            "infron",
            msg,
            is_daily=True,
            state_path=state_path,
            lock_path=lock_path,
            now=now_ts,
        )
        self.assertIsNotNone(entry)
        self.assertLessEqual(entry["blocked_until"] - now_ts, 15.1)

        daily_entry = quota.record_token_window_429(
            "infron",
            "Daily token limit reached",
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
                "infron": {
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
        inf_entry = loaded["token_windows"]["infron"]
        self.assertNotIn("blocked_until", inf_entry)
        self.assertNotIn("blocked_reason", inf_entry)
        ok, _reason = quota.can_fit_token_window("infron", 1000, state_path=state_path, now=now_ts)
        self.assertTrue(ok)

    def test_transient_capacity_429_not_daily_block(self) -> None:
        import io, time as _time, urllib.error, common, server
        from email.message import Message

        body = (
            '{"error":{"message":"Free requests are at capacity right now. Retry in a few seconds, '
            'or activate a plan at example.com/pricing for priority.","type":"rate_limit_error","code":"free_daily_busy"}}'
        )
        msg = f"Rate limit atteint (HTTP 429) sur deepseek-v4.1-flash: {body}"
        self.assertTrue(common.is_transient_capacity_429(msg))
        self.assertFalse(common.is_daily_quota_429(msg))
        self.assertTrue(common.is_daily_quota_429("Daily token limit reached"))

        now_ts = _time.time()
        q_path, q_lock = Path(self.tmp.name) / "q-cap.json", Path(self.tmp.name) / ".q-cap.lock"
        r_path, r_lock = Path(self.tmp.name) / "r-cap.json", Path(self.tmp.name) / ".r-cap.lock"
        hdrs = Message()
        hdrs["Retry-After"] = "15"
        http_err = urllib.error.HTTPError("https://example.com/v1/chat/completions", 429, "Too Many Requests", hdrs, io.BytesIO(body.encode()))
        with self.assertRaises(server.LLMCallError) as ctx:
            server._raise_for_http_error(http_err, "infron", "deepseek/deepseek-v4.1-flash:free")
        self.assertAlmostEqual(ctx.exception.retry_after_s, 15.0, delta=0.5)

        entry = quota.record_token_window_429("infron", str(ctx.exception)[:120], retry_after_s=ctx.exception.retry_after_s, is_daily=True, state_path=q_path, lock_path=q_lock, now=now_ts)
        self.assertLessEqual(entry["blocked_until"] - now_ts, 60.1)
        self.assertEqual(quota.resolve_known_reset_ts({"token_windows": {"infron": {"daily_reset_at": now_ts + 25000}}}, "infron", now=now_ts, reason="http_429", error_text=msg), 0.0)

        reason, cd_s, prov_wide = router._classify_failure(msg, 429, "rate_limit", now=now_ts)
        self.assertEqual(reason, "http_429_capacity")
        self.assertFalse(prov_wide)
        self.assertLessEqual(cd_s, 60.0)
        router.record_failure("infron/deepseek/deepseek-v4.1-flash:free", msg, status_code=429, kind="rate_limit", retry_after_s=15.0, state_path=r_path, lock_path=r_lock, now=now_ts)
        r_state = json.loads(r_path.read_text(encoding="utf-8"))
        self.assertLessEqual(r_state["model_cooldowns"]["infron/deepseek/deepseek-v4.1-flash:free"]["until"] - now_ts, 60.1)
        self.assertNotIn("infron", r_state.get("provider_cooldowns", {}))

        q_path.write_text(json.dumps({"version": 1, "token_windows": {"infron": {"blocked_until": now_ts + 26000.0, "blocked_reason": msg[:120], "buckets": {}}}}), encoding="utf-8")
        healed = quota._read_quota_unlocked(q_path)["token_windows"]["infron"]
        self.assertNotIn("blocked_until", healed)
        self.assertNotIn("blocked_reason", healed)

    def test_provider_concurrency_slot_cap(self) -> None:
        import common

        self.assertNotIn("inferaft", common.DEFAULT_PROVIDER_CONCURRENCY_CAPS)
        self.assertEqual(common.DEFAULT_PROVIDER_CONCURRENCY_CAPS.get("tokenlab"), 2)
        self.assertEqual(common.DEFAULT_PROVIDER_CONCURRENCY_CAPS.get("apinex"), 1)
        slot_dir = Path(self.tmp.name) / "slots"
        with router.acquire_provider_slot("tokenlab", wait_s=0.0, lock_dir=slot_dir) as s1:
            self.assertTrue(s1)
            with router.acquire_provider_slot("tokenlab", wait_s=0.0, lock_dir=slot_dir) as s2:
                self.assertTrue(s2)
                with router.acquire_provider_slot("tokenlab", wait_s=0.0, lock_dir=slot_dir) as s3:
                    self.assertFalse(s3)
            with router.acquire_provider_slot("tokenlab", wait_s=0.0, lock_dir=slot_dir) as s4:
                self.assertTrue(s4)
        with router.acquire_provider_slot("groq", wait_s=0.0, lock_dir=slot_dir) as sg:
            self.assertTrue(sg)

    def test_format_quota_lines_skips_noisy_missing_req_rows(self) -> None:
        import time as _time

        state_path = Path(self.tmp.name) / "quota-state.json"
        lock_path = Path(self.tmp.name) / ".quota.lock"
        now_ts = _time.time()
        quota.record_response_headers(
            "infron",
            {"retry-after": "5"},
            status_code=429,
            state_path=state_path,
            lock_path=lock_path,
            now=now_ts,
        )
        data = quota._read_quota_unlocked(state_path)
        self.assertNotIn("remaining_requests", data["headers"].get("infron", {}))

        snapshot = {
            "headers": {
                "infron": {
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
        with mock.patch.object(
            server.smart_router, "STATE_DIR", Path(self.tmp.name)
        ), mock.patch.object(server, "_resolve_http_pools", return_value=pools), mock.patch.object(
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

    def test_optimize_inserts_off_quota_go_before_secondary_free_and_excludes_flaky_analyze_primaries(self) -> None:
        from unittest import mock

        go_meta = {
            "beam-contributor": {"tier": "off_quota", "ctx": 1_000_000, "apis": ["chat-completions"]},
            "future-free-go": {"tier": "off_quota", "ctx": 1_000_000, "apis": ["chat-completions"]},
        }

        # 1. *_PRIMARY & OPENCODE_PRIMARY_MODELS insert 0%-quota Go BEFORE BUCKET_SECONDARY_FREE
        ask_merged = optimize._merge_primary_go_models(
            "DEEPSEEK_ASK_PRIMARY",
            [
                "infron/deepseek/deepseek-v4.1-flash:free",
                "groq/openai/gpt-oss-120b",
                "apinex/free/deepseek-v4.1-flash",
                "tokenlab/Gemma-4-31B-IT",
                "cheapllm/some-free",
            ],
            ["opencode-go/beam-contributor", "opencode-go/future-free-go"],
            go_models_meta=go_meta,
        )
        self.assertEqual(
            ask_merged,
            [
                "infron/deepseek/deepseek-v4.1-flash:free",
                "groq/openai/gpt-oss-120b",
                "opencode-go/beam-contributor",
                "opencode-go/future-free-go",
                "apinex/free/deepseek-v4.1-flash",
                "tokenlab/Gemma-4-31B-IT",
                "cheapllm/some-free",
            ],
        )

        oc_merged = optimize._merge_primary_go_models(
            "OPENCODE_PRIMARY_MODELS",
            [
                "opencode/muse-ember-1.1-free",
                "infron/deepseek/deepseek-v4.1-flash:free",
                "tokenlab/Gemma-4-31B-IT",
                "apinex/free/kimi-k3",
            ],
            ["opencode-go/beam-contributor"],
            go_models_meta=go_meta,
        )
        self.assertEqual(
            oc_merged,
            [
                "opencode/muse-ember-1.1-free",
                "infron/deepseek/deepseek-v4.1-flash:free",
                "opencode-go/beam-contributor",
                "tokenlab/Gemma-4-31B-IT",
                "apinex/free/kimi-k3",
            ],
        )

        # 2. DEEPSEEK_ANALYZE_PRIMARY & DEEPSEEK_ANALYZE_MEGA_PRIMARY exclude flaky apinex & finite tokenlab
        #    whenever renewing-free models exist (including via 0%-quota Go)
        analyze_merged = optimize._merge_primary_go_models(
            "DEEPSEEK_ANALYZE_PRIMARY",
            [
                "infron/deepseek/deepseek-v4.1-flash:free",
                "groq/openai/gpt-oss-120b",
                "apinex/free/deepseek-v4.1-flash",
                "tokenlab/Gemma-4-31B-IT",
            ],
            ["opencode-go/beam-contributor"],
            go_models_meta=go_meta,
        )
        self.assertEqual(
            analyze_merged,
            [
                "infron/deepseek/deepseek-v4.1-flash:free",
                "groq/openai/gpt-oss-120b",
                "opencode-go/beam-contributor",
            ],
        )

        mega_only_go = optimize._merge_primary_go_models(
            "DEEPSEEK_ANALYZE_MEGA_PRIMARY",
            [
                "apinex/free/minimax-m3.1-flash",
                "tokenlab/DeepSeek-V4-Flash",
            ],
            ["opencode-go/beam-contributor"],
            go_models_meta=go_meta,
        )
        self.assertEqual(mega_only_go, ["opencode-go/beam-contributor"])

        # Fallback safety: if NO renewing-free models exist at all, keep secondary-free so primary isn't emptied
        mega_no_renewing = optimize._merge_primary_go_models(
            "DEEPSEEK_ANALYZE_MEGA_PRIMARY",
            ["apinex/free/deepseek-v4.1-flash", "tokenlab/DeepSeek-V4-Flash"],
            [],
            go_models_meta=go_meta,
        )
        self.assertEqual(
            mega_no_renewing,
            ["apinex/free/deepseek-v4.1-flash", "tokenlab/DeepSeek-V4-Flash"],
        )

        # 3. End-to-end optimize_configs() verifies env ordering & fallback preservation
        root = Path(self.tmp.name)
        oc_json = root / "opencode.json"
        env_file = root / "free-router.env"
        cordis_yml = root / "cordis.yml"
        hist_file = root / "bench-history.jsonl"

        oc_json.write_text(
            json.dumps(
                {
                    "provider": {
                        "infron": {"models": {"deepseek/deepseek-v4.1-flash:free": {"limit": {"context": 1_000_000}}}},
                        "apinex": {"models": {"free/minimax-m3.1-flash": {"limit": {"context": 1_000_000}}}},
                        "tokenlab": {"models": {"DeepSeek-V4-Flash": {"limit": {"context": 1_000_000}}}},
                    },
                    "agent": {},
                }
            ),
            encoding="utf-8",
        )
        env_file.write_text(
            "\n".join(
                [
                    "DEEPSEEK_ASK_PRIMARY=infron/deepseek/deepseek-v4.1-flash:free,apinex/free/minimax-m3.1-flash,tokenlab/DeepSeek-V4-Flash,opencode-go/beam-contributor",
                    "DEEPSEEK_ANALYZE_PRIMARY=infron/deepseek/deepseek-v4.1-flash:free,apinex/free/minimax-m3.1-flash,tokenlab/DeepSeek-V4-Flash,opencode-go/beam-contributor",
                    "DEEPSEEK_ANALYZE_MODELS=infron/deepseek/deepseek-v4.1-flash:free,apinex/free/minimax-m3.1-flash,tokenlab/DeepSeek-V4-Flash",
                    "DEEPSEEK_ANALYZE_MEGA_PRIMARY=infron/deepseek/deepseek-v4.1-flash:free,apinex/free/minimax-m3.1-flash,tokenlab/DeepSeek-V4-Flash,opencode-go/beam-contributor",
                    "DEEPSEEK_ANALYZE_MEGA_MODELS=infron/deepseek/deepseek-v4.1-flash:free,apinex/free/minimax-m3.1-flash,tokenlab/DeepSeek-V4-Flash",
                    "OPENCODE_PRIMARY_MODELS=infron/deepseek/deepseek-v4.1-flash:free,tokenlab/DeepSeek-V4-Flash,opencode-go/beam-contributor",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        hist_file.write_text("", encoding="utf-8")

        fake_profiles = {
            lbl: {
                "overall": 0.95,
                "coding": 0.95,
                "reasoning": 0.95,
                "analyze": 0.95,
                "agent": 0.95,
                "clean_rate": 1.0,
                "avg_latency_s": 4.0,
                "consecutive_failures": 0,
                "latest_ok": True,
                "runtime_degraded": False,
                "samples": 3,
            }
            for lbl in (
                "infron/deepseek/deepseek-v4.1-flash:free",
                "apinex/free/minimax-m3.1-flash",
                "tokenlab/DeepSeek-V4-Flash",
            )
        }
        fake_oc_cat = {"go_models": {"beam-contributor": {"tier": "off_quota", "ctx": 1_000_000, "apis": ["chat-completions"]}}}

        with mock.patch.object(optimize, "OPENCODE_JSON", oc_json), mock.patch.object(
            optimize, "ENV_FILE", env_file
        ), mock.patch.object(
            optimize, "CORDIS_YML", cordis_yml
        ), mock.patch.object(
            optimize, "HISTORY_PATH", hist_file
        ), mock.patch.object(
            optimize, "load_history", return_value={"runs": []}
        ), mock.patch.object(
            optimize, "compute_rolling_profiles", return_value=fake_profiles
        ), mock.patch.object(
            optimize, "_heal_opencode_agents", return_value=[]
        ), mock.patch.object(
            optimize, "_validate_opencode_cli", return_value=(True, "ok")
        ), mock.patch(
            "opencode_catalog.refresh_opencode_catalog", return_value=fake_oc_cat
        ), mock.patch.object(
            router, "get_runtime_health", return_value={}
        ), mock.patch.object(
            symbiosis, "apply_runtime_reliability"
        ), mock.patch.object(
            benchmarks, "refresh_public_benchmarks", return_value={}
        ), mock.patch.object(
            benchmarks, "lookup_public_scores", return_value={}
        ), mock.patch.object(
            symbiosis, "heal_refusal_fallback", return_value=[]
        ), mock.patch.object(
            symbiosis, "heal_cordis_defaults", return_value=[]
        ), mock.patch.object(
            symbiosis, "generate_dynamic_routes", return_value=[]
        ), mock.patch.object(
            symbiosis, "regenerate_budget_models_skill", return_value=[]
        ), mock.patch("qualify.list_opencode_go_models", return_value=["opencode-go/beam-contributor"]):
            optimize.optimize_configs(dry_run=False, zen_models=[], refresh_public=False)

        out_env = {}
        for line in env_file.read_text(encoding="utf-8").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                out_env[k] = [x for x in v.split(",") if x]

        self.assertLess(
            out_env["DEEPSEEK_ASK_PRIMARY"].index("opencode-go/beam-contributor"),
            out_env["DEEPSEEK_ASK_PRIMARY"].index("apinex/free/minimax-m3.1-flash"),
        )
        self.assertLess(
            out_env["OPENCODE_PRIMARY_MODELS"].index("opencode-go/beam-contributor"),
            out_env["OPENCODE_PRIMARY_MODELS"].index("tokenlab/DeepSeek-V4-Flash"),
        )
        self.assertEqual(
            out_env["DEEPSEEK_ANALYZE_PRIMARY"],
            ["infron/deepseek/deepseek-v4.1-flash:free", "opencode-go/beam-contributor"],
        )
        self.assertEqual(
            out_env["DEEPSEEK_ANALYZE_MEGA_PRIMARY"],
            ["infron/deepseek/deepseek-v4.1-flash:free", "opencode-go/beam-contributor"],
        )
        self.assertIn("apinex/free/minimax-m3.1-flash", out_env["DEEPSEEK_ANALYZE_MODELS"])
        self.assertIn("tokenlab/DeepSeek-V4-Flash", out_env["DEEPSEEK_ANALYZE_MEGA_MODELS"])

    def test_agy_guard_cold_resume_auto_archive(self) -> None:
        cfg_path = Path(__file__).resolve().parents[1] / "antigravity" / "agy-guard.json"
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        self.assertTrue(cfg.get("coldResumeEnabled"))
        self.assertEqual(cfg.get("coldResumeMode"), "auto")
        self.assertEqual(cfg.get("coldResumeOldAction"), "archive")
        self.assertEqual(cfg.get("contextCapMode"), "auto")
        self.assertEqual(cfg.get("contextCapOldAction"), "archive")

    def test_concurrency_429_does_not_poison_router_state(self) -> None:
        import time as _time

        state_path = Path(self.tmp.name) / "router-state.json"
        lock_path = Path(self.tmp.name) / ".router.lock"
        now_ts = _time.time()

        router.record_failure(
            "infron/deepseek/deepseek-v4.1-flash:free",
            'Rate limit atteint (HTTP 429) sur deepseek-v4.1-flash: {"error":{"message":"Free daily tokens run 2 requests at a time"}}',
            status_code=429,
            kind="rate_limit",
            state_path=state_path,
            lock_path=lock_path,
            now=now_ts,
        )
        router.record_failure(
            "tokenlab/Gemma-4-31B-IT",
            'HTTP 429 sur Gemma-4-31B-IT: {"error":{"message":"Rate limit exceeded: at most 2 requests"}}',
            status_code=429,
            kind="rate_limit",
            state_path=state_path,
            lock_path=lock_path,
            now=now_ts,
        )

        st = json.loads(state_path.read_text(encoding="utf-8"))
        self.assertEqual(st.get("provider_cooldowns"), {})
        self.assertEqual(st.get("model_failures"), {})
        self.assertEqual(st.get("stats"), {})
        self.assertEqual(st.get("provider_history"), {})
        self.assertEqual(st.get("model_history"), {})
        for lbl in ("infron/deepseek/deepseek-v4.1-flash:free", "tokenlab/Gemma-4-31B-IT"):
            mc = st["model_cooldowns"][lbl]
            self.assertEqual(mc["reason"], "http_429_concurrency")
            self.assertLessEqual(mc["until"] - now_ts, 15.0)
            self.assertEqual(mc["streak"], 0)

    def test_self_heal_stale_http_429_daily_cooldown(self) -> None:
        import os
        import time as _time
        from unittest import mock

        # No default token-window provider remains: configure infron caps
        # explicitly via the generic DEEPSEEK_<PROV>_*_TOKENS env knobs.
        patcher = mock.patch.dict(
            os.environ,
            {"DEEPSEEK_INFRON_5H_TOKENS": "2000000", "DEEPSEEK_INFRON_DAILY_TOKENS": "5000000"},
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        now_ts = _time.time()
        state = {
            "provider_cooldowns": {
                "infron": {"reason": "http_429_daily", "until": now_ts + 3600.0},
            }
        }
        healthy_snap = {
            "opencode_usage_synced_at": now_ts,
            "token_windows": {
                "infron": {"buckets": {}},
            }
        }
        healed = router._self_heal_stale_daily_cooldowns(state, now_ts, quota_snapshot=healthy_snap)
        self.assertTrue(healed)
        self.assertNotIn("infron", state["provider_cooldowns"])

        # Should NOT clear if daily_pct >= 85% / conserve mode.
        state_high = {
            "provider_cooldowns": {
                "infron": {"reason": "http_429_daily", "until": now_ts + 3600.0},
            }
        }
        minute_bucket = str(int(now_ts // 60))
        high_snap = {
            "opencode_usage_synced_at": now_ts,
            "token_windows": {
                "infron": {
                    "buckets": {minute_bucket: 4_500_000},
                }
            }
        }
        healed_high = router._self_heal_stale_daily_cooldowns(state_high, now_ts, quota_snapshot=high_snap)
        self.assertFalse(healed_high)
        self.assertIn("infron", state_high["provider_cooldowns"])

    def test_http_402_header_mode_and_multi_model_provider_cooldown(self) -> None:
        import time as _time

        q_path = Path(self.tmp.name) / "quota-state.json"
        q_lock = Path(self.tmp.name) / ".quota.lock"
        r_path = Path(self.tmp.name) / "router-state.json"
        r_lock = Path(self.tmp.name) / ".router.lock"
        now_ts = _time.time()

        # No x-ratelimit-* headers: still recorded with mode=conserve on 402.
        quota.record_response_headers(
            "apinex",
            {},
            status_code=402,
            state_path=q_path,
            lock_path=q_lock,
            now=now_ts,
        )
        q_data = json.loads(q_path.read_text(encoding="utf-8"))
        self.assertEqual(q_data["headers"]["apinex"]["status_code"], 402)
        self.assertEqual(q_data["headers"]["apinex"]["mode"], "conserve")

        # Even with healthy x-ratelimit-* headers, 402 must not stay mode=normal.
        quota.record_response_headers(
            "apinex",
            {"x-ratelimit-limit-requests": "20", "x-ratelimit-remaining-requests": "15"},
            status_code=402,
            state_path=q_path,
            lock_path=q_lock,
            now=now_ts + 1.0,
        )
        q_data = json.loads(q_path.read_text(encoding="utf-8"))
        self.assertEqual(q_data["headers"]["apinex"]["status_code"], 402)
        self.assertEqual(q_data["headers"]["apinex"]["mode"], "conserve")

        # Apinex 402 is an account-level billing block: cool the provider immediately.
        router.record_failure(
            "apinex/free/deepseek-v4.1-flash-1214",
            "HTTP 402 payment required: Top up your APInex balance",
            status_code=402,
            kind="payment_required",
            state_path=r_path,
            lock_path=r_lock,
            now=now_ts,
        )
        st = json.loads(r_path.read_text(encoding="utf-8"))
        self.assertIn("apinex", st.get("provider_cooldowns", {}))
        self.assertIn("apinex/free/deepseek-v4.1-flash-1214", st["model_cooldowns"])
        self.assertGreaterEqual(st["provider_cooldowns"]["apinex"]["until"] - now_ts, 12 * 3600.0)

        # A later 402 keeps the long billing backoff instead of retrying every 30-60 min.
        router.record_failure(
            "apinex/free/minimax-m3.1-flash",
            "HTTP 402 payment required: Top up your APInex balance",
            status_code=402,
            kind="payment_required",
            state_path=r_path,
            lock_path=r_lock,
            now=now_ts + 30.0,
        )
        st = json.loads(r_path.read_text(encoding="utf-8"))
        self.assertIn("apinex", st["provider_cooldowns"])
        self.assertEqual(st["provider_cooldowns"]["apinex"]["reason"], "http_402")
        self.assertGreaterEqual(st["provider_cooldowns"]["apinex"]["until"] - (now_ts + 30.0), 12 * 3600.0)

    def test_tokenlab_concurrency_cap_and_at_most_pattern(self) -> None:
        import common

        self.assertEqual(common.DEFAULT_PROVIDER_CONCURRENCY_CAPS.get("tokenlab"), 2)
        self.assertTrue(
            common.is_concurrency_429(
                'HTTP 429 sur Gemma-4-31B-IT: {"error":{"message":"Rate limit exceeded: at most 2 requests"}}'
            )
        )
        slot_dir = Path(self.tmp.name) / "slots-tokenlab"
        with router.acquire_provider_slot("tokenlab", wait_s=0.0, lock_dir=slot_dir) as s1:
            self.assertTrue(s1)
            with router.acquire_provider_slot("tokenlab", wait_s=0.0, lock_dir=slot_dir) as s2:
                self.assertTrue(s2)
                with router.acquire_provider_slot("tokenlab", wait_s=0.0, lock_dir=slot_dir) as s3:
                    self.assertFalse(s3)

    def test_classify_zen_go_active_as_per_model_retry_after(self) -> None:
        go_active_msgs = (
            'HTTP 429 sur deepseek-v4.1-flash-free: provider.go-active '
            '{"error":{"type":"FreeLimitGoActiveError"}} retryAfterMs: 4111000',
            'provider.go-active {"error":{"type":"FreeLimitGoActiveError"}} retryAfterMs: 4111000',
        )
        for msg in go_active_msgs:
            reason, cooldown, provider_level = router._classify_failure(msg, 429, "rate_limit")
            self.assertEqual(reason, "http_429_zen_go_active", msg)
            self.assertEqual(cooldown, 4111.0, msg)
            self.assertFalse(provider_level, msg)
        # Detection is text-based: works even without a status_code.
        reason, cooldown, provider_level = router._classify_failure(
            'provider.go-active {"error":{"type":"FreeLimitGoActiveError"}} retryAfterMs: 4111000',
            None,
            None,
        )
        self.assertEqual(reason, "http_429_zen_go_active")
        self.assertEqual(cooldown, 4111.0)
        self.assertFalse(provider_level)
        reason, cooldown, provider_level = router._classify_failure(
            'provider.go-active {"error":{"type":"FreeLimitGoActiveError"}}',
            429,
            "rate_limit",
        )
        self.assertEqual(reason, "http_429_zen_go_active")
        self.assertEqual(cooldown, 75 * 60.0)
        self.assertFalse(provider_level)
        reason, cooldown, provider_level = router._classify_failure(
            "Free usage limit reached for this model retryAfterMs: 4111000",
            429,
            "rate_limit",
        )
        self.assertEqual(reason, "http_429_daily")
        self.assertEqual(cooldown, 4111.0)
        self.assertTrue(provider_level)

    def test_classify_daily_token_limit_without_status_429(self) -> None:
        reason, cooldown, provider_level = router._classify_failure(
            "Daily token limit reached for this free model", None, None
        )
        self.assertEqual(reason, "http_429_daily")
        self.assertGreater(cooldown, 60.0)
        self.assertLessEqual(cooldown, 86400.0)
        self.assertTrue(provider_level)

    def test_record_failure_zen_go_active_cools_only_that_model(self) -> None:
        router.record_failure(
            "opencode/deepseek-v4.1-flash-free",
            'HTTP 429: provider.go-active {"error":{"type":"FreeLimitGoActiveError"}} retryAfterMs: 4111000',
            status_code=429,
            kind="rate_limit",
            state_path=self.state_path,
            lock_path=self.lock_path,
            now=self.now,
        )
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.assertNotIn("opencode", state.get("provider_cooldowns", {}))
        model_cd = state["model_cooldowns"]["opencode/deepseek-v4.1-flash-free"]
        self.assertEqual(model_cd["reason"], "http_429_zen_go_active")
        self.assertAlmostEqual(model_cd["until"] - self.now, 4111.0, delta=1.0)
        self.assertLess(model_cd["until"] - self.now, 12 * 3600.0)
        self.assertNotIn("opencode/big-pickle", state.get("model_cooldowns", {}))
        self.assertNotIn("opencode/hy4-flash-free", state.get("model_cooldowns", {}))

    def test_groq_caps_stay_under_published_free_limits(self) -> None:
        import common

        self.assertEqual(common.DEFAULT_PROVIDER_RPM_CAPS["groq"], 9)
        self.assertEqual(common.DEFAULT_PROVIDER_PRIMARY_RPD_CAPS["groq"], 90)

        template = Path(__file__).resolve().parents[1] / "free-router" / "free-router.env.template"
        values = {}
        for raw in template.read_text(encoding="utf-8").splitlines():
            stripped = raw.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            key, val = stripped.split("=", 1)
            values[key.strip()] = val.strip()
        self.assertEqual(values.get("DEEPSEEK_GROQ_RPM"), "9")
        self.assertEqual(values.get("DEEPSEEK_GROQ_PRIMARY_RPD"), "90")
        self.assertEqual(values.get("DEEPSEEK_GROQ_MAX_TPM"), "7500")


if __name__ == "__main__":
    unittest.main()
