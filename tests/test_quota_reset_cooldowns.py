#!/usr/bin/env python3
"""Regression tests for known quota reset / cooldown timestamps."""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "free-router/src"))

import go_sync  # noqa: E402
import quota  # noqa: E402
import router  # noqa: E402


def _write_opencode_db(path: Path, rows: list[tuple[str, int, dict]]) -> None:
    conn = sqlite3.connect(str(path))
    try:
        conn.execute(
            """
            CREATE TABLE session_message (
                id TEXT PRIMARY KEY,
                session_id TEXT,
                type TEXT,
                seq INTEGER,
                time_created INTEGER,
                time_updated INTEGER,
                data TEXT
            )
            """
        )
        for idx, (provider_id, created_ms, tokens) in enumerate(rows, start=1):
            payload = {
                "model": {"providerID": provider_id, "id": "deepseek-v4.1-flash"},
                "tokens": tokens,
                "time": {"created": created_ms, "completed": created_ms + 1000},
            }
            conn.execute(
                "INSERT INTO session_message (id, session_id, type, seq, time_created, time_updated, data) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (f"msg-{idx}", "ses-1", "assistant", idx, created_ms, created_ms, json.dumps(payload)),
            )
        conn.commit()
    finally:
        conn.close()


class QuotaResetCooldownTests(unittest.TestCase):
    def test_token_window_opencode_burst_cools_until_rolling_window_frees(self) -> None:
        # 2026-12-24 17:22:51 Europe/Paris == 16:22:51 UTC
        start = datetime(2026, 12, 24, 16, 22, 51, tzinfo=timezone.utc).timestamp()
        # No default token-window provider remains: configure infron caps
        # explicitly via the generic DEEPSEEK_<PROV>_*_TOKENS env knobs.
        patcher = mock.patch.dict(
            os.environ,
            {"DEEPSEEK_INFRON_5H_TOKENS": "2000000", "DEEPSEEK_INFRON_DAILY_TOKENS": "5000000"},
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_path = root / "opencode.db"
            state_path = root / "quota-state.json"
            lock_path = root / ".quota-state.lock"
            per_msg = 2_036_187 // 3
            rows = []
            offsets = (0, 120, 272)
            tokens = (
                {"input": 400_000, "output": 80_000, "reasoning": 20_000, "cache": {"read": per_msg - 500_000}},
                {"input": 410_000, "output": 70_000, "reasoning": 15_000, "cache": {"read": per_msg - 495_000}},
                {"input": 420_000, "output": 90_000, "reasoning": 25_000, "cache": {"read": 2_036_187 - 2 * per_msg - 535_000}},
            )
            for offset, tok in zip(offsets, tokens):
                rows.append(("infron", int((start + offset) * 1000), tok))
            _write_opencode_db(db_path, rows)
            # Seed the token_windows entry: sync collects providers already
            # tracked there (there is no default token-window provider).
            state_path.write_text(
                json.dumps({"version": 1, "token_windows": {"infron": {"buckets": {}}}}),
                encoding="utf-8",
            )

            snap = quota.sync_opencode_token_windows(
                state_path=state_path,
                lock_path=lock_path,
                db_path=db_path,
                now=start + 300,
                force=True,
            )
            entry = snap["token_windows"]["infron"]
            used = sum(int(v) for v in (entry.get("opencode_buckets") or {}).values())
            self.assertEqual(used, 2_036_187)
            pacing = quota.compute_token_window_pacing("infron", entry, start + 300)
            self.assertTrue(pacing["hard_block"])
            free_up = float(pacing["defer_until"] or pacing["rolling_5h_reset_at"])
            expected = start + 5 * 3600
            self.assertGreaterEqual(free_up, expected - 60)
            self.assertLessEqual(free_up, start + 272 + 5 * 3600 + 60)
            # Must not collapse to a blind 1h retry, and must not wait until UTC midnight.
            self.assertGreater(free_up - (start + 300), 4 * 3600)
            self.assertLess(free_up, quota._next_utc_midnight_ts(start + 300) - 60)
            known = quota.resolve_known_reset_ts(
                {"token_windows": {"infron": entry}},
                "infron",
                now=start + 300,
                error_text="Infron 5h token limit reached",
            )
            self.assertAlmostEqual(known, free_up, delta=2.0)

            # A later free-router record in the same minute must add, not replace, OpenCode usage.
            quota.record_token_usage(
                "infron",
                1_000,
                state_path=state_path,
                lock_path=lock_path,
                now=start,
            )
            merged = quota.sync_opencode_token_windows(
                state_path=state_path,
                lock_path=lock_path,
                db_path=db_path,
                now=start + 300,
                force=True,
            )
            minute = str(int(start // 60))
            self.assertGreaterEqual(int(merged["token_windows"]["infron"]["buckets"][minute]), per_msg)

    def test_self_heal_does_not_clear_cooldown_when_opencode_usage_was_missed(self) -> None:
        now_ts = datetime(2026, 12, 24, 18, 4, 0, tzinfo=timezone.utc).timestamp()
        state = {
            "provider_cooldowns": {
                "infron": {"reason": "http_429_daily", "until": now_ts + 4 * 3600},
            }
        }
        missed_snap = {
            "token_windows": {"infron": {"buckets": {}}},
        }
        with tempfile.NamedTemporaryFile() as db:
            orig = quota.opencode_db_path
            quota.opencode_db_path = lambda: Path(db.name)  # type: ignore[assignment]
            try:
                healed = router._self_heal_stale_daily_cooldowns(state, now_ts, quota_snapshot=missed_snap)
            finally:
                quota.opencode_db_path = orig  # type: ignore[assignment]
        self.assertFalse(healed)
        self.assertIn("infron", state["provider_cooldowns"])

    def test_daily_limit_uses_utc_midnight_or_reset_header(self) -> None:
        now_ts = datetime(2026, 12, 24, 18, 0, 0, tzinfo=timezone.utc).timestamp()
        midnight = quota._next_utc_midnight_ts(now_ts)
        reason, cooldown, provider_level = router._classify_failure(
            "OpenRouter daily RPD limit reached",
            429,
            "rate_limit",
        )
        self.assertEqual(reason, "http_429_daily")
        self.assertTrue(provider_level)
        self.assertGreater(cooldown, 3600.0)

        snap = {
            "headers": {
                "infron": {
                    "reset_day_at": midnight,
                    "retry_after_at": 0,
                }
            }
        }
        known = quota.resolve_known_reset_ts(
            snap,
            "infron",
            now=now_ts,
            reason="http_429_daily",
            error_text="daily requests per day exceeded",
        )
        self.assertAlmostEqual(known, midnight, delta=1.0)

        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "router-state.json"
            lock_path = Path(td) / ".router.lock"
            router.record_failure(
                "routeway/gemma-4-26b-a4b-it-chimerax:free",
                "HTTP 429 daily limit reached",
                status_code=429,
                kind="rate_limit",
                state_path=state_path,
                lock_path=lock_path,
                now=now_ts,
            )
            st = json.loads(state_path.read_text(encoding="utf-8"))
            until = st["provider_cooldowns"]["routeway"]["until"]
            self.assertAlmostEqual(until, midnight, delta=2.0)
            self.assertGreater(until - now_ts, 3600.0)

    def test_opencode_go_quota_uses_matching_reset_ts(self) -> None:
        now_ts = datetime(2026, 12, 24, 18, 0, 0, tzinfo=timezone.utc).timestamp()
        rolling_reset = now_ts + 3.5 * 3600
        weekly_reset = now_ts + 2 * 86400
        monthly_reset = now_ts + 10 * 86400
        snap = {
            "opencode_go": {
                "fetched_at": now_ts,
                "rolling": {"status": "rate-limited", "percent": 100, "reset_ts": rolling_reset},
                "weekly": {"status": "ok", "percent": 40, "reset_ts": weekly_reset},
                "monthly": {"status": "ok", "percent": 20, "reset_ts": monthly_reset},
            }
        }
        known_5h = quota.resolve_known_reset_ts(
            snap, "opencode-go", now=now_ts, error_text="GoUsageLimitError: 5h usage limit reached"
        )
        self.assertAlmostEqual(known_5h, rolling_reset, delta=1.0)
        known_week = quota.resolve_known_reset_ts(
            snap, "opencode-go", now=now_ts, error_text="GoUsageLimitError: weekly usage limit reached"
        )
        self.assertAlmostEqual(known_week, weekly_reset, delta=1.0)
        known_month = quota.resolve_known_reset_ts(
            {
                "opencode_go": {
                    "rolling": {"status": "ok", "percent": 10, "reset_ts": rolling_reset},
                    "weekly": {"status": "ok", "percent": 40, "reset_ts": weekly_reset},
                    "monthly": {"status": "rate-limited", "percent": 100, "reset_ts": monthly_reset},
                }
            },
            "opencode-go",
            now=now_ts,
            error_text="GoUsageLimitError: monthly usage limit reached",
        )
        self.assertAlmostEqual(known_month, monthly_reset, delta=1.0)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "quota-state.json").write_text(json.dumps(snap), encoding="utf-8")
            state_path = root / "router-state.json"
            router.record_failure(
                "opencode-go/deepseek-v4.1-flash",
                "GoUsageLimitError: 5h usage limit reached",
                status_code=429,
                kind="rate_limit",
                state_path=state_path,
                lock_path=root / ".router.lock",
                now=now_ts,
            )
            st = json.loads(state_path.read_text(encoding="utf-8"))
            until = st["model_cooldowns"]["opencode-go/deepseek-v4.1-flash"]["until"]
            self.assertAlmostEqual(until, rolling_reset, delta=2.0)
            self.assertGreater(until - now_ts, 3600.0)

    def test_groq_short_vs_daily_reset(self) -> None:
        now_ts = datetime(2026, 12, 24, 18, 0, 0, tzinfo=timezone.utc).timestamp()
        short_reset = now_ts + 45
        daily_reset = quota._next_utc_midnight_ts(now_ts)
        snap = {
            "headers": {
                "groq": {
                    "reset_tokens_at": short_reset,
                    "reset_requests_at": short_reset,
                    "reset_day_at": daily_reset,
                }
            }
        }
        short = quota.resolve_known_reset_ts(
            snap, "groq", now=now_ts, error_text="Rate limit reached for TPM tokens per minute"
        )
        daily = quota.resolve_known_reset_ts(
            snap, "groq", now=now_ts, reason="http_429_daily", error_text="Rate limit reached for TPD tokens per day"
        )
        self.assertAlmostEqual(short, short_reset, delta=1.0)
        self.assertAlmostEqual(daily, daily_reset, delta=1.0)
        self.assertLess(short - now_ts, 120)
        self.assertGreater(daily - now_ts, 3600)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "quota-state.json").write_text(json.dumps(snap), encoding="utf-8")
            state_path = root / "router-state.json"
            router.record_failure(
                "groq/openai/gpt-oss-120b",
                "HTTP 429 Rate limit reached for TPM. Please try again in 45s",
                status_code=429,
                kind="rate_limit",
                state_path=state_path,
                lock_path=root / ".router.lock",
                now=now_ts,
            )
            st = json.loads(state_path.read_text(encoding="utf-8"))
            short_until = st["model_cooldowns"]["groq/openai/gpt-oss-120b"]["until"]
            self.assertLessEqual(short_until - now_ts, 60.0)

            router.record_failure(
                "groq/openai/gpt-oss-20b",
                "HTTP 429 Rate limit reached for TPD tokens per day",
                status_code=429,
                kind="rate_limit",
                state_path=state_path,
                lock_path=root / ".router.lock",
                now=now_ts,
            )
            st = json.loads(state_path.read_text(encoding="utf-8"))
            daily_until = st["provider_cooldowns"]["groq"]["until"]
            self.assertAlmostEqual(daily_until, daily_reset, delta=2.0)

    def test_tokenlab_budget_reset_and_zen_sync_head(self) -> None:
        now_ts = datetime(2026, 12, 24, 18, 0, 0, tzinfo=timezone.utc).timestamp()
        budget_reset = now_ts + 9 * 86400
        snap = {
            "headers": {
                "tokenlab": {
                    "budget_remaining_usd": 0.01,
                    "budget_limit_usd": 5.0,
                    "budget_reset_at": budget_reset,
                    "updated_at": now_ts,
                }
            }
        }
        known = quota.resolve_known_reset_ts(
            snap, "tokenlab", now=now_ts, error_text="budget exhausted"
        )
        self.assertAlmostEqual(known, budget_reset, delta=1.0)
        pacing = quota.compute_header_pacing(snap["headers"]["tokenlab"], now_ts)
        self.assertTrue(pacing["hard_block"])
        self.assertAlmostEqual(float(pacing["defer_until"]), budget_reset, delta=1.0)

        template = Path(__file__).resolve().parents[1] / "free-router" / "free-router.env.template"
        values = {}
        for raw in template.read_text(encoding="utf-8").splitlines():
            if "=" in raw and not raw.strip().startswith("#"):
                k, v = raw.split("=", 1)
                values[k.strip()] = v.strip()
        self.assertEqual(values["OPENCODE_MODEL"], "opencode-go/beam-contributor")
        self.assertTrue(values["OPENCODE_PRIMARY_MODELS"].startswith("opencode-go/beam-contributor"))
        self.assertFalse(values["OPENCODE_MODEL"].startswith("opencode/"))

        guarded = go_sync.prefer_go_head_when_go_active(
            "OPENCODE_PRIMARY_MODELS",
            [
                "opencode/nemotron-3.5-super-vl-free",
                "opencode/big-pickle",
                "opencode-go/beam-contributor",
                "tokenlab/DeepSeek-V4-Flash",
            ],
            go_active=True,
        )
        self.assertEqual(guarded[0], "opencode-go/beam-contributor")
        self.assertNotIn("opencode/nemotron-3.5-super-vl-free", guarded)
        self.assertNotIn("opencode/big-pickle", guarded)
        self.assertNotEqual(guarded[0], "opencode/nemotron-3.5-super-vl-free")
        model = go_sync.prefer_go_head_when_go_active(
            "OPENCODE_MODEL",
            ["opencode/big-pickle"],
            go_active=True,
        )
        self.assertEqual(model, ["opencode-go/beam-contributor"])
        self.assertTrue(go_sync.is_zen_free_label("opencode/big-pickle"))
        self.assertTrue(go_sync.is_zen_free_label("opencode/hy4-flash-free"))
        self.assertFalse(go_sync.is_zen_free_label("opencode-go/hy4-flash"))

        now_ts = datetime(2026, 12, 24, 18, 0, 0, tzinfo=timezone.utc).timestamp()
        go_snap = {
            "opencode_go": {
                "fetched_at": now_ts - 10,
                "rolling": {"percent": 0.0, "reset_ts": now_ts + 3600},
            }
        }
        known = quota.resolve_known_reset_ts(
            go_snap,
            "opencode",
            now=now_ts,
            reason="http_429_zen_go_active",
            error_text='provider.go-active {"error":{"type":"FreeLimitGoActiveError"}}',
        )
        self.assertEqual(known, 0.0)

    def test_catalog_off_quota_go_success_keeps_metered_provider_cooldown(self) -> None:
        now_ts = datetime(2026, 12, 24, 18, 0, 0, tzinfo=timezone.utc).timestamp()
        label = "opencode-go/catalog-added-off-quota"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_path = root / "router-state.json"
            lock_path = root / ".router.lock"
            oc_path = root / "opencode-cooldowns.json"
            state = {
                "version": 1,
                "provider_rpm": {},
                "provider_daily": {},
                "provider_history": {},
                "model_history": {},
                "provider_cooldowns": {"opencode-go": {"until": now_ts + 3600, "reason": "http_429"}},
                "model_cooldowns": {label: {"until": now_ts + 3600, "reason": "http_429"}},
                "provider_402_models": {},
                "model_failures": {},
                "last_used": {},
                "stats": {},
            }
            state_path.write_text(json.dumps(state), encoding="utf-8")
            oc_path.write_text(
                json.dumps(
                    {
                        "model_cooldowns": {label: {"until": now_ts + 3600, "reason": "x"}},
                        "provider_cooldowns": {"opencode-go": {"until": now_ts + 3600, "reason": "x"}},
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.object(router.quota_tracker, "is_opencode_go_off_quota", return_value=True):
                router.record_success(
                    label, 1.5, state_path=state_path, lock_path=lock_path, now=now_ts
                )
            st = json.loads(state_path.read_text(encoding="utf-8"))
            oc = json.loads(oc_path.read_text(encoding="utf-8"))
            self.assertNotIn(label, st["model_cooldowns"])
            self.assertIn("opencode-go", st["provider_cooldowns"])
            self.assertNotIn(label, oc["model_cooldowns"])
            self.assertIn("opencode-go", oc["provider_cooldowns"])

    def test_record_success_tracks_model_history_tokens_without_losing_ok_err_sum_s(self) -> None:
        now_ts = datetime(2026, 12, 24, 18, 0, 0, tzinfo=timezone.utc).timestamp()
        label = "infron/z-ai/glm-5.3-flash-abliterated:free"
        day = router._today_str(now_ts)
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "router-state.json"
            lock_path = Path(td) / ".router.lock"
            router.record_success(
                label,
                2.5,
                input_tokens=120,
                output_tokens=45,
                state_path=state_path,
                lock_path=lock_path,
                now=now_ts,
            )
            row = json.loads(state_path.read_text(encoding="utf-8"))["model_history"][day][label]
            self.assertEqual(row["in_tok"], 120)
            self.assertEqual(row["out_tok"], 45)
            self.assertEqual(row["ok"], 1)
            self.assertEqual(row["err"], 0)
            self.assertEqual(row["sum_s"], 2.5)

            router.record_success(label, 1.5, state_path=state_path, lock_path=lock_path, now=now_ts + 1)
            row = json.loads(state_path.read_text(encoding="utf-8"))["model_history"][day][label]
            self.assertEqual(row["in_tok"], 120)
            self.assertEqual(row["out_tok"], 45)
            self.assertEqual(row["ok"], 2)
            self.assertEqual(row["err"], 0)
            self.assertEqual(row["sum_s"], 4.0)

    def test_clear_opencode_cooldown_on_success_prunes_expired_entries(self) -> None:
        now_ts = datetime(2026, 12, 24, 18, 0, 0, tzinfo=timezone.utc).timestamp()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_path = root / "router-state.json"
            oc_path = root / "opencode-cooldowns.json"
            oc_path.write_text(
                json.dumps(
                    {
                        "model_cooldowns": {
                            "infron/expired": {"until": now_ts - 10, "reason": "x"},
                            "infron/expired-ms": {"until_ms": (now_ts - 10) * 1000, "reason": "x"},
                            "infron/other-live": {"until": now_ts + 3600, "reason": "x"},
                        },
                        "provider_cooldowns": {
                            "infron": {"until": now_ts + 3600, "reason": "x"},
                            "groq": {"until": now_ts - 5, "reason": "x"},
                        },
                    }
                ),
                encoding="utf-8",
            )
            router._clear_opencode_cooldown_on_success(
                state_path, "infron/succeeded", "infron", clear_provider=False, now=now_ts
            )
            oc = json.loads(oc_path.read_text(encoding="utf-8"))
            self.assertEqual(oc["model_cooldowns"], {"infron/other-live": {"until": now_ts + 3600, "reason": "x"}})
            self.assertEqual(oc["provider_cooldowns"], {"infron": {"until": now_ts + 3600, "reason": "x"}})
            self.assertEqual(oct(oc_path.stat().st_mode & 0o777), oct(0o600))

            router._clear_opencode_cooldown_on_success(
                state_path, "infron/succeeded", "infron", clear_provider=True, now=now_ts
            )
            oc = json.loads(oc_path.read_text(encoding="utf-8"))
            self.assertEqual(oc["provider_cooldowns"], {})

    def test_timeout_and_rpm_429_ignore_healthy_tokenlab_budget_reset(self) -> None:
        now_ts = datetime(2026, 12, 26, 14, 30, 0, tzinfo=timezone.utc).timestamp()
        budget_reset = now_ts + 20 * 86400
        snap = {
            "headers": {
                "tokenlab": {
                    "provider": "tokenlab",
                    "budget_limit_usd": 5.0,
                    "budget_remaining_usd": 1.5647,
                    "budget_used_usd": 3.4353,
                    "budget_reset_at": budget_reset,
                    "is_rpm_bucket": True,
                    "limit_requests": 30,
                    "remaining_requests": 29,
                    "status_code": 200,
                    "updated_at": now_ts,
                }
            }
        }
        self.assertEqual(
            quota.resolve_known_reset_ts(
                snap, "tokenlab", now=now_ts, reason="timeout", error_text="Read timed out"
            ),
            0.0,
        )
        self.assertEqual(
            quota.resolve_known_reset_ts(
                snap, "tokenlab", now=now_ts, reason="http_429", error_text="HTTP 429 rate limit exceeded"
            ),
            0.0,
        )
        self.assertAlmostEqual(
            quota.resolve_known_reset_ts(
                snap, "tokenlab", now=now_ts, reason="http_402", error_text="insufficient credits"
            ),
            budget_reset,
            delta=1.0,
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "quota-state.json").write_text(json.dumps(snap), encoding="utf-8")
            state_path = root / "router-state.json"
            lock_path = root / ".router.lock"
            router.record_failure(
                "tokenlab/Qwen4-35B-A3B",
                "Read timed out",
                kind="timeout",
                state_path=state_path,
                lock_path=lock_path,
                now=now_ts,
            )
            router.record_failure(
                "tokenlab/DeepSeek-V4.1-Flash",
                "HTTP 429 rate limit exceeded",
                status_code=429,
                kind="rate_limit",
                state_path=state_path,
                lock_path=lock_path,
                now=now_ts,
            )
            st = json.loads(state_path.read_text(encoding="utf-8"))
            qwen_cd = st["model_cooldowns"]["tokenlab/Qwen4-35B-A3B"]
            self.assertEqual(qwen_cd["reason"], "timeout")
            self.assertAlmostEqual(qwen_cd["until"] - now_ts, router.COOLDOWN_TRANSIENT_BASE_S, delta=1.0)
            ds_cd = st["model_cooldowns"]["tokenlab/DeepSeek-V4.1-Flash"]
            self.assertEqual(ds_cd["reason"], "http_429")
            self.assertLessEqual(ds_cd["until"] - now_ts, 120.0)

    def test_non_daily_429_ignores_healthy_routeway_daily_and_groq_leaky_headers(self) -> None:
        now_ts = datetime(2026, 12, 26, 14, 30, 0, tzinfo=timezone.utc).timestamp()
        routeway_daily = now_ts + 10 * 3600
        snap = {
            "headers": {
                "routeway": {
                    "provider": "routeway",
                    "limit_day": 200,
                    "remaining_day": 193,
                    "reset_day_at": routeway_daily,
                    "limit_requests": 5,
                    "remaining_requests": 1,
                    "reset_requests_at": now_ts - 10,
                    "updated_at": now_ts,
                },
                "groq": {
                    "provider": "groq",
                    "limit_requests": 100,
                    "remaining_requests": 98,
                    "reset_requests_at": now_ts + 1728,
                    "limit_tokens": 8000,
                    "remaining_tokens": 2724,
                    "reset_tokens_at": now_ts - 5,
                    "updated_at": now_ts,
                },
            }
        }
        self.assertEqual(
            quota.resolve_known_reset_ts(
                snap, "routeway", now=now_ts, reason="http_429", error_text="HTTP 429 rate limit exceeded"
            ),
            0.0,
        )
        self.assertAlmostEqual(
            quota.resolve_known_reset_ts(
                snap, "routeway", now=now_ts, reason="http_429_daily", error_text="daily limit exceeded"
            ),
            routeway_daily,
            delta=1.0,
        )
        self.assertEqual(
            quota.resolve_known_reset_ts(
                snap, "groq", now=now_ts, reason="http_429", error_text="Rate limit reached for TPM tokens per minute"
            ),
            0.0,
        )

    def test_prune_state_clamps_inflated_transient_cooldowns(self) -> None:
        now_ts = datetime(2026, 12, 26, 14, 30, 0, tzinfo=timezone.utc).timestamp()
        state = {
            "model_cooldowns": {
                "tokenlab/Qwen4-35B-A3B": {"reason": "timeout", "streak": 1, "until": now_ts + 7 * 86400},
                "tokenlab/DeepSeek-V4.1-Flash": {"reason": "timeout", "streak": 1, "until": now_ts + 7 * 86400},
                "routeway/model": {"reason": "http_429_daily", "streak": 1, "until": now_ts + 8 * 3600},
            },
            "stats": {
                "tokenlab/Qwen4-35B-A3B": {"last_err": now_ts - 2000},
                "tokenlab/DeepSeek-V4.1-Flash": {"last_err": now_ts - 60},
            },
        }
        router._prune_state(state, now_ts)
        self.assertNotIn("tokenlab/Qwen4-35B-A3B", state["model_cooldowns"])
        ds_until = state["model_cooldowns"]["tokenlab/DeepSeek-V4.1-Flash"]["until"]
        self.assertLessEqual(ds_until, now_ts + router.COOLDOWN_TRANSIENT_MAX_S)
        self.assertAlmostEqual(ds_until, (now_ts - 60) + router.COOLDOWN_TRANSIENT_MAX_S, delta=1.0)
        self.assertAlmostEqual(state["model_cooldowns"]["routeway/model"]["until"], now_ts + 8 * 3600, delta=1.0)


if __name__ == "__main__":
    unittest.main()
