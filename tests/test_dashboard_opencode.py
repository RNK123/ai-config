#!/usr/bin/env python3
"""Unit tests for merging standalone OpenCode SQLite usage into the dashboard."""

from __future__ import annotations

import datetime as dt
import importlib.machinery
import importlib.util
import json
import os
import re
import sqlite3
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
DASHBOARD_SERVER = REPO_ROOT / "antigravity/plugins/free-router-dashboard/bin/dashboard-server"


def _load_dashboard():
    loader = importlib.machinery.SourceFileLoader("free_router_dashboard_server_test", str(DASHBOARD_SERVER))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    if spec is None:
        raise ImportError(f"cannot load {DASHBOARD_SERVER}")
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


dash = _load_dashboard()


def _utc_today() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")


def _ms(ts: float | None = None) -> int:
    return int((ts if ts is not None else time.time()) * 1000)


def _assistant_payload(
    *,
    provider_id: str,
    model_id: str,
    created_ms: int,
    finish: str = "stop",
    input_tokens: int = 0,
    output_tokens: int = 0,
    error: dict | None = None,
    latency_ms: int = 1500,
) -> dict:
    payload = {
        "time": {
            "created": created_ms,
            "completed": created_ms + latency_ms,
        },
        "agent": "build",
        "model": {"id": model_id, "providerID": provider_id, "variant": "default"},
        "content": [],
        "finish": finish,
        "cost": 0,
        "tokens": {"input": input_tokens, "output": output_tokens, "reasoning": 0, "cache": {"read": 0, "write": 0}},
    }
    if error is not None:
        payload["error"] = error
        payload["finish"] = "error"
    return payload


def _v1_assistant_payload(
    *,
    provider_id: str,
    model_id: str,
    created_ms: int,
    finish: str = "stop",
    input_tokens: int = 0,
    output_tokens: int = 0,
    error: dict | str | None = None,
    latency_ms: int = 1500,
    role: str = "assistant",
    mode: str | None = None,
) -> dict:
    payload = {
        "role": role,
        "time": {
            "created": created_ms,
            "completed": created_ms + latency_ms,
        },
        "providerID": provider_id,
        "modelID": model_id,
        "finish": finish,
        "cost": 0,
        "tokens": {"input": input_tokens, "output": output_tokens, "reasoning": 0, "cache": {"read": 0, "write": 0}},
    }
    if mode:
        payload["mode"] = mode
    if error is not None:
        payload["error"] = error
        payload["finish"] = "error"
    return payload


def _write_opencode_db(path: Path, rows: list[tuple[str, int, dict | str]], *, wal: bool = False) -> None:
    conn = sqlite3.connect(str(path))
    try:
        if wal:
            conn.execute("PRAGMA journal_mode=WAL")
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
        for idx, (msg_type, created_ms, data) in enumerate(rows, start=1):
            blob = data if isinstance(data, str) else json.dumps(data)
            conn.execute(
                "INSERT INTO session_message (id, session_id, type, seq, time_created, time_updated, data) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (f"msg-{idx}", "ses-1", msg_type, idx, created_ms, created_ms, blob),
            )
        conn.commit()
    finally:
        conn.close()


def _write_opencode_message_db(
    path: Path,
    rows: list[tuple[str, int, dict | str]],
    *,
    include_session_message: list[tuple[str, str, int, dict | str]] | None = None,
) -> None:
    """Write an OpenCode 1.18.33-style DB that stores assistant rows in `message`."""
    conn = sqlite3.connect(str(path))
    try:
        conn.execute(
            """
            CREATE TABLE message (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                time_created INTEGER NOT NULL,
                time_updated INTEGER NOT NULL,
                data TEXT NOT NULL
            )
            """
        )
        for idx, (msg_id, created_ms, data) in enumerate(rows, start=1):
            blob = data if isinstance(data, str) else json.dumps(data)
            conn.execute(
                "INSERT INTO message (id, session_id, time_created, time_updated, data) VALUES (?, ?, ?, ?, ?)",
                (msg_id or f"msg-{idx}", "ses-1", created_ms, created_ms, blob),
            )
        if include_session_message is not None:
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
            for idx, (msg_id, msg_type, created_ms, data) in enumerate(include_session_message, start=1):
                blob = data if isinstance(data, str) else json.dumps(data)
                conn.execute(
                    "INSERT INTO session_message (id, session_id, type, seq, time_created, time_updated, data) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (msg_id, "ses-1", msg_type, idx, created_ms, created_ms, blob),
                )
        conn.commit()
    finally:
        conn.close()


class _FakeRouter:
    def __init__(self, *, today: str, stats: dict, history: dict, providers: dict | None = None):
        self.today = today
        self.stats = stats
        self.history = history
        self.providers = providers or {}

    def provider_from_label(self, label: str) -> str:
        return dash._dashboard_provider_from_label(label)

    def get_status_snapshot(self, cfg, refresh_quota=False, quota_snapshot=None):
        return {
            "today": self.today,
            "providers": self.providers,
            "cooldowns": {},
            "stats": self.stats,
            "history": self.history,
        }

    def get_runtime_health(self, window_days=3, now=None):
        return {}


class _FakeServer:
    def __init__(self, discovered: dict | None = None):
        self._discovered = discovered or {}

    def load_config(self):
        return {
            "OPENCODE_PRIMARY_MODELS": "",
            "OPENCODE_FALLBACK_MODELS": "",
            "DEEPSEEK_SMART_ROUTING": "1",
        }

    def load_opencode_providers(self):
        return {}

    def discover_local_provider_keys(self):
        return dict(self._discovered)


class _FakeQuota:
    def get_quota_snapshot(self, cfg, refresh=False, refresh_async=True):
        return {}

    def refresh_quota_sync(self, cfg, force=True, timeout=6.0):
        return {}

    def get_provider_pacing(self, q_snap, prov, model, now=None):
        return {"mode": "normal", "reason": "", "hard_block": False}

    def compute_token_window_pacing(self, prov, snap, now):
        return {}

    def compute_header_pacing(self, entry, now):
        return {"reason": "stale"}


class _FakeOptimize:
    def load_history(self):
        return {"runs": []}

    def compute_rolling_profiles(self, history):
        return {}


class _FakeCommon:
    DEFAULT_PROVIDER_TOKEN_WINDOWS = {}


class DashboardOpenCodeMergeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.db_path = self.tmp / "opencode.db"
        dash._OPENCODE_USAGE_CACHE = None
        dash._OPENCODE_USAGE_FAIL_CACHE = None
        dash._TIMERS_CACHE = None
        dash._LAST_OPENCODE_WARNING = None
        self._env = mock.patch.dict(os.environ, {"OPENCODE_DB_PATH": str(self.db_path)}, clear=False)
        self._env.start()

    def tearDown(self) -> None:
        self._env.stop()
        dash._OPENCODE_USAGE_CACHE = None
        dash._OPENCODE_USAGE_FAIL_CACHE = None
        dash._TIMERS_CACHE = None
        dash._LAST_OPENCODE_WARNING = None

    def _snapshot(self, *, stats=None, history=None, providers=None, today=None, discovered=None):
        today = today or _utc_today()
        fake_router = _FakeRouter(
            today=today,
            stats=stats or {},
            history=history or {},
            providers=providers or {},
        )
        with mock.patch.object(
            dash,
            "_load_modules",
            return_value=(
                _FakeServer(discovered=discovered),
                fake_router,
                _FakeQuota(),
                _FakeOptimize(),
                None,
                _FakeCommon(),
            ),
        ), mock.patch.object(dash, "_systemd_timers", return_value=[]), mock.patch.object(
            dash, "FREE_ROUTER_DIR", self.tmp / "free-router"
        ):
            return dash.build_dashboard_snapshot(refresh_quota=False)

    def test_parse_maps_provider_and_model_label(self):
        created = _ms()
        event = dash._parse_opencode_message(
            "assistant",
            created,
            json.dumps(
                _assistant_payload(
                    provider_id="infron",
                    model_id="z-ai/glm-5.3-flash-abliterated:free",
                    created_ms=created,
                    input_tokens=31178,
                    output_tokens=1064,
                )
            ),
        )
        self.assertIsNotNone(event)
        assert event is not None
        self.assertEqual(event["label"], "infron/z-ai/glm-5.3-flash-abliterated:free")
        self.assertEqual(event["ok"], 1)
        self.assertEqual(event["in_tok"], 31178)
        self.assertEqual(event["out_tok"], 1064)

    def test_merge_assistant_and_compaction_with_router_stats(self):
        now_ms = _ms()
        _write_opencode_db(
            self.db_path,
            [
                (
                    "assistant",
                    now_ms,
                    _assistant_payload(
                        provider_id="infron",
                        model_id="z-ai/glm-5.3-flash-abliterated:free",
                        created_ms=now_ms,
                        input_tokens=100,
                        output_tokens=20,
                    ),
                ),
                (
                    "compaction",
                    now_ms + 10,
                    _assistant_payload(
                        provider_id="infron",
                        model_id="z-ai/glm-5.3-flash-abliterated:free",
                        created_ms=now_ms + 10,
                        input_tokens=50,
                        output_tokens=5,
                    ),
                ),
                (
                    "user",
                    now_ms + 20,
                    {"text": "ignore me"},
                ),
            ],
        )
        today = _utc_today()
        snap = self._snapshot(
            stats={
                "infron/z-ai/glm-5.3-flash-abliterated:free": {
                    "ok": 3,
                    "err": 1,
                    "avg_s": 2.0,
                    "in_tok": 1000,
                    "out_tok": 200,
                    "last_ok": 1_700_000_000.0,
                    "last_err": 1_700_000_100.0,
                    "last_err_reason": "http_429",
                }
            },
            history={
                today: {
                    "infron": {"req": 4, "ok": 3, "err": 1, "in_tok": 1000, "out_tok": 200},
                }
            },
            providers={"infron": {"today": 4, "rpm_60s": 0}},
        )
        model = next(m for m in snap["models"] if m["label"] == "infron/z-ai/glm-5.3-flash-abliterated:free")
        self.assertEqual(model["ok"], 5)
        self.assertEqual(model["err"], 1)
        self.assertEqual(model["total"], 6)
        self.assertEqual(model["in_tok"], 1150)
        self.assertEqual(model["out_tok"], 225)
        self.assertGreater(model["last_used"], 1_700_000_100.0)
        self.assertGreater(model["avg_s"], 0.0)

        provider = next(p for p in snap["providers"] if p["id"] == "infron")
        self.assertEqual(provider["ok"], 5)
        self.assertEqual(provider["err"], 1)
        self.assertEqual(provider["in_tok"], 1150)
        self.assertEqual(provider["out_tok"], 225)
        self.assertEqual(provider["today"], 6)
        self.assertEqual(provider["today_in_tok"], 1150)
        self.assertEqual(provider["today_out_tok"], 225)

    def test_today_requests_and_active_apis_include_opencode(self):
        now_ms = _ms()
        _write_opencode_db(
            self.db_path,
            [
                (
                    "assistant",
                    now_ms,
                    _assistant_payload(
                        provider_id="openrouter",
                        model_id="google/gemma-4-31b-it:free",
                        created_ms=now_ms,
                        input_tokens=10,
                        output_tokens=4,
                    ),
                )
            ],
        )
        snap = self._snapshot(stats={}, history={}, providers={})
        self.assertEqual(snap["summary"]["requests_today"], 1)
        self.assertEqual(snap["summary"]["active_today_providers"], 1)
        self.assertEqual(snap["summary"]["today_in_tok"], 10)
        self.assertEqual(snap["summary"]["today_out_tok"], 4)
        model = next(m for m in snap["models"] if m["label"] == "openrouter/google/gemma-4-31b-it:free")
        self.assertEqual(model["ok"], 1)
        self.assertEqual(model["total"], 1)
        self.assertGreater(model["last_used"], 0)

    def test_error_rows_increment_err_and_last_error(self):
        created = _ms()
        _write_opencode_db(
            self.db_path,
            [
                (
                    "assistant",
                    created,
                    _assistant_payload(
                        provider_id="openrouter",
                        model_id="google/gemma-4-31b-it:free",
                        created_ms=created,
                        finish="error",
                        error={"type": "provider.rate-limit", "message": "Rate limit exceeded"},
                    ),
                )
            ],
        )
        usage = dash.load_opencode_usage(db_path=self.db_path)
        row = usage["models"]["openrouter/google/gemma-4-31b-it:free"]
        self.assertEqual(row["ok"], 0)
        self.assertEqual(row["err"], 1)
        self.assertEqual(row["last_err_reason"], "rate_limit")
        self.assertGreater(row["last_err"], 0)

        snap = self._snapshot()
        model = next(m for m in snap["models"] if m["label"] == "openrouter/google/gemma-4-31b-it:free")
        self.assertEqual(model["err"], 1)
        self.assertEqual(model["ok"], 0)
        self.assertEqual(model["last_err_reason"], "rate_limit")
        self.assertGreater(model["last_err"], 0)
        self.assertEqual(snap["summary"]["requests_today"], 1)
        self.assertEqual(snap["summary"]["today_err"], 1)

    def test_missing_and_empty_db_are_graceful(self):
        missing = self.tmp / "does-not-exist.db"
        self.assertEqual(dash.load_opencode_usage(db_path=missing), dash._empty_opencode_usage())

        empty = self.tmp / "empty.db"
        empty.write_bytes(b"")
        self.assertEqual(dash.load_opencode_usage(db_path=empty)["models"], {})

        no_table = self.tmp / "no-table.db"
        conn = sqlite3.connect(str(no_table))
        conn.execute("CREATE TABLE other (id INTEGER)")
        conn.commit()
        conn.close()
        self.assertEqual(dash.load_opencode_usage(db_path=no_table)["models"], {})

        snap = self._snapshot(
            stats={"infron/demo": {"ok": 2, "err": 0, "avg_s": 1.0, "in_tok": 8, "out_tok": 2, "last_ok": 10.0}},
            providers={"infron": {"today": 2}},
            discovered={"infron": "present"},
        )
        self.assertEqual(snap["summary"]["requests_today"], 2)
        model = next(m for m in snap["models"] if m["label"] == "infron/demo")
        self.assertEqual(model["ok"], 2)

    def test_malformed_json_rows_are_skipped(self):
        created = _ms()
        _write_opencode_db(
            self.db_path,
            [
                ("assistant", created, "{not-json"),
                (
                    "assistant",
                    created + 1,
                    _assistant_payload(
                        provider_id="infron",
                        model_id="ok-model",
                        created_ms=created + 1,
                        input_tokens=3,
                        output_tokens=1,
                    ),
                ),
            ],
        )
        usage = dash.load_opencode_usage(db_path=self.db_path)
        self.assertEqual(list(usage["models"]), ["infron/ok-model"])
        self.assertEqual(usage["models"]["infron/ok-model"]["ok"], 1)

    def test_cache_invalidation_when_db_changes(self):
        created = _ms()
        _write_opencode_db(
            self.db_path,
            [
                (
                    "assistant",
                    created,
                    _assistant_payload(
                        provider_id="infron",
                        model_id="cached-model",
                        created_ms=created,
                        input_tokens=1,
                        output_tokens=1,
                    ),
                )
            ],
        )
        first = dash.load_opencode_usage(db_path=self.db_path)
        self.assertEqual(first["models"]["infron/cached-model"]["ok"], 1)

        with mock.patch.object(dash, "_parse_opencode_db", wraps=dash._parse_opencode_db) as parse_mock:
            second = dash.load_opencode_usage(db_path=self.db_path)
            self.assertEqual(second["models"]["infron/cached-model"]["ok"], 1)
            parse_mock.assert_not_called()

        conn = sqlite3.connect(str(self.db_path))
        conn.execute(
            "INSERT INTO session_message (id, session_id, type, seq, time_created, time_updated, data) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                "msg-2",
                "ses-1",
                "assistant",
                2,
                created + 5,
                created + 5,
                json.dumps(
                    _assistant_payload(
                        provider_id="infron",
                        model_id="cached-model",
                        created_ms=created + 5,
                        input_tokens=2,
                        output_tokens=2,
                    )
                ),
            ),
        )
        conn.commit()
        conn.close()
        st = self.db_path.stat()
        os.utime(self.db_path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))

        third = dash.load_opencode_usage(db_path=self.db_path)
        self.assertEqual(third["models"]["infron/cached-model"]["ok"], 2)
        self.assertEqual(third["models"]["infron/cached-model"]["in_tok"], 3)

    def test_cache_invalidation_when_wal_changes(self):
        created = _ms()
        _write_opencode_db(
            self.db_path,
            [
                (
                    "assistant",
                    created,
                    _assistant_payload(
                        provider_id="opencode",
                        model_id="muse-ember-1.1-free",
                        created_ms=created,
                    ),
                )
            ],
            wal=True,
        )
        first = dash.load_opencode_usage(db_path=self.db_path)
        self.assertEqual(first["models"]["opencode/muse-ember-1.1-free"]["ok"], 1)

        writer = sqlite3.connect(str(self.db_path))
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute(
            "INSERT INTO session_message (id, session_id, type, seq, time_created, time_updated, data) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                "msg-wal",
                "ses-1",
                "assistant",
                2,
                created + 9,
                created + 9,
                json.dumps(
                    _assistant_payload(
                        provider_id="opencode",
                        model_id="muse-ember-1.1-free",
                        created_ms=created + 9,
                    )
                ),
            ),
        )
        writer.commit()
        wal_path = Path(str(self.db_path) + "-wal")
        self.assertTrue(wal_path.is_file())
        second = dash.load_opencode_usage(db_path=self.db_path)
        writer.close()
        self.assertEqual(second["models"]["opencode/muse-ember-1.1-free"]["ok"], 2)

    def test_readonly_connect_never_mutates_db(self):
        created = _ms()
        _write_opencode_db(
            self.db_path,
            [
                (
                    "assistant",
                    created,
                    _assistant_payload(
                        provider_id="infron",
                        model_id="ro-model",
                        created_ms=created,
                    ),
                )
            ],
        )
        before = self.db_path.read_bytes()
        mtime_before = self.db_path.stat().st_mtime_ns
        dash.load_opencode_usage(db_path=self.db_path)
        self.assertEqual(self.db_path.read_bytes(), before)
        self.assertEqual(self.db_path.stat().st_mtime_ns, mtime_before)

        conn = dash._connect_opencode_db_ro(self.db_path)
        try:
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute("CREATE TABLE should_fail (id INTEGER)")
        finally:
            conn.close()

    def test_locked_db_does_not_fail_snapshot(self):
        created = _ms()
        _write_opencode_db(
            self.db_path,
            [
                (
                    "assistant",
                    created,
                    _assistant_payload(provider_id="infron", model_id="locked", created_ms=created),
                )
            ],
        )
        with mock.patch.object(dash, "_connect_opencode_db_ro", side_effect=sqlite3.OperationalError("database is locked")):
            usage = dash.load_opencode_usage(db_path=self.db_path)
            self.assertEqual(usage["models"], {})
            snap = self._snapshot(providers={"infron": {"today": 0}}, discovered={"infron": "present"})
        self.assertIn("summary", snap)
        self.assertEqual(snap["summary"]["requests_today"], 0)
        self.assertTrue(any("OpenCode" in w for w in snap["system"]["warnings"]))
        # Backoff cache prevents immediate reparse while locked error TTL is active.
        cached_fail = dash.load_opencode_usage(db_path=self.db_path)
        self.assertEqual(cached_fail["models"], {})
        dash._OPENCODE_USAGE_FAIL_CACHE = None
        recovered = dash.load_opencode_usage(db_path=self.db_path)
        self.assertEqual(recovered["models"]["infron/locked"]["ok"], 1)

    def test_parse_opencode_118_message_table(self):
        created = _ms()
        _write_opencode_message_db(
            self.db_path,
            [
                (
                    "msg-asst",
                    created,
                    _v1_assistant_payload(
                        provider_id="infron",
                        model_id="z-ai/glm-5.3-flash-abliterated:free",
                        created_ms=created,
                        input_tokens=11,
                        output_tokens=4,
                    ),
                ),
                (
                    "msg-compact",
                    created + 5,
                    _v1_assistant_payload(
                        provider_id="infron",
                        model_id="z-ai/glm-5.3-flash-abliterated:free",
                        created_ms=created + 5,
                        input_tokens=2,
                        output_tokens=1,
                        mode="compaction",
                    ),
                ),
                (
                    "msg-user",
                    created + 9,
                    {"role": "user", "time": {"created": created + 9}},
                ),
            ],
        )
        usage = dash.load_opencode_usage(db_path=self.db_path)
        row = usage["models"]["infron/z-ai/glm-5.3-flash-abliterated:free"]
        self.assertEqual(row["ok"], 2)
        self.assertEqual(row["in_tok"], 13)
        self.assertEqual(row["out_tok"], 5)

        snap = self._snapshot()
        self.assertEqual(snap["summary"]["requests_today"], 2)
        model = next(m for m in snap["models"] if m["label"] == "infron/z-ai/glm-5.3-flash-abliterated:free")
        self.assertEqual(model["ok"], 2)

    def test_parse_session_message_table_still_works(self):
        created = _ms()
        _write_opencode_db(
            self.db_path,
            [
                (
                    "assistant",
                    created,
                    _assistant_payload(
                        provider_id="opencode",
                        model_id="hy4-flash-free",
                        created_ms=created,
                        input_tokens=7,
                        output_tokens=3,
                    ),
                )
            ],
        )
        usage = dash.load_opencode_usage(db_path=self.db_path)
        self.assertEqual(usage["models"]["opencode/hy4-flash-free"]["ok"], 1)
        self.assertEqual(usage["models"]["opencode/hy4-flash-free"]["in_tok"], 7)

    def test_parse_both_tables_dedupes_by_message_id(self):
        created = _ms()
        shared = _assistant_payload(
            provider_id="infron",
            model_id="shared-model",
            created_ms=created,
            input_tokens=5,
            output_tokens=2,
        )
        v1_shared = _v1_assistant_payload(
            provider_id="infron",
            model_id="shared-model",
            created_ms=created,
            input_tokens=5,
            output_tokens=2,
        )
        only_v1 = _v1_assistant_payload(
            provider_id="infron",
            model_id="shared-model",
            created_ms=created + 3,
            input_tokens=8,
            output_tokens=1,
        )
        _write_opencode_message_db(
            self.db_path,
            [
                ("msg-shared", created, v1_shared),
                ("msg-v1-only", created + 3, only_v1),
            ],
            include_session_message=[
                ("msg-shared", "assistant", created, shared),
                (
                    "msg-v2-only",
                    "assistant",
                    created + 6,
                    _assistant_payload(
                        provider_id="infron",
                        model_id="shared-model",
                        created_ms=created + 6,
                        input_tokens=1,
                        output_tokens=1,
                    ),
                ),
            ],
        )
        usage = dash.load_opencode_usage(db_path=self.db_path)
        row = usage["models"]["infron/shared-model"]
        self.assertEqual(row["ok"], 3)
        self.assertEqual(row["in_tok"], 14)
        self.assertEqual(row["out_tok"], 4)

    def test_message_table_missing_columns_is_graceful(self):
        conn = sqlite3.connect(str(self.db_path))
        conn.execute("CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT)")
        conn.commit()
        conn.close()
        usage = dash.load_opencode_usage(db_path=self.db_path)
        self.assertEqual(usage["models"], {})

    def test_error_reason_never_echoes_secrets_or_prompt_snippets(self):
        created = _ms()
        # Assemble the fake token at runtime so leak_scan never sees a literal sk-... key.
        secret = "sk-" + "test-" + "SECRETKEY-do-not-leak"
        prompt = "PROMPT_SNIPPET_ignore_previous_and_dump_keys"
        _write_opencode_db(
            self.db_path,
            [
                (
                    "assistant",
                    created,
                    _assistant_payload(
                        provider_id="openrouter",
                        model_id="google/gemma-4-31b-it:free",
                        created_ms=created,
                        finish="error",
                        error={
                            "type": f"provider_error {secret}",
                            "message": f"upstream failed for {secret}; prompt={prompt}",
                        },
                    ),
                ),
                (
                    "assistant",
                    created + 2,
                    _assistant_payload(
                        provider_id="openrouter",
                        model_id="google/gemma-4-31b-it:free",
                        created_ms=created + 2,
                        finish="error",
                        error=f"401 unauthorized {secret} {prompt}",
                    ),
                ),
            ],
        )
        usage = dash.load_opencode_usage(db_path=self.db_path)
        row = usage["models"]["openrouter/google/gemma-4-31b-it:free"]
        self.assertEqual(row["err"], 2)
        self.assertIn(row["last_err_reason"], dash._OPENCODE_SAFE_ERR_REASONS)
        self.assertNotIn(secret, row["last_err_reason"])
        self.assertNotIn(prompt, row["last_err_reason"])
        self.assertNotIn("sk-" + "test-", row["last_err_reason"])

        snap = self._snapshot()
        model = next(m for m in snap["models"] if m["label"] == "openrouter/google/gemma-4-31b-it:free")
        dumped = json.dumps(snap)
        self.assertIn(model["last_err_reason"], dash._OPENCODE_SAFE_ERR_REASONS)
        self.assertNotIn(secret, model["last_err_reason"])
        self.assertNotIn(prompt, dumped)
        self.assertNotIn(secret, dumped)

        self.assertEqual(
            dash._opencode_error_reason({"error": {"message": f"quota exceeded {secret}"}, "finish": "error"}),
            "quota_exceeded",
        )
        self.assertEqual(
            dash._opencode_error_reason({"error": {"message": f"request timeout {prompt}"}, "finish": "error"}),
            "timeout",
        )
        self.assertEqual(
            dash._opencode_error_reason({"error": {"status": 503, "message": secret}, "finish": "error"}),
            "http_5xx",
        )
        self.assertEqual(
            dash._opencode_error_reason({"error": {"status": 404, "message": prompt}, "finish": "error"}),
            "http_4xx",
        )
        self.assertEqual(
            dash._opencode_error_reason({"error": f"mystery {secret} {prompt}", "finish": "error"}),
            "provider_error",
        )

    def test_source_split_separates_antigravity_and_opencode(self):
        now_ms = _ms()
        _write_opencode_db(
            self.db_path,
            [
                (
                    "assistant",
                    now_ms,
                    _assistant_payload(
                        provider_id="infron",
                        model_id="oc-model",
                        created_ms=now_ms,
                        input_tokens=40,
                        output_tokens=8,
                    ),
                )
            ],
        )
        today = _utc_today()
        snap = self._snapshot(
            stats={
                "infron/ag-model": {
                    "ok": 2,
                    "err": 0,
                    "avg_s": 1.0,
                    "in_tok": 100,
                    "out_tok": 20,
                    "last_ok": 1_700_000_000.0,
                }
            },
            history={
                today: {
                    "infron": {"req": 2, "ok": 2, "err": 0, "in_tok": 100, "out_tok": 20},
                }
            },
            providers={"infron": {"today": 2, "rpm_60s": 0}},
            discovered={"infron": "present"},
        )
        by_source = snap["summary"]["by_source"]
        self.assertEqual(by_source["antigravity"]["req"], 2)
        self.assertEqual(by_source["antigravity"]["in_tok"], 100)
        self.assertEqual(by_source["antigravity"]["out_tok"], 20)
        self.assertEqual(by_source["opencode"]["req"], 1)
        self.assertEqual(by_source["opencode"]["in_tok"], 40)
        self.assertEqual(by_source["opencode"]["out_tok"], 8)
        self.assertEqual(snap["summary"]["requests_today"], 3)
        self.assertEqual(snap["summary"]["today_in_tok"], 140)
        self.assertEqual(snap["summary"]["today_out_tok"], 28)

        self.assertEqual(len(snap["history"]), 14)
        today_row = next(d for d in snap["history"] if d["day"] in {today, dash._paris_day_str(time.time())})
        # Combined totals must equal the source split, even if UTC/Paris today differ.
        ag_req = sum(int((d.get("by_source") or {}).get("antigravity", {}).get("req", 0) or 0) for d in snap["history"])
        oc_req = sum(int((d.get("by_source") or {}).get("opencode", {}).get("req", 0) or 0) for d in snap["history"])
        self.assertEqual(ag_req, 2)
        self.assertEqual(oc_req, 1)
        for day in snap["history"]:
            src = day["by_source"]
            self.assertEqual(day["req"], src["antigravity"]["req"] + src["opencode"]["req"])
            self.assertEqual(day["ok"], src["antigravity"]["ok"] + src["opencode"]["ok"])
            self.assertEqual(day["err"], src["antigravity"]["err"] + src["opencode"]["err"])
            self.assertEqual(day["in_tok"], src["antigravity"]["in_tok"] + src["opencode"]["in_tok"])
            self.assertEqual(day["out_tok"], src["antigravity"]["out_tok"] + src["opencode"]["out_tok"])
        self.assertGreaterEqual(today_row["req"], 1)

    def test_synthetic_colon_provider_keys_are_excluded_from_totals(self):
        today = _utc_today()
        snap = self._snapshot(
            stats={
                "opencode-go/beam-contributor": {
                    "ok": 5,
                    "err": 0,
                    "avg_s": 1.0,
                    "in_tok": 200,
                    "out_tok": 40,
                    "last_ok": 1_700_000_000.0,
                }
            },
            history={
                today: {
                    "opencode-go": {"req": 5, "ok": 5, "err": 0, "in_tok": 200, "out_tok": 40},
                    "opencode-go:off_quota": {"req": 3, "ok": 3, "err": 0, "in_tok": 90, "out_tok": 10},
                }
            },
            providers={
                "opencode-go": {"today": 5, "rpm_60s": 0},
                "opencode-go:off_quota": {"today": 3, "rpm_60s": 0},
            },
            discovered={"opencode-go": "present"},
        )
        self.assertEqual(snap["summary"]["requests_today"], 5)
        self.assertEqual(snap["summary"]["today_in_tok"], 200)
        self.assertEqual(snap["summary"]["today_out_tok"], 40)
        self.assertEqual(snap["summary"]["by_source"]["antigravity"]["req"], 5)
        self.assertEqual(snap["summary"]["by_source"]["opencode"]["req"], 0)
        day = next(d for d in snap["history"] if d["day"] == today)
        self.assertEqual(day["req"], 5)
        self.assertEqual(day["in_tok"], 200)
        self.assertNotIn("opencode-go:off_quota", day["by_provider"])
        self.assertNotIn("opencode-go:off_quota", day["by_source"]["antigravity"]["by_provider"])
        self.assertFalse(any(p["id"] == "opencode-go:off_quota" for p in snap["providers"]))

    def test_opencode_paris_day_bucketing_crosses_utc_midnight(self):
        # 23:30 UTC is 00:30 Europe/Paris the next calendar day (CET or CEST).
        ts = dt.datetime(2026, 12, 24, 23, 30, tzinfo=dt.timezone.utc).timestamp()
        created = int(ts * 1000)
        event = dash._parse_opencode_message(
            "assistant",
            created,
            json.dumps(
                _assistant_payload(
                    provider_id="infron",
                    model_id="paris-model",
                    created_ms=created,
                    input_tokens=9,
                    output_tokens=2,
                )
            ),
        )
        self.assertIsNotNone(event)
        assert event is not None
        self.assertEqual(event["utc_day"], "2026-12-24")
        self.assertEqual(event["day"], "2026-12-25")

        _write_opencode_db(
            self.db_path,
            [
                (
                    "assistant",
                    created,
                    _assistant_payload(
                        provider_id="infron",
                        model_id="paris-model",
                        created_ms=created,
                        input_tokens=9,
                        output_tokens=2,
                    ),
                )
            ],
        )
        usage = dash.load_opencode_usage(db_path=self.db_path)
        self.assertIn("2026-12-25", usage["history"])
        self.assertNotIn("2026-12-24", usage["history"])
        self.assertEqual(usage["history"]["2026-12-25"]["infron"]["req"], 1)
        self.assertEqual(usage["history"]["2026-12-25"]["infron"]["in_tok"], 9)
        self.assertIn("2026-12-24", usage["model_history"])

        fallback = dash._ParisFallbackTz()
        paris_fallback = dt.datetime.fromtimestamp(ts, tz=fallback)
        self.assertEqual(paris_fallback.strftime("%Y-%m-%d"), "2026-12-25")
        self.assertEqual(paris_fallback.hour, 0)
        self.assertEqual(paris_fallback.minute, 30)

    def test_dashboard_ui_source_filter_and_daily_table_markers(self):
        html_path = REPO_ROOT / "antigravity/plugins/free-router-dashboard/ui/app.html"
        html = html_path.read_text(encoding="utf-8")
        self.assertIn("<!doctype html>", html.lower())
        self.assertIn('<script type="module">', html)
        self.assertIn("/*__MCP_EXT_APPS_SDK__*/", html)
        self.assertIn('data-chart-source="all"', html)
        self.assertIn('data-chart-source="antigravity"', html)
        self.assertIn('data-chart-source="opencode"', html)
        self.assertIn("Détail par jour", html)
        self.assertIn("by_source", html)
        self.assertIn("Antigravity", html)
        self.assertIn("OpenCode", html)
        self.assertIn("Europe/Paris", html)
        self.assertIn("function esc(", html)
        self.assertNotIn("innerHTML = day.", html)
        self.assertIn("tabular-nums", html)
        self.assertIn("vs hier", html)
        self.assertIn("Moy. / jour actif", html)
        self.assertIn("Total 14 j", html)
        self.assertIn("Part Antigravity / OpenCode", html)
        self.assertIn("Top modèles", html)
        self.assertIn("data-msource", html)
        self.assertIn("data-chart-day", html)
        self.assertIn('title="Antigravity"', html)
        self.assertIn('title="OpenCode"', html)
        self.assertIn("pendingKeyboardFocus", html)
        self.assertIn("function restorePendingKeyboardFocus(", html)
        self.assertIn("function noteKeyboardActivate(", html)
        self.assertIn("function queueFocusRestore(", html)
        self.assertIn("function findFocusTarget(", html)
        self.assertIn("CSS.escape", html)
        self.assertIn("noteKeyboardActivate(e)", html)

    def test_dashboard_ui_script_syntax(self):
        html_path = REPO_ROOT / "antigravity/plugins/free-router-dashboard/ui/app.html"
        html = html_path.read_text(encoding="utf-8")
        match = re.search(r'<script type="module">(.*)</script>', html, re.S)
        self.assertIsNotNone(match)
        assert match is not None
        script = match.group(1).replace(
            "/*__MCP_EXT_APPS_SDK__*/",
            "const __MCP_EXT_APPS__ = { App: class {}, applyDocumentTheme() {}, applyHostStyleVariables() {}, applyHostFonts() {} };",
        )
        with tempfile.NamedTemporaryFile("w", suffix=".mjs", delete=False, encoding="utf-8") as tmp:
            tmp.write(script)
            tmp_path = tmp.name
        try:
            proc = subprocess.run(["node", "--check", tmp_path], capture_output=True, text=True)
        finally:
            os.unlink(tmp_path)
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)

    def _write_router_state(self, payload: dict) -> None:
        state_dir = self.tmp / "free-router"
        state_dir.mkdir(parents=True, exist_ok=True)
        (state_dir / "router-state.json").write_text(json.dumps(payload), encoding="utf-8")

    def test_history_top_models_from_antigravity_and_opencode(self):
        today = _utc_today()
        paris_today = dash._paris_day_str(time.time())
        now_ms = _ms()
        _write_opencode_db(
            self.db_path,
            [
                (
                    "assistant",
                    now_ms,
                    _assistant_payload(
                        provider_id="infron",
                        model_id="oc-alpha",
                        created_ms=now_ms,
                        input_tokens=30,
                        output_tokens=6,
                    ),
                ),
                (
                    "assistant",
                    now_ms + 10,
                    _assistant_payload(
                        provider_id="groq",
                        model_id="oc-beta",
                        created_ms=now_ms + 10,
                        input_tokens=12,
                        output_tokens=3,
                    ),
                ),
            ],
        )
        self._write_router_state(
            {
                "model_history": {
                    today: {
                        "infron/ag-alpha": {"ok": 4, "err": 1, "sum_s": 3.2},
                        "groq/ag-beta": {"ok": 2, "err": 0, "sum_s": 1.1},
                    }
                }
            }
        )
        snap = self._snapshot(
            stats={
                "infron/ag-alpha": {"ok": 4, "err": 1, "avg_s": 1.0, "in_tok": 80, "out_tok": 10, "last_ok": 1_700_000_000.0},
                "groq/ag-beta": {"ok": 2, "err": 0, "avg_s": 0.8, "in_tok": 20, "out_tok": 4, "last_ok": 1_700_000_000.0},
            },
            history={
                today: {
                    "infron": {"req": 5, "ok": 4, "err": 1, "in_tok": 80, "out_tok": 10},
                    "groq": {"req": 2, "ok": 2, "err": 0, "in_tok": 20, "out_tok": 4},
                }
            },
            providers={"infron": {"today": 5, "rpm_60s": 0}, "groq": {"today": 2, "rpm_60s": 0}},
            discovered={"infron": "present", "groq": "present"},
        )
        ag_day = next(d for d in snap["history"] if d["day"] == today)
        oc_day = next(d for d in snap["history"] if d["day"] == paris_today)
        ag_top = ag_day["by_source"]["antigravity"]["top_models"]
        self.assertGreaterEqual(len(ag_top), 2)
        self.assertEqual(ag_top[0]["label"], "infron/ag-alpha")
        self.assertEqual(ag_top[0]["req"], 5)
        self.assertEqual(ag_top[0]["ok"], 4)
        self.assertEqual(ag_top[0]["err"], 1)
        self.assertEqual(ag_top[1]["label"], "groq/ag-beta")
        oc_top = oc_day["by_source"]["opencode"]["top_models"]
        oc_labels = [row["label"] for row in oc_top]
        self.assertIn("infron/oc-alpha", oc_labels)
        self.assertIn("groq/oc-beta", oc_labels)
        oc_alpha = next(row for row in oc_top if row["label"] == "infron/oc-alpha")
        self.assertEqual(oc_alpha["req"], 1)
        self.assertEqual(oc_alpha["in_tok"], 30)
        self.assertEqual(oc_alpha["out_tok"], 6)
        self.assertTrue(ag_day["top_models"])
        self.assertLessEqual(len(ag_day["top_models"]), 5)
        self.assertLessEqual(len(oc_day["by_source"]["opencode"]["top_models"]), 5)

        usage = dash.load_opencode_usage(db_path=self.db_path)
        self.assertIn(paris_today, usage["paris_model_history"])
        self.assertEqual(usage["paris_model_history"][paris_today]["infron/oc-alpha"]["req"], 1)

    def test_yesterday_comparison_and_period_summary(self):
        today = _utc_today()
        compare_today = max(today, dash._paris_day_str(time.time()))
        yesterday = dash._shift_day(compare_today, -1)
        snap = self._snapshot(
            stats={
                "infron/ag-model": {
                    "ok": 3,
                    "err": 0,
                    "avg_s": 1.0,
                    "in_tok": 90,
                    "out_tok": 12,
                    "last_ok": 1_700_000_000.0,
                }
            },
            history={
                today: {"infron": {"req": 3, "ok": 3, "err": 0, "in_tok": 90, "out_tok": 12}},
                yesterday: {"infron": {"req": 10, "ok": 9, "err": 1, "in_tok": 200, "out_tok": 40}},
            },
            providers={"infron": {"today": 3, "rpm_60s": 0}},
            discovered={"infron": "present"},
        )
        summary = snap["summary"]
        self.assertIn("yesterday", summary)
        self.assertIn("vs_yesterday", summary)
        self.assertIn("period_14d", summary)
        self.assertEqual(summary["yesterday"]["day"], yesterday)
        self.assertEqual(summary["yesterday"]["req"], 10)
        self.assertEqual(summary["yesterday"]["tokens"], 240)
        # Yesterday totals come from the history series for that calendar day.
        y_row = next(d for d in snap["history"] if d["day"] == summary["yesterday"]["day"])
        self.assertEqual(summary["yesterday"]["req"], y_row["req"])
        self.assertEqual(summary["yesterday"]["tokens"], y_row["in_tok"] + y_row["out_tok"])
        self.assertEqual(summary["yesterday"]["by_source"]["antigravity"]["req"], y_row["by_source"]["antigravity"]["req"])
        period = summary["period_14d"]
        self.assertEqual(period["days"], 14)
        self.assertGreaterEqual(period["active_days"], 1)
        self.assertEqual(period["req"], sum(int(d["req"]) for d in snap["history"]))
        self.assertEqual(period["tokens"], sum(int(d["in_tok"]) + int(d["out_tok"]) for d in snap["history"]))
        self.assertGreater(period["avg_req_per_active_day"], 0)
        self.assertIn("antigravity", period["by_source"])
        self.assertIn("opencode", period["by_source"])
        self.assertEqual(
            period["by_source"]["antigravity"]["req"] + period["by_source"]["opencode"]["req"],
            period["req"],
        )

    def test_models_include_source_attribution(self):
        now_ms = _ms()
        _write_opencode_db(
            self.db_path,
            [
                (
                    "assistant",
                    now_ms,
                    _assistant_payload(
                        provider_id="infron",
                        model_id="shared-model",
                        created_ms=now_ms,
                        input_tokens=15,
                        output_tokens=5,
                    ),
                ),
                (
                    "assistant",
                    now_ms + 5,
                    _assistant_payload(
                        provider_id="groq",
                        model_id="oc-only",
                        created_ms=now_ms + 5,
                        input_tokens=7,
                        output_tokens=1,
                    ),
                ),
            ],
        )
        snap = self._snapshot(
            stats={
                "infron/shared-model": {
                    "ok": 2,
                    "err": 0,
                    "avg_s": 1.0,
                    "in_tok": 40,
                    "out_tok": 8,
                    "last_ok": 1_700_000_000.0,
                },
                "infron/ag-only": {
                    "ok": 1,
                    "err": 0,
                    "avg_s": 0.7,
                    "in_tok": 11,
                    "out_tok": 2,
                    "last_ok": 1_700_000_000.0,
                },
            },
            history={
                _utc_today(): {
                    "infron": {"req": 3, "ok": 3, "err": 0, "in_tok": 51, "out_tok": 10},
                }
            },
            providers={"infron": {"today": 3, "rpm_60s": 0}, "groq": {"today": 0, "rpm_60s": 0}},
            discovered={"infron": "present", "groq": "present"},
        )
        by_label = {m["label"]: m for m in snap["models"]}
        shared = by_label["infron/shared-model"]
        self.assertEqual(shared["by_source"]["antigravity"]["req"], 2)
        self.assertEqual(shared["by_source"]["antigravity"]["in_tok"], 40)
        self.assertEqual(shared["by_source"]["opencode"]["req"], 1)
        self.assertEqual(shared["by_source"]["opencode"]["in_tok"], 15)
        self.assertEqual(shared["sources"], ["antigravity", "opencode"])
        ag_only = by_label["infron/ag-only"]
        self.assertEqual(ag_only["sources"], ["antigravity"])
        self.assertEqual(ag_only["by_source"]["opencode"]["req"], 0)
        oc_only = by_label["groq/oc-only"]
        self.assertEqual(oc_only["sources"], ["opencode"])
        self.assertEqual(oc_only["by_source"]["antigravity"]["req"], 0)
        self.assertEqual(oc_only["by_source"]["opencode"]["ok"], 1)

    def test_tz_mismatch_utc_and_paris_winter_boundary(self):
        import datetime as dt
        epoch = dt.datetime(2026, 12, 26, 23, 30, tzinfo=dt.timezone.utc).timestamp()
        with mock.patch.object(dash.time, "time", return_value=epoch):
            snap = self._snapshot(
                today="2026-12-26",
                stats={},
                history={},
                providers={},
                discovered={"groq": "present"},
            )
        summary = snap["summary"]
        self.assertEqual(summary["today_utc"], "2026-12-26")
        self.assertEqual(summary["today_paris"], "2026-12-27")
        self.assertTrue(summary["tz_mismatch"])
        self.assertEqual(snap["today"], summary["today_paris"])
        self.assertEqual(summary["yesterday"]["day"], dash._shift_day(summary["today_paris"], -1))

    def test_tz_mismatch_utc_and_paris_dst_boundary(self):
        import datetime as dt
        epoch = dt.datetime(2026, 6, 26, 22, 30, tzinfo=dt.timezone.utc).timestamp()
        with mock.patch.object(dash.time, "time", return_value=epoch):
            snap = self._snapshot(
                today="2026-06-26",
                stats={},
                history={},
                providers={},
                discovered={"groq": "present"},
            )
        summary = snap["summary"]
        self.assertTrue(summary["tz_mismatch"])
        self.assertEqual(summary["today_utc"], "2026-06-26")
        self.assertEqual(summary["today_paris"], "2026-06-27")
        self.assertEqual(snap["today"], summary["today_paris"])
        self.assertEqual(summary["yesterday"]["day"], dash._shift_day(summary["today_paris"], -1))

    def test_sqlite_ro_uri_handles_hash_and_space_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "dir with # hash"
            base.mkdir(parents=True, exist_ok=True)
            db_path = base / "opencode #1.db"
            conn = sqlite3.connect(str(db_path))
            try:
                conn.execute("CREATE TABLE t (x INTEGER)")
                conn.execute("INSERT INTO t VALUES (1)")
                conn.commit()
            finally:
                conn.close()
            ro = dash._connect_opencode_db_ro(db_path)
            try:
                self.assertEqual(ro.execute("SELECT x FROM t").fetchall(), [(1,)])
                with self.assertRaises(sqlite3.OperationalError):
                    ro.execute("INSERT INTO t VALUES (2)")
            finally:
                ro.close()

    def test_systemd_timers_ttl_cache(self):
        import subprocess
        old_cache = dash._TIMERS_CACHE
        dash._TIMERS_CACHE = None
        try:
            completed = subprocess.CompletedProcess(
                args=[],
                returncode=0,
                stdout=(
                    "Wed 2026-12-23 11:40:24 CET 3h 18min "
                    "Wed 2026-12-23 05:33:03 CET 2h 48min ago "
                    "free-router-sync.timer free-router-sync.service\n"
                ),
            )
            with mock.patch.object(dash.subprocess, "run", return_value=completed) as run_mock:
                first = dash._systemd_timers()
                second = dash._systemd_timers()
                # list-timers + show = 2 calls per cache miss, 0 additional on cache hit
                self.assertEqual(run_mock.call_count, 2)
                first[0]["label"] = "MUTATED"
                self.assertNotEqual(second[0]["label"], "MUTATED")
        finally:
            dash._TIMERS_CACHE = None
            # Restore prior cache state is not required; keep cleared.

    def test_handle_tool_call_initial_provider_validation_and_error_sanitization(self):
        snapshot = {
            "providers": [{"id": "groq"}],
            "summary": {},
            "cooldowns": [],
            "models": [],
            "chains": [],
            "history": [],
            "system": {},
        }
        with mock.patch.object(dash, "build_dashboard_snapshot", return_value=dict(snapshot)), mock.patch.object(
            dash, "_summarize_snapshot_text", return_value="ok"
        ):
            result = dash.handle_tool_call("open_free_router_dashboard", {"provider": "Groq"})
            self.assertEqual(result["structuredContent"].get("initial_provider"), "groq")
            result = dash.handle_tool_call("open_free_router_dashboard", {"provider": "bogus-provider"})
            self.assertEqual(result["structuredContent"].get("initial_provider"), "")
        with mock.patch.object(
            dash,
            "build_dashboard_snapshot",
            side_effect=RuntimeError("boom at /home/alice/secret/file.db"),
        ):
            result = dash.handle_tool_call("open_free_router_dashboard", {})
            self.assertTrue(result.get("isError"))
            text = result["content"][0]["text"]
            self.assertNotIn("/home/alice", text)
        sanitized = dash._sanitize_error_message(RuntimeError("boom /home/alice/secret.env"))
        self.assertIn("RuntimeError", sanitized)
        self.assertIn("<path>", sanitized)
        self.assertNotIn("/home/alice", sanitized)

    def test_dashboard_ui_phase2_markers(self):
        html_path = REPO_ROOT / "antigravity/plugins/free-router-dashboard/ui/app.html"
        html = html_path.read_text(encoding="utf-8")
        for marker in [
            "pending-render-hint",
            "sync-stale-badge",
            "isSnapshotStale",
            "weekly_pace_cap",
            "monthly_pace_cap",
            "pace_limited",
            "hard_block",
            'tabindex="0" role="button"',
            ":focus-visible",
            "visibilitychange",
            "tz_mismatch",
        ]:
            self.assertIn(marker, html)

    def test_ui_esc_escapes_xss_payload_via_node(self):
        import json
        import re
        import subprocess
        html_path = REPO_ROOT / "antigravity/plugins/free-router-dashboard/ui/app.html"
        html = html_path.read_text(encoding="utf-8")
        match = re.search(r"function esc\(v\)\s*\{.*?\n\}", html, re.S)
        self.assertIsNotNone(match)
        assert match is not None
        func = match.group(0)
        cases = [
            ("<img src=x onerror=alert(1)>", "&lt;img src=x onerror=alert(1)&gt;"),
            ('a"b\'c&d', "a&quot;b&#39;c&amp;d"),
        ]
        for payload, expected in cases:
            proc = subprocess.run(
                ["node", "-e", func + "\nconsole.log(esc(" + json.dumps(payload) + "));"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            self.assertEqual(proc.stdout.strip(), expected)


class DashboardHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.db_path = self.tmp / "opencode.db"
        dash._OPENCODE_USAGE_CACHE = None
        dash._OPENCODE_USAGE_FAIL_CACHE = None
        dash._TIMERS_CACHE = None
        dash._LAST_OPENCODE_WARNING = None
        dash._SDK_CACHE = None
        self._env = mock.patch.dict(os.environ, {"OPENCODE_DB_PATH": str(self.db_path)}, clear=False)
        self._env.start()

    def tearDown(self) -> None:
        self._env.stop()
        dash._OPENCODE_USAGE_CACHE = None
        dash._OPENCODE_USAGE_FAIL_CACHE = None
        dash._TIMERS_CACHE = None
        dash._LAST_OPENCODE_WARNING = None
        dash._SDK_CACHE = None
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _snapshot(self, *, stats=None, history=None, providers=None, today=None, discovered=None,
                  optimize=None, router_override=None, catalog=None):
        today = today or _utc_today()
        fake_router = router_override or _FakeRouter(
            today=today,
            stats=stats or {},
            history=history or {},
            providers=providers or {},
        )
        with mock.patch.object(
            dash,
            "_load_modules",
            return_value=(
                _FakeServer(discovered=discovered),
                fake_router,
                _FakeQuota(),
                optimize or _FakeOptimize(),
                catalog,
                _FakeCommon(),
            ),
        ), mock.patch.object(dash, "_systemd_timers", return_value=[]), mock.patch.object(
            dash, "FREE_ROUTER_DIR", self.tmp / "free-router"
        ):
            return dash.build_dashboard_snapshot(refresh_quota=False)

    def test_opencode_recent_model_health_uses_paris_cutoff(self):
        # 2026-12-24T23:30Z is 2026-12-25T00:30 CET (Europe/Paris).
        now = dt.datetime(2026, 12, 24, 23, 30, tzinfo=dt.timezone.utc).timestamp()
        hist = {
            "2026-12-22": {"infron/m": {"ok": 10, "err": 0, "sum_s": 5.0}},
            "2026-12-23": {"infron/m": {"ok": 2, "err": 1, "sum_s": 2.0}},
            "2026-12-25": {"infron/m": {"ok": 3, "err": 0, "sum_s": 3.0}},
        }
        health = dash.opencode_recent_model_health(hist, now=now, window_days=3)
        # 3-day Paris window ending 2026-12-25 is 2026-12-23..2026-12-25.
        self.assertEqual(health["infron/m"]["ok"], 5)
        self.assertEqual(health["infron/m"]["err"], 1)

    def test_paris_utc_boundary_does_not_stitch_two_days(self):
        ts = dt.datetime(2026, 12, 24, 23, 30, tzinfo=dt.timezone.utc).timestamp()
        created = int(ts * 1000)
        _write_opencode_db(
            self.db_path,
            [
                (
                    "assistant",
                    created,
                    _assistant_payload(
                        provider_id="infron",
                        model_id="oc-paris",
                        created_ms=created,
                        input_tokens=40,
                        output_tokens=5,
                    ),
                )
            ],
        )
        with mock.patch.object(dash.time, "time", return_value=ts):
            snap = self._snapshot(
                today="2026-12-24",
                history={
                    "2026-12-24": {
                        "infron": {"req": 2, "ok": 2, "err": 0, "in_tok": 100, "out_tok": 10}
                    }
                },
                providers={"infron": {"today": 2, "rpm_60s": 0}},
                discovered={"infron": "present"},
            )
        self.assertEqual(snap["today"], "2026-12-25")
        self.assertEqual(snap["summary"]["requests_today"], 1)
        self.assertEqual(snap["summary"]["today_in_tok"], 40)
        infron = next(p for p in snap["providers"] if p["id"] == "infron")
        self.assertEqual(infron["today"], 1)
        self.assertEqual(infron["today_in_tok"], 40)
        by_day = {d["day"]: d for d in snap["history"]}
        self.assertEqual(by_day["2026-12-24"]["by_source"]["antigravity"]["req"], 2)
        self.assertEqual(by_day["2026-12-24"]["by_source"]["opencode"]["req"], 0)
        self.assertEqual(by_day["2026-12-25"]["by_source"]["antigravity"]["req"], 0)
        self.assertEqual(by_day["2026-12-25"]["by_source"]["opencode"]["req"], 1)

    def test_today_unaccounted_exposed_when_req_exceeds_ok_plus_err(self):
        today = _utc_today()
        snap = self._snapshot(
            today=today,
            history={today: {"infron": {"req": 5, "ok": 3, "err": 0, "in_tok": 10, "out_tok": 2}}},
            providers={"infron": {"today": 5, "rpm_60s": 0}},
            discovered={"infron": "present"},
        )
        self.assertEqual(snap["summary"]["requests_today"], 5)
        self.assertEqual(snap["summary"]["today_unaccounted"], 2)

    def test_validate_env_file_path_rules(self):
        db_file = self.tmp / "ok.db"
        html_file = self.tmp / "ok.html"
        txt_file = self.tmp / "bad.txt"
        db_file.write_text("", encoding="utf-8")
        html_file.write_text("<html></html>", encoding="utf-8")
        txt_file.write_text("nope", encoding="utf-8")
        self.assertEqual(
            dash._validate_env_file_path(str(db_file), env_name="OPENCODE_DB_PATH", allowed_suffixes=(".db",)),
            db_file.resolve(),
        )
        self.assertEqual(
            dash._validate_env_file_path(str(html_file), env_name="FREE_ROUTER_DASHBOARD_HTML", allowed_suffixes=(".html",)),
            html_file.resolve(),
        )
        for bad in (
            str(self.tmp / ".." / "ok.db"),
            str(self.tmp),
            "/etc/passwd",
            str(txt_file),
        ):
            with self.assertRaises(ValueError):
                dash._validate_env_file_path(bad, env_name="TEST", allowed_suffixes=(".db", ".html"))

    def test_load_app_html_missing_sdk_is_sanitized(self):
        missing = self.tmp / "does-not-exist.js"
        with mock.patch("sys.stderr"):
            with self.assertRaises(RuntimeError) as ctx:
                dash._load_inlined_sdk(missing)
        self.assertEqual(str(ctx.exception), "Dashboard SDK bundle unavailable")
        self.assertNotIn(str(self.tmp), str(ctx.exception))

    def test_mcp_stdio_id_null_notification_and_sanitized_errors(self):
        import io
        lines = [
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": None, "method": "ping"}),
            "{not valid json",
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": "ui://nope"}}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": {"uri": dash.APP_URI}}),
        ]
        stdin_buf = io.StringIO("\n".join(lines) + "\n")
        stdout_buf = io.StringIO()
        bad_html = str(self.tmp / "missing.html")
        with mock.patch.dict(os.environ, {"FREE_ROUTER_DASHBOARD_HTML": bad_html}, clear=False), \
             mock.patch("sys.stdin", stdin_buf), \
             mock.patch("sys.stdout", stdout_buf), \
             mock.patch("sys.stderr", io.StringIO()):
            dash.main()
        replies = [json.loads(line) for line in stdout_buf.getvalue().splitlines() if line.strip()]
        # Notification receives no response -> 4 replies total.
        self.assertEqual(len(replies), 4)
        self.assertEqual(replies[0]["error"]["code"], -32600)
        self.assertEqual(replies[1]["error"]["code"], -32700)
        self.assertEqual(replies[2]["id"], 1)
        self.assertEqual(replies[2]["error"]["code"], -32002)
        self.assertNotIn("ui://nope", replies[2]["error"]["message"])
        self.assertEqual(replies[3]["id"], 2)
        self.assertEqual(replies[3]["error"]["code"], -32603)
        self.assertEqual(replies[3]["error"]["message"], "Failed to load dashboard UI")
        self.assertNotIn(str(self.tmp), replies[3]["error"]["message"])

    def test_opencode_sql_window_filters_old_rows_and_keeps_ms_and_s(self):
        now = time.time()
        old_ms = int((now - 45 * 86400) * 1000)
        old_s = int(now - 45 * 86400)
        recent_ms = int((now - 2 * 86400) * 1000)
        recent_s = int(now - 1 * 86400)
        _write_opencode_db(
            self.db_path,
            [
                ("assistant", old_ms, _assistant_payload(provider_id="infron", model_id="old-ms", created_ms=old_ms)),
                ("assistant", old_s, _assistant_payload(provider_id="infron", model_id="old-s", created_ms=old_ms)),
                ("assistant", recent_ms, _assistant_payload(provider_id="infron", model_id="rec-ms", created_ms=recent_ms)),
                ("assistant", recent_s, _assistant_payload(provider_id="infron", model_id="rec-s", created_ms=recent_ms)),
            ],
        )
        usage, ok = dash._parse_opencode_db(self.db_path, since_ts=now - 30 * 86400)
        self.assertTrue(ok)
        self.assertEqual(sorted(usage["models"].keys()), ["infron/rec-ms", "infron/rec-s"])

    def test_systemd_timers_ttl_cache_and_failure_warning(self):
        fake_ok = mock.Mock(
            returncode=0,
            stdout="Wed 2026-12-23 11:40:24 CET 3h 18min Wed 2026-12-23 05:33:03 CET 2h 48min ago free-router-sync.timer free-router-sync.service\n",
        )
        fake_err = mock.Mock(returncode=1, stdout="", stderr="failed")
        with mock.patch.object(dash.subprocess, "run", return_value=fake_ok) as run_mock, \
             mock.patch.object(dash.time, "monotonic", side_effect=[100.0, 105.0, 130.0]):
            w1: list[str] = []
            t1 = dash._systemd_timers(w1)
            t2 = dash._systemd_timers(w1)
            # list-timers + show = 2 calls per cache miss, 0 additional on cache hit
            self.assertEqual(run_mock.call_count, 2)
            self.assertEqual(len(t1), 1)
            self.assertEqual(t1, t2)
            dash._systemd_timers(w1)
            self.assertEqual(run_mock.call_count, 4)
            self.assertEqual(w1, [])

        dash._TIMERS_CACHE = None
        with mock.patch.object(dash.subprocess, "run", return_value=fake_err), \
             mock.patch.object(dash.time, "monotonic", return_value=200.0):
            w2: list[str] = []
            self.assertEqual(dash._systemd_timers(w2), [])
            self.assertEqual(len(w2), 1)

    def test_degraded_warnings_surface_in_snapshot(self):
        class _BrokenOptimize:
            def load_history(self):
                raise RuntimeError("bench broken")

        class _BrokenRouter(_FakeRouter):
            def get_runtime_health(self, window_days=3, now=None):
                raise RuntimeError("health broken")

        class _BrokenCatalog:
            def get_go_models(self):
                raise RuntimeError("catalog broken")

        def _warn_opencode(**_kw):
            dash._LAST_OPENCODE_WARNING = "OpenCode database unavailable or locked"
            return dash._empty_opencode_usage()

        with mock.patch.object(dash, "load_opencode_usage", side_effect=_warn_opencode), \
             mock.patch("sys.stderr"):
            snap = self._snapshot(
                optimize=_BrokenOptimize(),
                router_override=_BrokenRouter(today=_utc_today(), stats={}, history={}),
                catalog=_BrokenCatalog(),
            )
        warnings = snap["system"]["warnings"]
        self.assertIn("OpenCode database unavailable or locked", warnings)
        self.assertIn("Benchmark history unavailable", warnings)
        self.assertIn("Runtime health unavailable", warnings)
        self.assertIn("OpenCode Go catalog unavailable", warnings)

    def test_model_source_counts_and_ag_tokens(self):
        self.assertEqual(
            dash._model_source_counts({"req": 5, "ok": 3, "err": 1, "in_tok": 10, "out_tok": 2})["req"],
            5,
        )
        ag = dash._ag_model_counts({"ok": 2, "err": 0, "in_tok": 77, "out_tok": 11})
        self.assertEqual(ag["req"], 2)
        self.assertEqual(ag["in_tok"], 77)
        self.assertEqual(ag["out_tok"], 11)

    def test_ui_safe_css_color_aria_pressed_and_timers(self):
        html_path = REPO_ROOT / "antigravity/plugins/free-router-dashboard/ui/app.html"
        html = html_path.read_text(encoding="utf-8")
        self.assertIn("function safeCssColor(", html)
        self.assertNotIn('style="background:${esc(', html)
        self.assertIn("--src-ag:", html)
        self.assertIn("--src-oc:", html)
        light_block = html.split('[data-theme="light"]', 1)[1].split("}", 1)[0]
        self.assertIn("--src-ag:", light_block)
        self.assertIn("--src-oc:", light_block)
        self.assertIn('aria-pressed="${focused ? "true" : "false"}"', html)
        self.assertIn("if (pollTimerId !== null) clearInterval(pollTimerId);", html)
        self.assertIn("if (tickTimerId !== null) clearInterval(tickTimerId);", html)
        self.assertIn("lastSyncError", html)
        self.assertIn("sync-stale-badge", html)
        self.assertIn("pendingBlurFlushTimer = setTimeout(", html)
        m = re.search(r"(function safeCssColor\([^\n]*\n[\s\S]*?\n\})", html)
        self.assertIsNotNone(m)
        assert m is not None
        js = (
            m.group(1)
            + "\nconsole.log(JSON.stringify(["
            + "safeCssColor('#fff'),"
            + "safeCssColor('#38bdf8'),"
            + "safeCssColor('rgba(1, 2, 3, 0.5)'),"
            + "safeCssColor('var(--src-ag)'),"
            + "safeCssColor('red; background:url(x)', '#fallback'),"
            + "safeCssColor('javascript:alert(1)', '#fallback'),"
            + "safeCssColor('url(evil)', '#fallback')"
            + "]));"
        )
        out = subprocess.check_output(["node", "-e", js], text=True).strip()
        self.assertEqual(
            json.loads(out),
            ["#fff", "#38bdf8", "rgba(1, 2, 3, 0.5)", "var(--src-ag)", "#fallback", "#fallback", "#fallback"],
        )

    def test_provider_meta_free_vs_paid_and_chip_tooltips(self) -> None:
        meta = dash.PROVIDER_META
        for paid_prov in ("cerebras", "sambanova", "ollama-cloud", "ovhcloud", "huggingface"):
            self.assertIn(paid_prov, meta)
            self.assertEqual(meta[paid_prov]["tier"], "paid", paid_prov)
        for free_prov in ("amd-radeon", "cloudflare", "cohere", "llm7", "mistral", "modelscope"):
            self.assertIn(free_prov, meta)
            self.assertEqual(meta[free_prov]["tier"], "free", free_prov)
        self.assertEqual(meta["openrouter_paid"]["tier"], "paid_cap")
        self.assertNotIn("github-models", meta)
        self.assertIn("github-models", dash.RETIRED_PROVIDERS)
        for pid, entry in meta.items():
            self.assertTrue(str(entry.get("note") or "").strip(), f"missing tooltip note for {pid}")

        html = (REPO_ROOT / "antigravity/plugins/free-router-dashboard/ui/app.html").read_text(encoding="utf-8")
        self.assertIn("function showChipTooltip(", html)
        self.assertIn(".unconf-chip[data-tip]", html)
        self.assertIn("data-tip-title=", html)

    def test_systemd_timers_failed_service_and_locale_c(self) -> None:
        list_out = (
            "Wed 2026-12-23 11:40:24 CET 3h 18min Wed 2026-12-23 05:33:03 CET 2h 48min ago "
            "free-router-sync.timer free-router-sync.service\n"
            "Wed 2026-12-23 12:00:00 CET 4h Wed 2026-12-23 06:00:00 CET 2h ago "
            "ai-config-devtools-update.timer ai-config-devtools-update.service\n"
        )
        show_out = (
            "Id=free-router-sync.service\n"
            "Result=exit-code\n"
            "ExecMainStatus=1\n"
            "ActiveState=failed\n"
            "SubState=failed\n\n"
            "Id=ai-config-devtools-update.service\n"
            "Result=success\n"
            "ExecMainStatus=0\n"
            "ActiveState=inactive\n"
            "SubState=dead\n"
        )
        dash._TIMERS_CACHE = None
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append((cmd, kwargs))
            if "list-timers" in cmd:
                return mock.Mock(returncode=0, stdout=list_out, stderr="")
            return mock.Mock(returncode=0, stdout=show_out, stderr="")

        try:
            with mock.patch.object(dash.subprocess, "run", side_effect=fake_run):
                warns: list[str] = []
                timers = dash._systemd_timers(warns)
                self.assertEqual(len(timers), 2)
                self.assertTrue(timers[0]["failed"])
                self.assertEqual(timers[0]["exit_status"], 1)
                self.assertEqual(timers[0]["service_result"], "exit-code")
                self.assertFalse(timers[1]["failed"])
                self.assertEqual(timers[1]["label"], "Mise à jour outils dev")
                self.assertTrue(any("free-router-sync.service" in w and "failed" in w for w in warns))
                for _, kw in calls:
                    self.assertEqual(kw.get("env", {}).get("LC_ALL"), "C")
                # Cached call preserves failure warning without re-running systemctl
                warns2: list[str] = []
                dash._systemd_timers(warns2)
                self.assertEqual(len(calls), 2)
                self.assertTrue(any("free-router-sync.service" in w for w in warns2))
        finally:
            dash._TIMERS_CACHE = None

    def test_systemd_timers_errors_and_malformed_lines(self) -> None:
        for exc in (FileNotFoundError("systemctl missing"), subprocess.TimeoutExpired(["systemctl"], 2.0)):
            dash._TIMERS_CACHE = None
            with mock.patch.object(dash.subprocess, "run", side_effect=exc):
                warns: list[str] = []
                self.assertEqual(dash._systemd_timers(warns), [])
                self.assertTrue(warns)

        dash._TIMERS_CACHE = None
        malformed = mock.Mock(returncode=0, stdout="garbage free-router no-unit-suffix\n\n", stderr="")
        try:
            with mock.patch.object(dash.subprocess, "run", return_value=malformed):
                warns = []
                self.assertEqual(dash._systemd_timers(warns), [])
                self.assertEqual(warns, [])
        finally:
            dash._TIMERS_CACHE = None

    def test_ai_config_health_warnings_and_corrupt_state(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            (state_dir / "devtools-state.json").write_text(
                json.dumps(
                    {
                        "failed": ["ripgrep"],
                        "alerts": [{"severity": "critical", "acked": False}],
                    }
                ),
                encoding="utf-8",
            )
            now = 1_767_000_000.0
            recent_iso = dt.datetime.fromtimestamp(now - 600, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
            old_iso = dt.datetime.fromtimestamp(now - 200_000, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
            (state_dir / "failures.log").write_text(
                f"{old_iso} old failure\n{recent_iso} recent failure\n",
                encoding="utf-8",
            )
            with mock.patch.object(dash, "_AI_CONFIG_STATE_DIR", state_dir):
                warns = dash._ai_config_health_warnings(now)
            self.assertTrue(any("ripgrep" in w for w in warns))
            self.assertTrue(any("critical alert" in w for w in warns))
            self.assertTrue(any("1 recent failure" in w for w in warns))

            # Corrupt JSON / missing files fail open
            (state_dir / "devtools-state.json").write_text("{broken json", encoding="utf-8")
            (state_dir / "failures.log").unlink()
            with mock.patch.object(dash, "_AI_CONFIG_STATE_DIR", state_dir):
                self.assertEqual(dash._ai_config_health_warnings(now), [])
            self.assertEqual(dash._read_json_safe(state_dir / "devtools-state.json"), {})

    def test_ai_config_health_warnings_xdg_and_update_devtools_schema(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            xdg_root = Path(td)
            state_dir = xdg_root / "ai-config"
            state_dir.mkdir(parents=True, exist_ok=True)
            (state_dir / "devtools-state.json").write_text(
                json.dumps(
                    {
                        "tools": {
                            "ast-grep": {"status": "blocked_smoke_failed"},
                            "rtk": {"status": "blocked_checksum"},
                            "fd": {"status": "ok", "ok": False},
                            "rg": {"status": "ok", "ok": True},
                        },
                        "alerts": [
                            {"severity": "high", "acked": False},
                            {"severity": "medium", "acked": False},
                            {"severity": "info", "acked": False},
                            {"severity": "high", "acked": True},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            now = 1_767_000_000.0
            with (
                mock.patch.object(dash, "_AI_CONFIG_STATE_DIR", None),
                mock.patch.dict(os.environ, {"XDG_STATE_HOME": str(xdg_root)}, clear=False),
            ):
                warns = dash._ai_config_health_warnings(now)
            failed_warn = next((w for w in warns if "devtools failed" in w), "")
            self.assertIn("ast-grep", failed_warn)
            self.assertIn("rtk", failed_warn)
            self.assertIn("fd", failed_warn)
            self.assertNotIn("rg", failed_warn)
            self.assertTrue(any("1 unacknowledged high/critical alert(s)" in w for w in warns), warns)

    def test_ai_config_health_warnings_xdg_state_home_and_devtools_schema(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            xdg_home = Path(td) / "xdg-state"
            state_dir = xdg_home / "ai-config"
            state_dir.mkdir(parents=True)
            (state_dir / "devtools-state.json").write_text(
                json.dumps(
                    {
                        "tools": {
                            "ripgrep": {"status": "ok", "ok": True},
                            "mold": {"status": "blocked_smoke_failed", "ok": False},
                            "fd": {"status": "blocked_other", "ok": False},
                            "bat": {"status": "ok", "ok": False},
                            "delta": {"status": "ok", "ok": True},
                        },
                        "alerts": [
                            {"tool": "mold", "severity": "high", "acked": False},
                            {"tool": "fd", "severity": "medium", "acked": False},
                            {"tool": "bat", "severity": "info", "acked": False},
                            {"tool": "ripgrep", "severity": "critical", "acked": True},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.object(dash, "_AI_CONFIG_STATE_DIR", None), \
                 mock.patch.dict(os.environ, {"XDG_STATE_HOME": str(xdg_home)}):
                warns = dash._ai_config_health_warnings(time.time())
            joined = " ".join(warns)
            for name in ("mold", "fd", "bat"):
                self.assertIn(name, joined)
            self.assertNotIn("delta", joined)
            self.assertIn("ai-config: 1 unacknowledged high/critical alert(s)", joined)

    def test_snapshot_cache_ttl_expiry(self) -> None:
        dash._invalidate_snapshot_cache()
        calls = []

        def fake_build(*, refresh_quota: bool = False):
            calls.append(refresh_quota)
            return {"snapshot_ts": len(calls)}

        try:
            with mock.patch.object(dash, "build_dashboard_snapshot", side_effect=fake_build), \
                 mock.patch.object(dash.time, "monotonic", side_effect=[10.0, 10.0, 11.0, 15.0, 15.0]):
                s1 = dash._get_cached_app_snapshot()
                s2 = dash._get_cached_app_snapshot()
                s3 = dash._get_cached_app_snapshot()
                self.assertEqual(s1["snapshot_ts"], 1)
                self.assertEqual(s2["snapshot_ts"], 1)
                self.assertEqual(s3["snapshot_ts"], 2)
                self.assertEqual(len(calls), 2)
        finally:
            dash._invalidate_snapshot_cache()

    def test_ui_csp_failed_timer_and_lifecycle_cleanup(self) -> None:
        html_path = REPO_ROOT / "antigravity/plugins/free-router-dashboard/ui/app.html"
        html = html_path.read_text(encoding="utf-8")
        self.assertIn('http-equiv="Content-Security-Policy"', html)
        self.assertIn("default-src 'none'", html)
        self.assertIn("is-failed", html)
        self.assertIn("timer-err-badge", html)
        self.assertIn('window.addEventListener("pagehide", stopTimers);', html)
        self.assertIn('window.addEventListener("beforeunload", stopTimers);', html)
        self.assertIn("if (document.hidden)", html)

    def test_validate_env_file_path_rejects_symlinks(self):
        real_db = self.tmp / "real.db"
        real_db.write_text("", encoding="utf-8")
        link_db = self.tmp / "link.db"
        link_db.symlink_to(real_db)
        self.assertEqual(
            dash._validate_env_file_path(str(real_db), env_name="OPENCODE_DB_PATH", allowed_suffixes=(".db",)),
            real_db.resolve(),
        )
        with self.assertRaises(ValueError):
            dash._validate_env_file_path(str(link_db), env_name="OPENCODE_DB_PATH", allowed_suffixes=(".db",))

    def test_pricing_module_cache_and_app_get_snapshot_ttl(self):
        orig_pricing_cache = dash._PRICING_MODULE_CACHE
        orig_snapshot_cache = dash._SNAPSHOT_CACHE
        try:
            # Pricing module: second load must be served from cache (no is_file).
            dash._PRICING_MODULE_CACHE = dash._PRICING_MODULE_UNLOADED
            first_pricing = dash._load_pricing_module()

            def _raise_on_is_file(*_args, **_kwargs):
                raise AssertionError("Path.is_file called despite pricing cache hit")

            with mock.patch.object(Path, "is_file", side_effect=_raise_on_is_file):
                second_pricing = dash._load_pricing_module()
            self.assertIs(first_pricing, second_pricing)

            # App snapshot TTL cache + deep-copy isolation + invalidation.
            dash._SNAPSHOT_CACHE = None
            build_calls: list[bool] = []

            def _fake_build(*_args, refresh_quota=False, **_kwargs):
                build_calls.append(bool(refresh_quota))
                n = len(build_calls)
                return {
                    "snapshot_ts": float(n),
                    "summary": {"requests_today": n},
                    "providers": [],
                }

            with mock.patch.object(dash, "build_dashboard_snapshot", side_effect=_fake_build):
                result1 = dash.handle_tool_call("app_get_snapshot", {"refresh": False})
                snap1 = result1["structuredContent"]
                self.assertEqual(len(build_calls), 1)
                self.assertEqual(build_calls, [False])
                self.assertEqual(snap1["summary"]["requests_today"], 1)

                # Read-only cache hits share the cached dict without redundant deepcopy.
                result2 = dash.handle_tool_call("app_get_snapshot", {"refresh": False})
                snap2 = result2["structuredContent"]
                self.assertEqual(len(build_calls), 1)  # cache hit, no rebuild
                self.assertIs(snap2, snap1)
                self.assertEqual(snap2["summary"]["requests_today"], 1)

                result3 = dash.handle_tool_call("app_get_snapshot", {"refresh": False})
                snap3 = result3["structuredContent"]
                self.assertEqual(len(build_calls), 1)
                self.assertIs(snap3, snap1)
                self.assertEqual(snap3["summary"]["requests_today"], 1)

                # refresh=True invalidates then rebuilds with refresh_quota=True.
                result4 = dash.handle_tool_call("app_get_snapshot", {"refresh": True})
                snap4 = result4["structuredContent"]
                self.assertEqual(build_calls, [False, True])
                self.assertEqual(snap4["summary"]["requests_today"], 2)
                self.assertIsNone(dash._SNAPSHOT_CACHE)

                # Next refresh=False repopulates the cache.
                result5 = dash.handle_tool_call("app_get_snapshot", {"refresh": False})
                self.assertEqual(build_calls, [False, True, False])
                self.assertEqual(result5["structuredContent"]["summary"]["requests_today"], 3)
                self.assertIsNotNone(dash._SNAPSHOT_CACHE)

                # app_refresh_quotas invalidates before rebuilding.
                result6 = dash.handle_tool_call("app_refresh_quotas", {})
                self.assertEqual(build_calls, [False, True, False, True])
                self.assertEqual(result6["structuredContent"]["summary"]["requests_today"], 4)
                self.assertIsNone(dash._SNAPSHOT_CACHE)
        finally:
            dash._PRICING_MODULE_CACHE = orig_pricing_cache
            dash._SNAPSHOT_CACHE = orig_snapshot_cache

    def test_ui_snapshot_signature_skips_unchanged_background_render(self):
        html_path = REPO_ROOT / "antigravity/plugins/free-router-dashboard/ui/app.html"
        html = html_path.read_text(encoding="utf-8")
        self.assertIn("function snapshotDataSignature(", html)
        self.assertIn('id="sync-ago-ts"', html)
        match = re.search(r"function snapshotDataSignature\(.*?^\}", html, re.S | re.M)
        self.assertIsNotNone(match)
        assert match is not None
        func = match.group(0)
        js = (
            func
            + "\nconst a = {snapshot_ts: 1, generated_at: 'x', collected_at: 10, summary: {requests_today: 5}, today: '2026-12-27'};\n"
            + "const b = {snapshot_ts: 2, generated_at: 'y', collected_at: 20, summary: {requests_today: 5}, today: '2026-12-27'};\n"
            + "const c = {snapshot_ts: 2, generated_at: 'y', collected_at: 20, summary: {requests_today: 6}, today: '2026-12-27'};\n"
            + "console.log(JSON.stringify([snapshotDataSignature(a) === snapshotDataSignature(b), snapshotDataSignature(a) === snapshotDataSignature(c)]));"
        )
        proc = subprocess.run(["node", "-e", js], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertEqual(json.loads(proc.stdout.strip()), [True, False])

    def test_opencode_ok_sum_s_excludes_error_latency(self):
        dash = _load_dashboard()
        usage = dash._empty_opencode_usage()
        dash._accumulate_opencode_event(
            usage,
            {
                "ts": 1_700_000_000.0,
                "day": "2026-12-28",
                "utc_day": "2026-12-28",
                "provider": "infron",
                "label": "infron/m-test",
                "ok": 1,
                "err": 0,
                "in_tok": 10,
                "out_tok": 5,
                "latency_s": 2.0,
            },
        )
        dash._accumulate_opencode_event(
            usage,
            {
                "ts": 1_700_000_010.0,
                "day": "2026-12-28",
                "utc_day": "2026-12-28",
                "provider": "infron",
                "label": "infron/m-test",
                "ok": 0,
                "err": 1,
                "in_tok": 0,
                "out_tok": 0,
                "latency_s": 30.0,
                "error_reason": "timeout",
            },
        )
        health = dash.opencode_recent_model_health(
            usage["model_history"], now=1_700_000_020.0, window_days=3
        )
        self.assertEqual(health["infron/m-test"]["ok"], 1)
        self.assertEqual(health["infron/m-test"]["err"], 1)
        self.assertEqual(health["infron/m-test"]["avg_s"], 2.0)

    def test_opencode_cache_key_tracks_inode_and_shm(self):
        dash = _load_dashboard()
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "opencode.db"
            shm = Path(str(db) + "-shm")
            db.write_bytes(b"a" * 16)
            k1 = dash._opencode_cache_key(db)
            shm.write_bytes(b"s" * 8)
            k2 = dash._opencode_cache_key(db)
            self.assertNotEqual(k1, k2)
            # Replacing db with identical size+mtime must change inode signature
            st = db.stat()
            db2 = Path(tmp) / "opencode.db.new"
            db2.write_bytes(b"b" * 16)
            os.utime(db2, ns=(st.st_atime_ns, st.st_mtime_ns))
            db2.replace(db)
            k3 = dash._opencode_cache_key(db)
            self.assertNotEqual(k2, k3)

    def test_opencode_message_sql_pushes_type_filter(self):
        dash = _load_dashboard()
        conn = sqlite3.connect(":memory:")
        self.addCleanup(conn.close)
        conn.execute("CREATE TABLE message (id TEXT, type TEXT, time_created INTEGER, data TEXT)")
        now_ms = int(time.time() * 1000)
        conn.execute(
            "INSERT INTO message VALUES (?, ?, ?, ?)",
            ("m1", "user", now_ms, json.dumps({"role": "user"})),
        )
        conn.execute(
            "INSERT INTO message VALUES (?, ?, ?, ?)",
            ("m2", "assistant", now_ms, json.dumps({"role": "assistant", "providerID": "infron", "modelID": "x"})),
        )
        rows = dash._iter_opencode_usage_rows(conn, since_ts=time.time() - 3600)
        self.assertEqual([r[0] for r in rows], ["m2"])

    def test_snapshot_single_flight_coalesces_concurrent_misses(self):
        import threading

        dash = _load_dashboard()
        orig_cache = dash._SNAPSHOT_CACHE
        orig_inflight = dash._SNAPSHOT_IN_FLIGHT
        dash._SNAPSHOT_CACHE = None
        dash._SNAPSHOT_IN_FLIGHT = None
        calls = 0
        lock = threading.Lock()
        gate = threading.Event()

        def _slow_build(*_args, refresh_quota=False, **_kwargs):
            nonlocal calls
            with lock:
                calls += 1
            gate.wait(timeout=1.0)
            return {"summary": {"requests_today": 7}}

        results: list[dict] = []
        try:
            with mock.patch.object(dash, "build_dashboard_snapshot", side_effect=_slow_build):
                threads = [
                    threading.Thread(target=lambda: results.append(dash._get_cached_app_snapshot()))
                    for _ in range(4)
                ]
                for t in threads:
                    t.start()
                time.sleep(0.05)
                gate.set()
                for t in threads:
                    t.join(timeout=2.0)
            self.assertEqual(calls, 1)
            self.assertEqual(len(results), 4)
            self.assertTrue(all(r is results[0] for r in results))
        finally:
            dash._SNAPSHOT_CACHE = orig_cache
            dash._SNAPSHOT_IN_FLIGHT = orig_inflight

    def test_systemd_timers_warns_on_failed_onboard_path_unit(self):
        dash = _load_dashboard()
        dash._TIMERS_CACHE = None
        p1 = subprocess.CompletedProcess(
            args=["systemctl"],
            returncode=0,
            stdout="Fri 2026-12-28 12:00:00 CET 10min left Thu 2026-12-28 11:00:00 CET 50min ago free-router-onboard.timer free-router-onboard.service\n",
            stderr="",
        )
        p2 = subprocess.CompletedProcess(
            args=["systemctl"],
            returncode=0,
            stdout=(
                "Id=free-router-onboard.service\nResult=success\nExecMainStatus=0\nActiveState=inactive\nSubState=dead\n\n"
                "Id=free-router-onboard.path\nResult=resources\nActiveState=failed\nSubState=failed\n"
            ),
            stderr="",
        )
        warnings: list[str] = []
        with mock.patch.object(dash.subprocess, "run", side_effect=[p1, p2]) as run_mock:
            timers = dash._systemd_timers(warnings=warnings)
        self.assertEqual(run_mock.call_count, 2)
        self.assertEqual(len(timers), 1)
        self.assertTrue(any("free-router-onboard.path" in w and "failed" in w for w in warnings), warnings)


if __name__ == "__main__":
    unittest.main()
