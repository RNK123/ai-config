#!/usr/bin/env python3
"""Regression tests for free-router performance, promotion gates, keep-alive pooling,
bench early-abort, and headless opencode MCP isolation."""

from __future__ import annotations

import http.server
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "free-router" / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import bench  # noqa: E402
import optimize  # noqa: E402
import router  # noqa: E402
import server  # noqa: E402
import symbiosis  # noqa: E402


class TestAutoPromotionAndDemotion(unittest.TestCase):
    def test_heal_cordis_defaults_rejects_low_bench_high_latency_flint_and_blocks_groq(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cordis_path = Path(td) / "cordis.patch.yml"
            cordis_data = [
                {
                    "id": "agent-default-model",
                    "config": {"provider": "openrouter", "model": "recursive/flint-v1.1:free"},
                },
                {
                    "id": "subagent-model-selection-settings",
                    "config": {
                        "defaultModel": {"provider": "openrouter", "model": "recursive/flint-v1.1:free"},
                        "allowedModels": [
                            {"provider": "openrouter", "model": "recursive/flint-v1.1:free"},
                            {"provider": "groq", "model": "llama-3.3-70b-versatile"},
                            {"provider": "vercel", "model": "fast-healthy-model"},
                        ],
                    },
                },
            ]
            import yaml

            cordis_path.write_text(yaml.safe_dump(cordis_data, sort_keys=False), encoding="utf-8")

            meta = {
                "openrouter/recursive/flint-v1.1:free": {"provider": "openrouter", "paid": False, "status": "ok"},
                "groq/llama-3.3-70b-versatile": {"provider": "groq", "paid": False, "status": "ok"},
                "vercel/fast-healthy-model": {"provider": "vercel", "paid": False, "status": "ok"},
            }
            profiles = {
                "openrouter/recursive/flint-v1.1:free": {
                    "overall": 0.20,
                    "avg_latency_s": 94.6,
                    "runtime_ok": 4,
                    "runtime_err": 12,
                    "wasted_time_ratio": 0.72,
                    "consecutive_failures": 0,
                    "status": "ok",
                },
                "groq/llama-3.3-70b-versatile": {
                    "overall": 0.99,
                    "avg_latency_s": 2.0,
                    "runtime_ok": 100,
                    "runtime_err": 2,
                    "wasted_time_ratio": 0.01,
                    "consecutive_failures": 0,
                    "status": "ok",
                },
                "vercel/fast-healthy-model": {
                    "overall": 0.85,
                    "avg_latency_s": 12.0,
                    "runtime_ok": 42,
                    "runtime_err": 5,
                    "wasted_time_ratio": 0.08,
                    "consecutive_failures": 0,
                    "status": "ok",
                },
            }

            changes = symbiosis.heal_cordis_defaults(cordis_path, meta, profiles, dry_run=False)
            self.assertEqual(len(changes), 2)
            updated = yaml.safe_load(cordis_path.read_text(encoding="utf-8"))
            self.assertEqual(updated[0]["config"]["provider"], "vercel")
            self.assertEqual(updated[0]["config"]["model"], "fast-healthy-model")
            self.assertEqual(updated[1]["config"]["defaultModel"]["provider"], "vercel")
            self.assertEqual(updated[1]["config"]["defaultModel"]["model"], "fast-healthy-model")

    def test_rank_candidates_demotes_high_wasted_time_ratio_model(self) -> None:
        labels = ["opencode-go/beam-contributor", "vercel/healthy-model"]
        profiles = {
            "opencode-go/beam-contributor": {
                "overall": 0.95,
                "avg_latency_s": 16.0,
                "consecutive_failures": 0,
                "latest_ok": True,
                "runtime_degraded": False,
                "wasted_time_ratio": 0.55,
                "runtime_ok": 50,
                "runtime_err": 47,
            },
            "vercel/healthy-model": {
                "overall": 0.88,
                "avg_latency_s": 12.0,
                "consecutive_failures": 0,
                "latest_ok": True,
                "runtime_degraded": False,
                "wasted_time_ratio": 0.05,
                "runtime_ok": 42,
                "runtime_err": 3,
            },
        }
        ranked = optimize._rank_candidates(labels, profiles, lambda p: float(p.get("overall", 0.0)))
        self.assertEqual(ranked[0], "vercel/healthy-model")

    def test_chronic_wasted_time_triggers_chronic_cooldown_in_router(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "router-state.json"
            init_state = {
                "cooldowns": {},
                "stats": {
                    "nvidia/dead-model": {
                        "ok": 0,
                        "err": 3,
                        "sum_s": 0.0,
                        "err_s": 320.0,
                        "avg_s": 0.0,
                        "last_ok": 0.0,
                    }
                },
            }
            state_path.write_text(json.dumps(init_state), encoding="utf-8")
            router.record_failure("nvidia/dead-model", "Timeout", kind="timeout", state_path=state_path)
            saved = json.loads(state_path.read_text(encoding="utf-8"))
            cd = saved["model_cooldowns"]["nvidia/dead-model"]
            last_err = saved["stats"]["nvidia/dead-model"]["last_err"]
            self.assertGreaterEqual(cd["until"] - last_err, router.COOLDOWN_CHRONIC_MIN_S - 1.0)


class _KeepAliveHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    connections_seen: set[int] = set()
    drop_next_keepalive = False

    def log_message(self, format: str, *args) -> None:
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length:
            self.rfile.read(length)
        if type(self).drop_next_keepalive:
            type(self).drop_next_keepalive = False
            self.close_connection = True
            self.connection.close()
            return
        type(self).connections_seen.add(id(self.connection))
        body = json.dumps({"ok": True}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        self.wfile.write(body)


class _DaemonHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class TestHTTPConnectionPool(unittest.TestCase):
    def test_keepalive_connection_reuse_and_stale_socket_retry(self) -> None:
        _KeepAliveHandler.connections_seen = set()
        _KeepAliveHandler.drop_next_keepalive = False
        srv = _DaemonHTTPServer(("127.0.0.1", 0), _KeepAliveHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{port}/v1/chat/completions"
            req1 = urllib.request.Request(url, data=b"{}", headers={"Content-Type": "application/json"}, method="POST")
            with server._pooled_urlopen(req1, timeout=5.0) as resp1:
                self.assertEqual(resp1.status, 200)
                self.assertEqual(json.loads(resp1.read().decode("utf-8")), {"ok": True})

            req2 = urllib.request.Request(url, data=b"{}", headers={"Content-Type": "application/json"}, method="POST")
            with server._pooled_urlopen(req2, timeout=5.0) as resp2:
                self.assertEqual(resp2.status, 200)
                self.assertEqual(json.loads(resp2.read().decode("utf-8")), {"ok": True})

            self.assertEqual(len(_KeepAliveHandler.connections_seen), 1)

            _KeepAliveHandler.drop_next_keepalive = True
            req3 = urllib.request.Request(url, data=b"{}", headers={"Content-Type": "application/json"}, method="POST")
            with server._pooled_urlopen(req3, timeout=5.0) as resp3:
                self.assertEqual(resp3.status, 200)
                self.assertEqual(json.loads(resp3.read().decode("utf-8")), {"ok": True})
        finally:
            # Drain idle pooled sockets before shutting down server
            with server._HTTP_POOL._lock:
                for conns in server._HTTP_POOL._idle.values():
                    for conn, _ in conns:
                        try:
                            conn.close()
                        except Exception:
                            pass
                server._HTTP_POOL._idle.clear()
            srv.shutdown()
            srv.server_close()


class TestBenchEarlyAbortAndOpencodeMCP(unittest.TestCase):
    def test_bench_model_early_aborts_on_dead_model_and_stop_event(self) -> None:
        calls = []

        class FakeClient:
            name = "openrouter"

            def call(self, model_id, prompt, max_tokens=2048, tools=None):
                calls.append(model_id)
                return {"ok": False, "latency_s": 35.0, "err": "timeout", "msg": {}, "usage": None}

        res = bench.bench_model(FakeClient(), "recursive/flint-v1.1:free", quick=False, include_real_tasks=True)
        self.assertEqual(len(calls), 2)
        self.assertEqual(res["tasks"]["json_analyze"]["err"], "early_abort_dead_model")
        self.assertEqual(res["tasks"]["tools"]["err"], "early_abort_dead_model")
        self.assertEqual(res["tasks"]["real_diff_review"]["err"], "early_abort_dead_model")
        self.assertEqual(res["tasks"]["real_policy_fix"]["err"], "early_abort_dead_model")

        pc = bench.ProviderClient("testprov", "https://example.invalid/v1", "key")
        self.assertEqual(pc.timeout, 35)

    def test_headless_opencode_env_strips_mcp_into_iso_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_home = Path(td) / "home"
            oc_cfg_dir = fake_home / ".config" / "opencode"
            oc_cfg_dir.mkdir(parents=True, exist_ok=True)
            (oc_cfg_dir / "opencode.json").write_text(
                json.dumps({"model": "opencode-go/test", "mcp": {"codegraph": {"type": "local"}}}),
                encoding="utf-8",
            )
            iso_data = str(Path(td) / "data")
            iso_state = str(Path(td) / "state")
            iso_config = str(Path(td) / "config")
            os.makedirs(iso_config, exist_ok=True)

            with mock.patch.dict(os.environ, {"HOME": str(fake_home)}, clear=False):
                env = server._build_headless_opencode_env({}, iso_data, iso_state, iso_config=iso_config)

            self.assertEqual(env.get("OPENCODE_CONFIG_DIR"), iso_config)
            written = json.loads((Path(iso_config) / "opencode.json").read_text(encoding="utf-8"))
            self.assertEqual(written.get("mcp"), {})
            self.assertEqual(written.get("model"), "opencode-go/test")


if __name__ == "__main__":
    unittest.main()
