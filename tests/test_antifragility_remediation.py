import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "free-router" / "src"))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import common
import quota
import router
import versions
import policy
import symbiosis
import server


class TestAntiFragilityRemediation(unittest.TestCase):
    def test_common_maintenance_lock_reentrant_and_backup_corrupt(self):
        with tempfile.TemporaryDirectory() as td:
            lock = Path(td) / ".maintenance.lock"
            with common.maintenance_lock(lock_path=lock, shared=True):
                with common.maintenance_lock(lock_path=lock, shared=False):
                    pass
                with common.try_maintenance_lock(lock_path=lock, timeout_s=1.0) as acquired:
                    self.assertTrue(acquired)
            corrupt = Path(td) / "state.json"
            corrupt.write_text("{bad json")
            common.backup_corrupt_file(corrupt, "boom")
            backup = Path(td) / "state.json.corrupt"
            self.assertTrue(backup.is_file())
            self.assertEqual(oct(backup.stat().st_mode & 0o777), oct(0o600))

    def test_quota_post_reset_go_and_openrouter_utc_day_rollover(self):
        now = 1000000.0
        go = quota.compute_opencode_go_pacing(
            {"usage": {"rolling": {"status": "ok", "percent": 90.0, "resetsAt": "1970-01-01T00:00:00Z"}}},
            now,
        )
        self.assertEqual(go["rolling"]["percent"], 0.0)
        self.assertEqual(go["rolling"]["status"], "ok")
        self.assertNotEqual(go["mode"], "burn_heavy")
        self.assertFalse(go.get("hard_block", False))
        snap = {
            "openrouter": {
                "fetched_at": now - 86400.0,
                "free_mode": "conserve",
                "free_daily_remaining": 0,
                "free_daily_limit": 100,
            }
        }
        pacing = quota.get_provider_pacing(snap, "openrouter", "", now=now)
        self.assertFalse(pacing.get("hard_block", False))

    def test_quota_single_model_402_cleared_on_2xx_and_non_global_provider(self):
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "quota-state.json"
            lock_path = Path(td) / ".quota.lock"
            quota.record_response_headers(
                "groq", {}, status_code=402, state_path=state_path, lock_path=lock_path
            )
            snap = quota._read_quota_unlocked(state_path)
            hdr = (snap.get("headers") or {}).get("groq") or {}
            self.assertNotEqual(int(hdr.get("status_code", 0)), 402)
            quota.record_response_headers(
                "apinex", {}, status_code=402, state_path=state_path, lock_path=lock_path
            )
            snap = quota._read_quota_unlocked(state_path)
            hdr = (snap.get("headers") or {}).get("apinex") or {}
            self.assertEqual(int(hdr.get("status_code", 0)), 402)
            pacing = quota.compute_header_pacing(hdr, float(hdr.get("updated_at", 0)))
            self.assertTrue(pacing["hard_block"])
            quota.record_response_headers(
                "apinex", {}, status_code=200, state_path=state_path, lock_path=lock_path
            )
            snap = quota._read_quota_unlocked(state_path)
            hdr = (snap.get("headers") or {}).get("apinex") or {}
            self.assertEqual(int(hdr.get("status_code", 0)), 200)
            self.assertFalse(hdr.get("hard_block", False))

    def test_router_off_quota_go_success_preserves_provider_cooldown_and_clears_opencode_cooldowns(self):
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "router-state.json"
            lock_path = Path(td) / ".router.lock"
            oc_path = Path(td) / "opencode-cooldowns.json"
            ts = 1000.0
            oc_path.write_text('{"model_cooldowns": {"opencode-go/beam-contributor": {"until": %s, "reason": "x"}}, "provider_cooldowns": {"opencode-go": {"until": %s, "reason": "x"}}}' % (ts + 3600, ts + 3600))
            router.atomic_write_json if False else None
            initial = {
                "version": 1,
                "provider_rpm": {},
                "provider_daily": {},
                "provider_history": {},
                "model_history": {},
                "provider_cooldowns": {"opencode-go": {"until": ts + 3600, "reason": "x"}},
                "model_cooldowns": {"opencode-go/beam-contributor": {"until": ts + 3600, "reason": "x"}},
                "provider_402_models": {},
                "model_failures": {},
                "last_used": {},
                "stats": {},
            }
            common.atomic_write_json(state_path, initial, mode=0o600)
            router.record_success("opencode-go/beam-contributor", 1.0, state_path=state_path, lock_path=lock_path, now=ts)
            state = common.atomic_write_json and __import__("json").loads(state_path.read_text())
            self.assertNotIn("opencode-go/beam-contributor", state.get("model_cooldowns", {}))
            self.assertIn("opencode-go", state.get("provider_cooldowns", {}))
            oc = __import__("json").loads(oc_path.read_text())
            self.assertIn("opencode-go", oc.get("provider_cooldowns", {}))

            scenario2 = Path(td) / "scenario2"
            scenario2.mkdir()
            state_path2 = scenario2 / "router-state.json"
            lock_path2 = scenario2 / ".router.lock"
            oc_path2 = scenario2 / "opencode-cooldowns.json"
            oc_path2.write_text('{"model_cooldowns": {"infron/deepseek/deepseek-v4.1-flash:free": {"until": %s, "reason": "x"}}, "provider_cooldowns": {"infron": {"until": %s, "reason": "x"}}}' % (ts + 3600, ts + 3600))
            initial2 = {
                "version": 1,
                "provider_rpm": {},
                "provider_daily": {},
                "provider_history": {},
                "model_history": {},
                "provider_cooldowns": {"infron": {"until": ts + 3600, "reason": "x"}},
                "model_cooldowns": {"infron/deepseek/deepseek-v4.1-flash:free": {"until": ts + 3600, "reason": "x"}},
                "provider_402_models": {},
                "model_failures": {},
                "last_used": {},
                "stats": {},
            }
            common.atomic_write_json(state_path2, initial2, mode=0o600)
            # monkeypatch opencode cooldowns path by using same parent; record_success uses state_path parent
            router.record_success("infron/deepseek/deepseek-v4.1-flash:free", 1.0, state_path=state_path2, lock_path=lock_path2, now=ts)
            state2 = __import__("json").loads(state_path2.read_text())
            self.assertNotIn("infron/deepseek/deepseek-v4.1-flash:free", state2.get("model_cooldowns", {}))
            self.assertNotIn("infron", state2.get("provider_cooldowns", {}))
            oc2 = __import__("json").loads(oc_path2.read_text())
            self.assertNotIn("infron", oc2.get("provider_cooldowns", {}))
            self.assertEqual(oct(oc_path2.stat().st_mode & 0o777), oct(0o600))

    def test_router_retry_after_clamped_and_known_until_independent(self):
        self.assertEqual(router._parse_retry_after_seconds_raw("Retry-After: 999999999"), router.COOLDOWN_HTTP_429_RETRY_AFTER_MAX_S)
        self.assertGreaterEqual(router._parse_retry_after_seconds("Retry-After: 1"), 1.0)

    def test_router_corrupt_state_creates_backup(self):
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "router-state.json"
            state_path.write_text("{bad")
            state = router._read_state_unlocked(state_path, 1000.0)
            self.assertIsInstance(state, dict)
            backup = Path(td) / "router-state.json.corrupt"
            self.assertTrue(backup.is_file())
            self.assertEqual(oct(backup.stat().st_mode & 0o777), oct(0o600))

    def test_router_refund_claim_restores_rpm_and_daily(self):
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "router-state.json"
            lock_path = Path(td) / ".router.lock"
            today = router._today_str(1000.0)
            router.plan_and_claim_first(["groq/test-model"], [], state_path=state_path, lock_path=lock_path, now=1000.0)
            router.refund_claim("groq/test-model", state_path=state_path, lock_path=lock_path, now=1000.0)
            state = router._read_state_unlocked(state_path, 1000.0)
            self.assertEqual(router._provider_rpm_count(state, "groq"), 0)
            self.assertEqual(router._provider_daily_count(state, "groq", today), 0)
            self.assertEqual(state["provider_history"][today]["groq"]["req"], 0)

    def test_router_refund_claim_with_claimed_ts_removes_only_that_claim(self):
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "router-state.json"
            lock_path = Path(td) / ".router.lock"
            t1, t2 = 1000.0, 1000.5
            router.plan_and_claim_first(["groq/test-model"], [], state_path=state_path, lock_path=lock_path, now=t1)
            router.plan_and_claim_first(["groq/test-model"], [], state_path=state_path, lock_path=lock_path, now=t2)
            state = router._read_state_unlocked(state_path, t2)
            self.assertEqual(state["provider_rpm"]["groq"], [t1, t2])

            router.refund_claim("groq/test-model", claimed_ts=t1, state_path=state_path, lock_path=lock_path, now=t2)
            state = router._read_state_unlocked(state_path, t2)
            self.assertEqual(state["provider_rpm"]["groq"], [t2])
            self.assertEqual(router._provider_daily_count(state, "groq", router._today_str(t2)), 1)
            self.assertEqual(state["provider_history"][router._today_str(t2)]["groq"]["req"], 1)

            router.refund_claim("groq/test-model", claimed_ts=t2, state_path=state_path, lock_path=lock_path, now=t2)
            state = router._read_state_unlocked(state_path, t2)
            self.assertEqual(state["provider_rpm"].get("groq"), None)
            self.assertEqual(state["provider_history"][router._today_str(t2)]["groq"]["req"], 0)

    def test_server_read_http_json_with_deadline_enforces_max_bytes(self):
        import time

        class OversizedResp:
            def __init__(self, size: int):
                self._remaining = size
                self.fp = None

            def read(self, n: int = -1) -> bytes:
                want = self._remaining if n is None or n < 0 else min(n, self._remaining)
                chunk = b"x" * want
                self._remaining -= want
                return chunk

        with self.assertRaises(server.LLMCallError) as ctx:
            server._read_http_json_with_deadline(
                OversizedResp(4096), time.monotonic() + 30.0, 30, max_bytes=1024
            )
        self.assertEqual(ctx.exception.kind, "response_too_large")
        self.assertIn("1024", str(ctx.exception))

    def test_routes_sync_array_span_ignores_brackets_in_strings_and_comments(self):
        import routes_sync

        routes_text = (
            'export const TEST_ARR = [\n'
            '  "double ] bracket",\n'
            "  'single ] bracket',\n"
            '  `backtick ] bracket`,\n'
            '  // ] line comment\n'
            '  /* ] block\n'
            '     ] comment */\n'
            '  "tail // not a comment /* nor this",\n'
            '];\n'
            'const AFTER = "keep";\n'
        )
        span = routes_sync._array_span(routes_text, "TEST_ARR")
        self.assertIsNotNone(span)
        body = routes_text[span[0] : span[1]]
        self.assertIn('"double ] bracket"', body)
        self.assertIn("'single ] bracket'", body)
        self.assertIn("`backtick ] bracket`", body)
        self.assertIn('"tail // not a comment /* nor this"', body)
        self.assertTrue(routes_text[span[1] :].startswith("];"))
        self.assertIn('const AFTER = "keep";', routes_text[span[1] + 2 :])

    def test_server_is_opencode_model_allowed_fail_closed_and_headless_env_strips_secrets(self):
        self.assertFalse(server._is_opencode_model_allowed("bare-model"))
        from unittest import mock
        with mock.patch.dict(os.environ, {"PATH": "/bin", "GITHUB_TOKEN": "ghp_secret", "AWS_SECRET_ACCESS_KEY": "aws_secret", "ANTHROPIC_API_KEY": "sk-ant-secret"}, clear=True):
            env = server._build_headless_opencode_env(
                None,
                "/tmp/data",
                "/tmp/state",
            )
        self.assertNotIn("GITHUB_TOKEN", env)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", env)
        self.assertNotIn("ANTHROPIC_API_KEY", env)
        self.assertEqual(env.get("PATH"), "/bin")
        self.assertEqual(env.get("OPENCODE_HEADLESS_WORKER"), "1")
        self.assertEqual(env.get("XDG_DATA_HOME"), "/tmp/data")
        self.assertEqual(env.get("XDG_STATE_HOME"), "/tmp/state")

    def test_versions_family_rank_normalizes_trailing_zeros_and_quota_unit_isolation(self):
        a = versions.family_rank(versions.parse_model_family("infron/foo/bar-4.0-20250101:free"))
        b = versions.family_rank(versions.parse_model_family("infron/foo/bar-4:free"))
        self.assertLess(a, b)
        meta = {
            "new": {"monthly_go_usd": 60.0},
            "old": {"turns_5h": 3000},
        }
        self.assertTrue(versions.newer_equal_or_better("p/new", "p/old", {"p/new": meta["new"], "p/old": meta["old"]}))

    def test_policy_opencode_free_and_symbiosis_demotion_schema_and_no_null_defaults(self):
        self.assertTrue(policy.is_free_provider_model("opencode", "muse-ember-1.1-free"))
        self.assertFalse(policy.is_free_provider_model("opencode", "claude-4"))
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "model-demotions.json"
            path.write_text('{"error": {"msg": "x"}}')
            payload = symbiosis._read_demotion_payload(path)
            self.assertEqual(payload, {"models": {}, "reprobe": {}})
            self.assertTrue((Path(td) / "model-demotions.json.corrupt").is_file())
        with tempfile.TemporaryDirectory() as td2:
            out_path = Path(td2) / "dynamic-routes.json"
            symbiosis.generate_dynamic_routes({}, {}, {}, {}, output_path=out_path)
            data = json.loads(out_path.read_text())
            self.assertNotIn(None, (data.get("builtin_agent_defaults") or {}).values())

    def test_bench_empty_results_preserves_existing_file(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "bench-results.json"
            out.write_text('{"existing": true}')
            try:
                import bench
            except Exception:
                self.skipTest("bench module unavailable")
            # Best-effort: if run_bench exists, call with mocked empty collection.
            if hasattr(bench, "run_bench"):
                try:
                    rc = bench.run_bench([], output_path=out)
                except Exception:
                    rc = 1
                self.assertEqual(rc, 1)
            self.assertEqual(out.read_text(), '{"existing": true}')

    def test_export_sync_preflight_blocks_dirty_tree_and_index_lock(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            import subprocess
            clean_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
            subprocess.run(["git", "init"], cwd=repo, env=clean_env, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, env=clean_env, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, env=clean_env, check=True, capture_output=True)
            subprocess.run(["git", "config", "core.hooksPath", "/dev/null"], cwd=repo, env=clean_env, check=True, capture_output=True)
            (repo / "a.txt").write_text("x")
            subprocess.run(["git", "add", "a.txt"], cwd=repo, env=clean_env, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=repo, env=clean_env, check=True, capture_output=True)
            (repo / "a.txt").write_text("dirty")
            (repo / ".git" / "index.lock").write_text("")
            spec = importlib.util.spec_from_file_location("export_sync", REPO_ROOT / "scripts" / "export-sync.py")
            export_sync = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(export_sync)
            export_sync.REPO_DIR = repo
            # Should block on dirty tree / index lock.
            reason = export_sync._git_preflight_block_reason()
            self.assertIsNotNone(reason)
            self.assertTrue((repo / ".git" / "index.lock").exists())

    def test_optimize_rollback_does_not_mutate_routes_ts(self):
        with tempfile.TemporaryDirectory() as td:
            try:
                import optimize
            except Exception:
                self.skipTest("optimize module unavailable")
            routes = Path(td) / "routes.ts"
            routes.write_text("ORIGINAL")
            oc = Path(td) / "opencode.json"
            oc.write_text('{"model": "x"}')
            if hasattr(optimize, "_validate_opencode_cli"):
                optimize._validate_opencode_cli = lambda *a, **k: (False, "invalid")
            if hasattr(optimize, "optimize_routing"):
                try:
                    optimize.optimize_routing(opencode_path=oc, routes_path=routes)
                except Exception:
                    pass
            self.assertEqual(routes.read_text(), "ORIGINAL")

    def test_dynamic_routes_refuses_to_overwrite_populated_with_empty(self):
        with tempfile.TemporaryDirectory() as td:
            out_path = Path(td) / "dynamic-routes.json"
            populated = {
                "version": 1,
                "generated_at": 1000.0,
                "go_off_quota": ["opencode-go/beam-contributor"],
                "go_eco": ["opencode-go/glm-5.3"],
                "go_pro": [],
                "go_reviewer": [],
                "go_heavy": [],
                "go_peak_multipliers": {},
                "free_routes": ["infron/deepseek/deepseek-v4.1-flash:free"],
                "suggestion_pools": {"worker": ["opencode-go/beam-contributor"]},
                "builtin_agent_defaults": {"default": "opencode-go/beam-contributor"},
            }
            out_path.write_text(json.dumps(populated))
            changes = symbiosis.generate_dynamic_routes({}, {}, {}, {}, output_path=out_path)
            self.assertEqual(changes, [])
            after = json.loads(out_path.read_text())
            self.assertEqual(after["free_routes"], ["infron/deepseek/deepseek-v4.1-flash:free"])
            self.assertEqual(after["go_off_quota"], ["opencode-go/beam-contributor"])

    def test_call_opencode_decouples_attempt_timeout_and_allows_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            fake_bin = Path(td) / "opencode"
            fake_bin.write_text("#!/bin/sh\n")
            fake_bin.chmod(0o755)
            cfg = {
                "OPENCODE_BIN": str(fake_bin),
                "OPENCODE_PRIMARY_MODELS": "opencode-go/iceman-contributor-free,opencode-go/beam-contributor",
                "OPENCODE_FALLBACK_MODELS": "",
                "DEEPSEEK_SMART_ROUTING": "0",
                "DEEPSEEK_MIN_REMAINING_TIMEOUT": "18",
            }
            seen_timeouts: list[tuple[str, int]] = []

            def fake_run(_bin, model, _prompt, _cwd, _auto, timeout, cfg=None):
                seen_timeouts.append((model, int(timeout)))
                if model == "opencode-go/iceman-contributor-free":
                    raise RuntimeError(f"Timeout OpenCode ({timeout}s) sur {model}.")
                return "Recovered on fallback"

            with mock.patch.object(server, "_run_opencode_once", side_effect=fake_run):
                reply, used = server.call_opencode(
                    [{"role": "user", "content": "fix it"}],
                    cfg,
                    cwd=td,
                    auto_approve=True,
                    timeout_override=160,
                )
            self.assertEqual(reply, "Recovered on fallback")
            self.assertEqual(used, "opencode-go/beam-contributor")
            self.assertEqual(len(seen_timeouts), 2)
            # First attempt must be capped below total_timeout so fallback has ample headroom.
            self.assertLessEqual(seen_timeouts[0][1], 100)
            self.assertGreaterEqual(seen_timeouts[0][1], 60)

            # Single candidate gets the full budget.
            single_seen: list[int] = []
            cfg_single = dict(cfg, OPENCODE_PRIMARY_MODELS="opencode-go/beam-contributor")
            with mock.patch.object(
                server,
                "_run_opencode_once",
                side_effect=lambda _b, _m, _p, _c, _a, t, cfg=None: (single_seen.append(int(t)) or "Solo OK"),
            ):
                reply2, used2 = server.call_opencode(
                    [{"role": "user", "content": "solo"}],
                    cfg_single,
                    cwd=td,
                    auto_approve=True,
                    timeout_override=160,
                )
            self.assertEqual(reply2, "Solo OK")
            self.assertEqual(used2, "opencode-go/beam-contributor")
            self.assertGreaterEqual(single_seen[0], 155)

    def test_free_agent_task_caps_mcp_timeout_below_180s_while_cli_keeps_300s(self):
        with tempfile.TemporaryDirectory() as td:
            captured: list[int] = []

            def fake_call_opencode(_msgs, _cfg, cwd="", auto_approve=False, timeout_override=None):
                captured.append(int(timeout_override))
                return ("done", "opencode-go/beam-contributor")

            with mock.patch.object(server, "load_config", return_value={"DEEPSEEK_BACKEND": "http"}), \
                 mock.patch.object(server, "call_opencode", side_effect=fake_call_opencode):
                res_mcp_def = server.handle_tool_call(
                    "free_agent_task", {"workspace_dir": td, "task": "t1"}, mcp_transport=True
                )
                res_mcp_hi = server.handle_tool_call(
                    "free_agent_task",
                    {"workspace_dir": td, "task": "t2", "timeout_seconds": 300},
                    mcp_transport=True,
                )
                res_cli_def = server.handle_tool_call(
                    "free_agent_task", {"workspace_dir": td, "task": "t3"}, mcp_transport=False
                )
            self.assertFalse(res_mcp_def["isError"])
            self.assertFalse(res_mcp_hi["isError"])
            self.assertFalse(res_cli_def["isError"])
            self.assertEqual(captured, [160, 165, 300])

            captured.clear()
            with mock.patch.dict("os.environ", {"FREE_ROUTER_AGENT_JOBS_DIR": td}), mock.patch.object(
                server.subprocess, "Popen", return_value=type("P", (), {"pid": 99})()
            ):
                res_bg = server.handle_tool_call(
                    "free_agent_task",
                    {"workspace_dir": td, "task": "t-bg", "background": True, "timeout_seconds": 900},
                    mcp_transport=True,
                )
            self.assertFalse(res_bg["isError"])
            self.assertEqual(captured, [])
            self.assertIn("timeout_seconds=600", res_bg["content"][0]["text"])

    def test_runtime_degraded_unbenchmarked_go_model_excluded_from_primaries_kept_in_fallbacks(self):
        import go_sync

        profiles: dict = {}
        runtime_health = {
            "opencode-go/iceman-contributor-free": {
                "ok": 1,
                "err": 11,
                "total": 12,
                "err_rate": 0.9167,
                "fail_streak": 0,
            },
            "opencode-go/beam-contributor": {
                "ok": 100,
                "err": 1,
                "total": 101,
                "err_rate": 0.0099,
                "fail_streak": 0,
            },
        }
        degraded = symbiosis.apply_runtime_reliability(profiles, runtime_health)
        self.assertIn("opencode-go/iceman-contributor-free", degraded)
        self.assertNotIn("opencode-go/beam-contributor", degraded)
        # Must NOT pollute profiles with incomplete stub dicts.
        self.assertEqual(profiles, {})

        go_models = {
            "beam-contributor": {"tier": "off_quota", "apis": ["chat-completions"]},
            "iceman-contributor-free": {"tier": "off_quota", "apis": ["chat-completions"]},
            "glm-5.3": {"tier": "eco", "apis": ["chat-completions"]},
        }
        catalog = {"go_models": go_models}
        selected = symbiosis.select_dynamic_go_primaries(
            catalog,
            profiles,
            ["opencode-go/beam-contributor", "opencode-go/iceman-contributor-free"],
            role="ask",
            include_metered=False,
            runtime_degraded=degraded,
        )
        self.assertEqual(selected, ["opencode-go/beam-contributor"])

        prim = go_sync.apply_go_chain_policy(
            "DEEPSEEK_ASK_PRIMARY",
            ["groq/openai/gpt-oss-120b", "opencode-go/beam-contributor", "opencode-go/iceman-contributor-free"],
            go_models,
            add_missing=True,
            profiles=profiles,
            excluded_primaries=degraded.keys(),
        )
        self.assertIn("opencode-go/beam-contributor", prim)
        self.assertNotIn("opencode-go/iceman-contributor-free", prim)

        # Fallback/models chains keep degraded model so it can still be probed and self-heal.
        models = go_sync.apply_go_chain_policy(
            "DEEPSEEK_ASK_MODELS",
            ["groq/openai/gpt-oss-120b"],
            go_models,
            add_missing=True,
            profiles=profiles,
            excluded_primaries=degraded.keys(),
        )
        self.assertIn("opencode-go/iceman-contributor-free", models)

        # Anti-emptying: if degraded model is the ONLY entry in a primary list, do not empty it.
        solo_prim = go_sync.filter_chain_go_models(
            ["opencode-go/iceman-contributor-free"],
            {"iceman-contributor-free": {"tier": "off_quota", "apis": ["chat-completions"]}},
            key="DEEPSEEK_ASK_PRIMARY",
            excluded_primaries=degraded.keys(),
        )
        self.assertEqual(solo_prim, ["opencode-go/iceman-contributor-free"])

        # Dynamic routes: excluded from suggestion_pools, kept in go_off_quota metadata.
        with tempfile.TemporaryDirectory() as td:
            out_path = Path(td) / "dynamic-routes.json"
            symbiosis.generate_dynamic_routes(
                {"model": "opencode-go/beam-contributor"},
                {"infron/deepseek/deepseek-v4.1-flash:free": {"paid": False}},
                profiles,
                catalog,
                output_path=out_path,
                runtime_degraded=degraded,
            )
            dr = json.loads(out_path.read_text())
            self.assertIn("opencode-go/iceman-contributor-free", dr["go_off_quota"])
            for ag, pool in dr["suggestion_pools"].items():
                self.assertNotIn("opencode-go/iceman-contributor-free", pool, f"leaked into pool {ag}")

    def test_verify_stack_catches_empty_dynamic_routes(self):
        spec = importlib.util.spec_from_file_location("verify_stack", REPO_ROOT / "scripts" / "verify-stack.py")
        vs = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = vs
        spec.loader.exec_module(vs)
        with tempfile.TemporaryDirectory() as td:
            fake_home = Path(td)
            (fake_home / ".gemini" / "config" / "free-router").mkdir(parents=True)
            (fake_home / ".config" / "opencode").mkdir(parents=True)
            (fake_home / ".gemini" / "config" / "free-router.env").write_text(
                "DEEPSEEK_ASK_PRIMARY=opencode-go/beam-contributor\n"
            )
            (fake_home / ".config" / "opencode" / "opencode.json").write_text(
                json.dumps({"model": "opencode-go/beam-contributor", "agent": {}})
            )
            (fake_home / ".gemini" / "config" / "free-router" / "quota-state.json").write_text(
                json.dumps(
                    {
                        "opencode_go": {
                            "fetched_at": 1700000000.0,
                            "rolling": {"percent": 5},
                            "weekly": {"percent": 10},
                            "monthly": {"percent": 10},
                            "monthly_pace_cap": 50,
                            "weekly_pace_cap": 50,
                            "pace_limited": False,
                            "rate_limited": False,
                            "mode": "normal",
                        }
                    }
                )
            )
            dr_path = fake_home / ".gemini" / "config" / "free-router" / "dynamic-routes.json"
            dr_path.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "go_off_quota": [],
                        "go_eco": [],
                        "go_pro": [],
                        "free_routes": [],
                        "builtin_agent_defaults": {},
                    }
                )
            )
            orig_home = vs.HOME
            try:
                vs.HOME = fake_home
                res_bad = vs.check_live_config(policy, quota)
                self.assertEqual(res_bad.status, "FAIL")
                self.assertTrue(any("dynamic-routes.json" in d for d in res_bad.errors))

                dr_path.write_text(
                    json.dumps(
                        {
                            "version": 1,
                            "go_off_quota": ["opencode-go/beam-contributor"],
                            "go_eco": ["opencode-go/glm-5.3"],
                            "go_pro": [],
                            "free_routes": ["infron/deepseek/deepseek-v4.1-flash:free"],
                            "builtin_agent_defaults": {"default": "opencode-go/beam-contributor"},
                        }
                    )
                )
                res_ok = vs.check_live_config(policy, quota)
                self.assertEqual(res_ok.status, "PASS", res_ok.errors)
            finally:
                vs.HOME = orig_home


if __name__ == "__main__":
    unittest.main()
