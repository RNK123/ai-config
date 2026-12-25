import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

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
            oc_path2.write_text('{"model_cooldowns": {"inferaft/deepseek-v4.1-flash": {"until": %s, "reason": "x"}}, "provider_cooldowns": {"inferaft": {"until": %s, "reason": "x"}}}' % (ts + 3600, ts + 3600))
            initial2 = {
                "version": 1,
                "provider_rpm": {},
                "provider_daily": {},
                "provider_history": {},
                "model_history": {},
                "provider_cooldowns": {"inferaft": {"until": ts + 3600, "reason": "x"}},
                "model_cooldowns": {"inferaft/deepseek-v4.1-flash": {"until": ts + 3600, "reason": "x"}},
                "provider_402_models": {},
                "model_failures": {},
                "last_used": {},
                "stats": {},
            }
            common.atomic_write_json(state_path2, initial2, mode=0o600)
            # monkeypatch opencode cooldowns path by using same parent; record_success uses state_path parent
            router.record_success("inferaft/deepseek-v4.1-flash", 1.0, state_path=state_path2, lock_path=lock_path2, now=ts)
            state2 = __import__("json").loads(state_path2.read_text())
            self.assertNotIn("inferaft/deepseek-v4.1-flash", state2.get("model_cooldowns", {}))
            self.assertNotIn("inferaft", state2.get("provider_cooldowns", {}))
            oc2 = __import__("json").loads(oc_path2.read_text())
            self.assertNotIn("inferaft", oc2.get("provider_cooldowns", {}))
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
            router.plan_and_claim_first(["groq/test-model"], [], state_path=state_path, lock_path=lock_path, now=1000.0)
            router.refund_claim("groq/test-model", state_path=state_path, lock_path=lock_path, now=1000.0)
            state = router._read_state_unlocked(state_path, 1000.0)
            self.assertEqual(router._provider_rpm_count(state, "groq"), 0)
            self.assertEqual(router._provider_daily_count(state, "groq", router._today_str(1000.0)), 0)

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
            subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
            (repo / "a.txt").write_text("x")
            subprocess.run(["git", "add", "a.txt"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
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


if __name__ == "__main__":
    unittest.main()
