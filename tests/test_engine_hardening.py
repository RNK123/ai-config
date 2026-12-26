import importlib.util
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "free-router" / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import opencode_catalog
import optimize
import quota
import router


class TestEngineHardening(unittest.TestCase):
    def test_refund_claim_decrements_provider_history(self):
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "router-state.json"
            lock_path = Path(td) / ".router-state.lock"
            label = "groq/llama-3.3-70b-versatile"
            prov = router.provider_from_label(label)
            claimed = router.try_claim_candidate(
                label,
                True,
                cfg={},
                quota_snapshot=None,
                state_path=state_path,
                lock_path=lock_path,
            )
            self.assertTrue(claimed)
            today = router._today_str()
            state = json.loads(state_path.read_text())
            self.assertEqual(state["provider_history"][today][prov]["req"], 1)

            router.refund_claim(label, state_path=state_path, lock_path=lock_path)
            state = json.loads(state_path.read_text())
            self.assertEqual(state["provider_history"][today][prov]["req"], 0)

    def test_try_claim_candidate_uses_refresh_async_true(self):
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "router-state.json"
            lock_path = Path(td) / ".router-state.lock"
            with mock.patch.object(router, "STATE_PATH", state_path), \
                 mock.patch.object(router, "LOCK_PATH", lock_path), \
                 mock.patch("router.quota_tracker.get_quota_snapshot") as get_snap:
                get_snap.return_value = {}
                router.try_claim_candidate(
                    "groq/llama-3.3-70b-versatile",
                    True,
                    cfg={},
                    state_path=state_path,
                    lock_path=lock_path,
                    quota_snapshot=None,
                )
                self.assertTrue(get_snap.called)
                self.assertTrue(get_snap.call_args.kwargs.get("refresh_async"))

    def test_go_burn_mode_preserved_on_unrelated_rolling_reset(self):
        now = 1_700_000_000.0
        snapshot = {
            "opencode_go": {
                "fetched_at": now,
                "mode": "burn",
                "reason": "weekly resets in 12.0h with 40% left",
                "rolling": {"reset_ts": now - 1},
                "weekly": {"reset_ts": now + 86400},
                "monthly": {"reset_ts": now + 864000},
            }
        }
        pacing = quota.get_provider_pacing(snapshot, "opencode-go", "opencode-go/test", now=now, cfg={})
        self.assertEqual(pacing["mode"], "burn")

        snapshot["opencode_go"]["mode"] = "burn_heavy"
        snapshot["opencode_go"]["reason"] = "monthly resets in 24.0h with 30% left"
        pacing = quota.get_provider_pacing(snapshot, "opencode-go", "opencode-go/test", now=now, cfg={})
        self.assertEqual(pacing["mode"], "burn_heavy")

        snapshot["opencode_go"]["mode"] = "burn"
        snapshot["opencode_go"]["reason"] = "rolling 5h resets in 30m with 50% left"
        snapshot["opencode_go"]["rolling"] = {"reset_ts": now - 1}
        pacing = quota.get_provider_pacing(snapshot, "opencode-go", "opencode-go/test", now=now, cfg={})
        self.assertEqual(pacing["mode"], "normal")

        snapshot["opencode_go"]["mode"] = "burn"
        snapshot["opencode_go"]["reason"] = "weekly resets in 12.0h with 40% left"
        snapshot["opencode_go"]["weekly"] = {"reset_ts": now - 1}
        pacing = quota.get_provider_pacing(snapshot, "opencode-go", "opencode-go/test", now=now, cfg={})
        self.assertEqual(pacing["mode"], "normal")

    def test_sync_opencode_token_windows_rechecks_ttl_under_lock(self):
        now = 1_700_000_000.0
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "quota-state.json"
            lock_path = Path(td) / ".quota-state.lock"
            fake_db = Path(td) / "fake.db"
            fake_db.write_text("")
            initial = {
                "version": 1,
                "updated_at": 0.0,
                "opencode_go": {},
                "openrouter": {},
                "headers": {},
                "token_windows": {"groq": {"sentinel": "keep"}},
                "opencode_usage_synced_at": 0.0,
            }
            state_path.write_text(json.dumps(initial))

            def concurrent_collect(**kwargs):
                concurrent = json.loads(state_path.read_text())
                concurrent["opencode_usage_synced_at"] = now
                concurrent["token_windows"] = {"groq": {"sentinel": "keep", "changed": False}}
                state_path.write_text(json.dumps(concurrent))
                return {}

            with mock.patch("quota.collect_opencode_token_buckets", side_effect=concurrent_collect):
                result = quota.sync_opencode_token_windows(
                    state_path=state_path,
                    lock_path=lock_path,
                    db_path=fake_db,
                    now=now,
                    force=False,
                )

            final = json.loads(state_path.read_text())
            self.assertEqual(final["opencode_usage_synced_at"], now)
            self.assertEqual(final["token_windows"]["groq"]["sentinel"], "keep")
            self.assertIs(final["token_windows"]["groq"]["changed"], False)
            self.assertNotIn("opencode_buckets", final["token_windows"]["groq"])
            self.assertEqual(result["opencode_usage_synced_at"], now)

    def test_optimize_configs_handles_corrupt_opencode_json(self):
        with tempfile.TemporaryDirectory() as td:
            opencode_json = Path(td) / "opencode.json"
            env_file = Path(td) / "free-router.env"
            opencode_json.write_text("{bad")
            env_file.write_text("")
            with mock.patch.object(optimize, "OPENCODE_JSON", opencode_json), \
                 mock.patch.object(optimize, "ENV_FILE", env_file), \
                 mock.patch.object(optimize, "load_history", return_value={"dummy": 1}), \
                 mock.patch.object(optimize, "compute_rolling_profiles", return_value={"dummy": 2}):
                result = optimize.optimize_configs(dry_run=True)
            self.assertEqual(result, [])

    def test_opencode_catalog_partial_fetch_keeps_failed_half_stale(self):
        with tempfile.TemporaryDirectory() as td:
            cache_path = Path(td) / "catalog.json"
            go_model = {"id": "free-go", "type": "chat", "cost": {"text": {"input": {"price": 0.0}, "output": {"price": 0.0}}}}
            zen_model = {"id": "free-zen", "type": "chat", "cost": {"text": {"input": {"price": 0.0}, "output": {"price": 0.0}}}}

            calls = {"go": 0, "zen": 0}

            def fetcher(url, timeout):
                if url == opencode_catalog.GO_MODELS_URL:
                    calls["go"] += 1
                    return {"data": [go_model]}
                if url == opencode_catalog.ZEN_MODELS_URL:
                    calls["zen"] += 1
                    if calls["zen"] == 1:
                        raise TimeoutError("zen timeout")
                    return {"data": [zen_model]}
                raise AssertionError(f"unexpected url: {url}")

            result1 = opencode_catalog.refresh_opencode_catalog(cache_path=cache_path, fetcher=fetcher)
            self.assertGreater(result1["go_fetched_at"], 0.0)
            self.assertEqual(result1["zen_fetched_at"], 0.0)
            self.assertEqual(result1["fetched_at"], 0.0)

            go_calls_before = calls["go"]
            result2 = opencode_catalog.refresh_opencode_catalog(cache_path=cache_path, fetcher=fetcher)
            self.assertEqual(calls["go"], go_calls_before)
            self.assertGreater(result2["zen_fetched_at"], 0.0)
            self.assertGreater(result2["go_fetched_at"], 0.0)
            self.assertGreater(result2["fetched_at"], 0.0)

    def test_verify_stack_mcp_schema_parity_and_cli_smoke(self):
        script_path = REPO_ROOT / "scripts" / "verify-stack.py"
        spec = importlib.util.spec_from_file_location("verify_stack", script_path)
        module = importlib.util.module_from_spec(spec)
        sys.modules["verify_stack"] = module
        spec.loader.exec_module(module)
        self.assertEqual(module.check_mcp_schema_parity().status, "PASS")
        self.assertEqual(module.check_cli_smoke().status, "PASS")


if __name__ == "__main__":
    unittest.main()
