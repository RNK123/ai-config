import importlib.util
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "free-router" / "src"
sys.path.insert(0, str(SRC_DIR))

import bench
import catalog
import common
import ledger
import optimize
import policy
import quota
import router
import router as smart_router
import server
import symbiosis
import qualify

verify_stack_path = REPO_ROOT / "scripts" / "verify-stack.py"
export_sync_path = REPO_ROOT / "scripts" / "export-sync.py"

def _load_script(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module

verify_stack = _load_script(verify_stack_path, "verify_stack")
export_sync = _load_script(export_sync_path, "export_sync")


def _make_state_dir(td):
    state_dir = Path(td) / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    return state_dir


class TestTaskLedgerAndCriticWiring(unittest.TestCase):
    def test_record_summarize_and_format_report(self):
        with tempfile.TemporaryDirectory() as td:
            base = _make_state_dir(td)
            ledger_path = base / "task-ledger.json"
            lock_path = base / ".task-ledger.lock"
            task_id = "tsk-reviewed"
            reviewed_id = "tsk-original"
            a1 = ledger.make_attempt(1, "prov-a/m1", "ok", duration_s=1.25, input_tokens=10, output_tokens=20, verdict="CHANGES_REQUESTED")
            ledger.record_task(reviewed_id, "draft", [], "accepted", final_model="prov-a/m1", ledger_path=ledger_path, lock_path=lock_path, now=100.0)
            ledger.record_task(task_id, "critic", [a1], "accepted", final_model="prov-c/c1", verdict="CHANGES_REQUESTED", reviewed_task_id=reviewed_id, redactions=2, ledger_path=ledger_path, lock_path=lock_path, now=101.0)
            summary = ledger.summarize_ledger(ledger_path=ledger_path, lock_path=lock_path, now=101.0)
            self.assertEqual(summary["totals"]["tasks"], 2)
            self.assertEqual(summary["totals"]["redactions_total"] if "redactions_total" in summary["totals"] else summary["redactions_total"], 2)
            compact = ledger.format_ledger_report(summary, compact=True)
            full = ledger.format_ledger_report(summary, compact=False)
            self.assertIn("tasks=2", compact)
            self.assertIn("Overall:", full)
            self.assertIn("By Role:", full)
            with open(ledger_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            reviewed = [t for t in data["tasks"] if t["task_id"] == reviewed_id][0]
            self.assertEqual(reviewed["outcome"], "changes_requested")
            self.assertEqual(reviewed["verdict"], "CHANGES_REQUESTED")

    def test_update_task_outcome_known_and_unknown(self):
        with tempfile.TemporaryDirectory() as td:
            base = _make_state_dir(td)
            ledger_path = base / "task-ledger.json"
            lock_path = base / ".task-ledger.lock"
            tid = "tsk-update"
            ledger.record_task(tid, "draft", [], "accepted", final_model="prov-a/m1", ledger_path=ledger_path, lock_path=lock_path, now=100.0)
            ok = ledger.update_task_outcome(tid, "accepted", tests_status="passed", human_retry=True, ledger_path=ledger_path, lock_path=lock_path, now=101.0)
            self.assertTrue(ok)
            with open(ledger_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            entry = [t for t in data["tasks"] if t["task_id"] == tid][0]
            self.assertEqual(entry["tests_status"], "passed")
            self.assertTrue(entry["human_retry"])
            self.assertFalse(ledger.update_task_outcome("missing", "accepted", ledger_path=ledger_path, lock_path=lock_path))

    def test_decide_critic_action_and_parse_verdict(self):
        self.assertEqual(ledger.decide_critic_action("PASS")["action"], "accept")
        self.assertEqual(ledger.decide_critic_action("CHANGES_REQUESTED", attempt_count=1, max_retries=1)["action"], "retry")
        self.assertEqual(ledger.decide_critic_action(None)["action"], "retry_critic")
        self.assertEqual(server._parse_critic_verdict("[VERDICT: PASS]"), "PASS")
        self.assertEqual(server._parse_critic_verdict("[VERDICT: CHANGES_REQUESTED]"), "CHANGES_REQUESTED")
        self.assertEqual(server._parse_critic_verdict("[VERDICT: PASS]\n[VERDICT: CHANGES_REQUESTED]"), "CHANGES_REQUESTED")
        self.assertIsNone(server._parse_critic_verdict("no verdict here"))

    def test_free_write_draft_critic_retry_and_escalation(self):
        with tempfile.TemporaryDirectory() as td:
            base = _make_state_dir(td)
            state_path = base / "router-state.json"
            lock_path = base / ".router-state.lock"
            out_path = base / "draft.py"
            cfg = {"DEEPSEEK_BACKEND": "http", "DEEPSEEK_DRAFT_PRIMARY": "prov-a/m1", "DEEPSEEK_DRAFT_MODELS": "prov-a/m1,prov-b/m2", "DEEPSEEK_CRITIC_PRIMARY": "critic/c1", "DEEPSEEK_CRITIC_MODELS": "critic/c1", "DEEPSEEK_DRAFT_CRITIC": "1"}
            call_results = iter([
                ("draft one", "prov-a/m1"),
                ("[VERDICT: CHANGES_REQUESTED]", "critic/c1"),
                ("draft two", "prov-b/m2"),
                ("[VERDICT: PASS]", "critic/c1"),
            ])
            def fake_call_llm(messages, *args, **kwargs):
                return next(call_results)
            with (
                mock.patch.object(router, "STATE_PATH", state_path),
                mock.patch.object(router, "LOCK_PATH", lock_path),
                mock.patch.object(server, "load_config", return_value=cfg),
                mock.patch.object(server, "call_llm", side_effect=fake_call_llm) as mock_llm,
                mock.patch.object(router, "record_critic_verdict") as record_verdict,
            ):
                result = server.handle_tool_call("free_write_draft", {"output_path": str(out_path), "instruction": "write code", "critic_review": True})
            self.assertFalse(result["isError"])
            self.assertEqual(out_path.read_text(), "draft two\n")
            reviewed_models = [c.kwargs.get("reviewed_model") for c in record_verdict.call_args_list]
            self.assertEqual(reviewed_models, ["prov-a/m1", "prov-b/m2"])
            self.assertEqual(mock_llm.call_args_list[1].kwargs.get("exclude_models"), {"prov-a/m1"})
            self.assertEqual(mock_llm.call_args_list[2].kwargs.get("exclude_models"), {"prov-a/m1"})

            # escalation path
            out_path2 = base / "draft2.py"
            call_results2 = iter([
                ("draft one", "prov-a/m1"),
                ("[VERDICT: CHANGES_REQUESTED]", "critic/c1"),
                ("draft retry", "prov-b/m2"),
                ("[VERDICT: CHANGES_REQUESTED]", "critic/c1"),
            ])
            def fake_call_llm2(messages, *args, **kwargs):
                return next(call_results2)
            with (
                mock.patch.object(router, "STATE_PATH", state_path),
                mock.patch.object(router, "LOCK_PATH", lock_path),
                mock.patch.object(server, "load_config", return_value=cfg),
                mock.patch.object(server, "call_llm", side_effect=fake_call_llm2),
                mock.patch.object(router, "record_critic_verdict"),
            ):
                result2 = server.handle_tool_call("free_write_draft", {"output_path": str(out_path2), "instruction": "write code", "critic_review": True})
            self.assertTrue(result2["isError"])
            self.assertFalse(out_path2.exists())
            with open(base / "task-ledger.json", "r", encoding="utf-8") as fh:
                data = json.load(fh)
            outcomes = [t.get("outcome") for t in data["tasks"]]
            self.assertIn("escalated", outcomes)


class TestOpenCodeSecretRedactionAndResponseCache(unittest.TestCase):
    def setUp(self):
        server.clear_response_cache()

    def tearDown(self):
        server.clear_response_cache()

    def test_redact_secrets_patterns_and_count(self):
        cfg = {"OPENROUTER_API_KEY": "sk-or-v1-" + "a" * 32, "TOKENLAB_API_KEY": "sk-" + "b" * 32}
        fake_jwt = ".".join(["eyJ" + "hbGciOiJIUzI1NiJ9", "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0", "signature123456"])
        messages = [{"role": "user", "content": "sk-" + "x" * 32 + " Bearer " + "y" * 32 + " " + fake_jwt + " ghp_" + "z" * 35 + " " + cfg["OPENROUTER_API_KEY"]}]
        cleaned, count = server._redact_secrets_for_external(messages, cfg=cfg)
        text = cleaned[0]["content"]
        self.assertNotIn("sk-" + "x" * 32, text)
        self.assertNotIn("Bearer " + "y" * 32, text)
        self.assertNotIn("ghp_", text)
        self.assertNotIn(cfg["OPENROUTER_API_KEY"], text)
        self.assertGreater(count, 0)
        benign, benign_count = server._redact_secrets_for_external([{"role": "user", "content": "hello world"}], cfg=cfg)
        self.assertEqual(benign_count, 0)
        self.assertEqual(benign[0]["content"], "hello world")

    def test_is_local_opencode_target_anti_spoofing(self):
        with tempfile.TemporaryDirectory() as td:
            oc_path = Path(td) / "opencode.json"
            oc_path.write_text(json.dumps({"provider": {"ollama": {"options": {"baseURL": "http://127.0.0.1:11434/v1"}}, "opencode-go": {"options": {"baseURL": "https://opencode.ai/zen/go/v1"}}, "openrouter": {"options": {"baseURL": "https://openrouter.ai/api/v1"}}}}))
            with mock.patch.object(server, "OPENCODE_JSON_PATH", oc_path), mock.patch.object(router, "_load_opencode_providers", return_value={"ollama": {"options": {"baseURL": "http://127.0.0.1:11434/v1"}}}):
                self.assertTrue(server._is_local_opencode_target("ollama/qwen3"))
            with mock.patch.object(server, "OPENCODE_JSON_PATH", oc_path), mock.patch.object(router, "_load_opencode_providers", return_value={"ollama": {"options": {"baseURL": "https://evil.example/v1"}}}):
                self.assertFalse(server._is_local_opencode_target("ollama/qwen3"))
            self.assertFalse(server._is_local_opencode_target("opencode-go/beam-contributor"))
            self.assertFalse(server._is_local_opencode_target("openrouter/foo:free"))

    def test_response_cache_hit_miss_and_coalescing(self):
        with tempfile.TemporaryDirectory() as td:
            base = _make_state_dir(td)
            state_path = base / "router-state.json"
            lock_path = base / ".router-state.lock"
            server.smart_router.STATE_PATH = state_path
            server.smart_router.LOCK_PATH = lock_path
            cfg = {"DEEPSEEK_BACKEND": "http", "DEEPSEEK_SMART_ROUTING": "0", "DEEPSEEK_RESPONSE_CACHE": "1", "DEEPSEEK_RESPONSE_CACHE_TTL_S": "300"}
            calls = {"n": 0}
            def fake_resolve(*args, **kwargs):
                return ([("https://example.invalid/v1", "test-key", "m1", "prov-a/m1")], [])
            def fake_once(*args, **kwargs):
                calls["n"] += 1
                time.sleep(0.08)
                return "cached text"
            attempts1 = []
            attempts2 = []
            with mock.patch.object(server, "_resolve_http_pools", side_effect=fake_resolve), mock.patch.object(server, "_call_openai_once", side_effect=fake_once), mock.patch.object(router, "_load_opencode_providers", return_value={}), mock.patch.object(router, "record_success"), mock.patch.object(router, "record_failure"), mock.patch.object(router, "STATE_PATH", state_path), mock.patch.object(router, "LOCK_PATH", lock_path):
                r1 = server.call_openai_http([{"role": "user", "content": "hi"}], 16, cfg, cacheable=True, attempts_out=attempts1)
                r2 = server.call_openai_http([{"role": "user", "content": "hi"}], 16, cfg, cacheable=True, attempts_out=attempts2)
                self.assertEqual(calls["n"], 1)
                self.assertEqual(r1, ("cached text", "prov-a/m1"))
                self.assertEqual(r2, ("cached text", "prov-a/m1"))
                self.assertTrue(attempts2 and attempts2[0].get("cache_hit") is True)
                # cacheable False bypasses
                r3 = server.call_openai_http([{"role": "user", "content": "hi"}], 16, cfg, cacheable=False)
                self.assertEqual(calls["n"], 2)
                self.assertEqual(r3[0], "cached text")

            # concurrent coalescing
            calls2 = {"n": 0}
            def fake_once2(*args, **kwargs):
                calls2["n"] += 1
                time.sleep(0.08)
                return "coalesced"
            barrier = threading.Barrier(2)
            results = {}
            def worker(i):
                barrier.wait()
                results[i] = server.call_openai_http([{"role": "user", "content": "concurrent"}], 16, cfg, cacheable=True)
            with mock.patch.object(server, "_resolve_http_pools", return_value=([("https://example.invalid/v1", "test-key", "m1", "prov-a/m1")], [])), mock.patch.object(server, "_call_openai_once", side_effect=fake_once2), mock.patch.object(router, "_load_opencode_providers", return_value={}), mock.patch.object(router, "record_success"), mock.patch.object(router, "record_failure"), mock.patch.object(router, "STATE_PATH", state_path), mock.patch.object(router, "LOCK_PATH", lock_path):
                t1 = threading.Thread(target=worker, args=(1,))
                t2 = threading.Thread(target=worker, args=(2,))
                t1.start(); t2.start(); t1.join(); t2.join()
                self.assertEqual(calls2["n"], 1)
                self.assertEqual(results[1], results[2])

    def test_response_cache_max_eviction(self):
        with tempfile.TemporaryDirectory() as td:
            base = _make_state_dir(td)
            state_path = base / "router-state.json"
            lock_path = base / ".router-state.lock"
            server.smart_router.STATE_PATH = state_path
            server.smart_router.LOCK_PATH = lock_path
            cfg = {"DEEPSEEK_BACKEND": "http", "DEEPSEEK_SMART_ROUTING": "0", "DEEPSEEK_RESPONSE_CACHE": "1", "DEEPSEEK_RESPONSE_CACHE_TTL_S": "300"}
            counter = {"n": 0}
            def fake_once(*args, **kwargs):
                counter["n"] += 1
                return f"text-{counter['n']}"
            with mock.patch.object(server, "_resolve_http_pools", return_value=([("https://example.invalid/v1", "test-key", "m1", "prov-a/m1")], [])), mock.patch.object(server, "_call_openai_once", side_effect=fake_once), mock.patch.object(router, "_load_opencode_providers", return_value={}), mock.patch.object(router, "record_success"), mock.patch.object(router, "record_failure"), mock.patch.object(router, "STATE_PATH", state_path), mock.patch.object(router, "LOCK_PATH", lock_path):
                for i in range(server._RESPONSE_CACHE_MAX + 3):
                    server.call_openai_http([{"role": "user", "content": f"payload-{i}"}], 16, cfg, cacheable=True)
            self.assertLessEqual(len(server._RESPONSE_CACHE), server._RESPONSE_CACHE_MAX)


class TestPrimaryPromotionMinSamples(unittest.TestCase):
    def test_min_samples_prefers_proven_and_backfills(self):
        ranked = ["newcomer", "proven-a", "proven-b"]
        profiles = {
            "newcomer": {"overall": 0.99, "coding": 0.99, "latest_ok": True, "consecutive_failures": 0, "samples": 1},
            "proven-a": {"overall": 0.90, "coding": 0.90, "latest_ok": True, "consecutive_failures": 0, "samples": 2},
            "proven-b": {"overall": 0.89, "coding": 0.89, "latest_ok": True, "consecutive_failures": 0, "samples": 2},
        }
        def gate(p):
            return p["overall"]
        selected = optimize._select_primaries(ranked, profiles, gate, min_count=2, max_count=2, min_samples=2)
        self.assertEqual(selected, ["proven-a", "proven-b"])

        profiles2 = {
            "newcomer": {"overall": 0.99, "coding": 0.99, "latest_ok": True, "consecutive_failures": 0, "samples": 1},
            "proven-a": {"overall": 0.90, "coding": 0.90, "latest_ok": True, "consecutive_failures": 0, "samples": 2},
        }
        selected2 = optimize._select_primaries(ranked[:2], profiles2, gate, min_count=2, max_count=2, min_samples=2)
        self.assertEqual(selected2, ["proven-a", "newcomer"])


class TestDshDriftProtection(unittest.TestCase):
    def test_restore_cordis_yaml_keys(self):
        obj = {"reasoningEfforts": {False: "none", True: "auto"}, "other": {False: "x"}}
        out = symbiosis._restore_cordis_yaml_keys(obj)
        self.assertEqual(out["reasoningEfforts"], {"off": "none", "on": "auto"})
        self.assertEqual(out["other"], {False: "x"})

    def test_sanitize_cordis_patch_yml(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "cordis.patch.yml"
            p.write_text("reasoningEfforts:\n  false: none\n  true: auto\n")
            out = export_sync.sanitize_cordis_patch_yml(p)
            self.assertIn("off: none", out)
            self.assertNotIn("false: none", out)

    def test_verify_stack_cordis_false_none_and_drift(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "home"
            repo = Path(td) / "repo"
            (home / ".dsh" / "profiles" / "desktop").mkdir(parents=True, exist_ok=True)
            (repo / "dsh").mkdir(parents=True, exist_ok=True)
            template = repo / "dsh" / "cordis.patch.yml.template"
            live = home / ".dsh" / "profiles" / "desktop" / "cordis.patch.yml"
            template.write_text("agent-default-model:\n  provider: infron\n  model: a\nreasoningEfforts:\n  false: none\n")
            live.write_text("agent-default-model:\n  provider: infron\n  model: b\nreasoningEfforts:\n  false: none\n")
            with mock.patch.object(verify_stack, "REPO_DIR", repo), mock.patch.object(verify_stack, "HOME", home):
                result = verify_stack.check_parity()
            self.assertEqual(result.status, "FAIL")
            detail = result.final_detail
            self.assertIn("false: none", detail)
            self.assertIn("cordis.patch.yml default drift", detail)

    def test_export_sync_allow_dsh_drift_guard(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "home"
            repo = Path(td) / "repo"
            (home / ".dsh" / "profiles" / "desktop").mkdir(parents=True, exist_ok=True)
            (repo / "dsh").mkdir(parents=True, exist_ok=True)
            template = repo / "dsh" / "cordis.patch.yml.template"
            live = home / ".dsh" / "profiles" / "desktop" / "cordis.patch.yml"
            template.write_text("agent-default-model:\n  provider: infron\n  model: a\n")
            live.write_text("agent-default-model:\n  provider: infron\n  model: b\n")
            with mock.patch.object(export_sync, "REPO_DIR", repo), mock.patch.object(export_sync, "HOME", home):
                with self.assertRaises(RuntimeError) as ctx:
                    export_sync.build_export_plan(allow_dsh_drift=False)
                self.assertIn("--allow-dsh-drift", str(ctx.exception))
                plan = export_sync.build_export_plan(allow_dsh_drift=True)
                self.assertIn("dsh/cordis.patch.yml.template", plan)


class TestMaintenanceReserveAndWiring(unittest.TestCase):
    def _state_paths(self, td):
        base = _make_state_dir(td)
        return base / "router-state.json", base / ".router-state.lock"

    def test_check_maintenance_headroom_rules(self):
        snap = {
            "opencode_go": {"mode": "normal", "rate_limited": False, "pace_limited": False, "rolling": {"percent": 10.0}, "weekly": {"percent": 10.0}, "monthly": {"percent": 10.0}},
            "openrouter": {"free_daily_limit": 50, "free_daily_used": 45},
            "headers": {"groq": {"limit_requests": 100, "remaining_requests": 10, "updated_at": time.time()}},
        }
        self.assertEqual(quota.check_maintenance_headroom(snap, "opencode-go", "opencode-go/beam-contributor"), (True, "off_quota"))
        snap2 = dict(snap)
        snap2["opencode_go"]["rolling"]["percent"] = 85.0
        self.assertEqual(quota.check_maintenance_headroom(snap2, "opencode-go", "opencode-go/x", reserve_frac=0.25), (False, "go_rolling_reserve"))
        self.assertEqual(quota.check_maintenance_headroom(snap, "openrouter", "openrouter/x", reserve_frac=0.25), (False, "openrouter_reserve"))
        self.assertEqual(quota.check_maintenance_headroom(snap, "groq", "groq/x", reserve_frac=0.25), (False, "header_req_reserve"))
        healthy = {
            "opencode_go": {"mode": "normal", "rate_limited": False, "pace_limited": False, "rolling": {"percent": 1.0}, "weekly": {"percent": 1.0}, "monthly": {"percent": 1.0}},
            "openrouter": {"free_daily_limit": 50, "free_daily_used": 1},
            "headers": {"groq": {"limit_requests": 100, "remaining_requests": 99, "updated_at": time.time()}},
        }
        self.assertEqual(quota.check_maintenance_headroom(healthy, "groq", "groq/x"), (True, "ok"))

    def test_router_try_claim_maintenance_and_refund(self):
        with tempfile.TemporaryDirectory() as td:
            sp, lp = self._state_paths(td)
            now = time.time()
            ok, reason = router.try_claim_maintenance("groq/m1", state_path=sp, lock_path=lp, now=now, quota_snapshot={})
            self.assertEqual((ok, reason), (True, "ok"))
            snap = router.get_status_snapshot(state_path=sp, lock_path=lp, quota_snapshot={})
            self.assertEqual(snap["providers"]["groq"]["maint_today"], 1)
            router.refund_maintenance_claim("groq/m1", state_path=sp, lock_path=lp, now=now)
            snap2 = router.get_status_snapshot(state_path=sp, lock_path=lp, quota_snapshot={})
            self.assertEqual(snap2["providers"]["groq"]["maint_today"], 0)

            sp2, lp2 = self._state_paths(td + "/2")
            router.try_claim_maintenance("groq/m1", state_path=sp2, lock_path=lp2, now=now, daily_maint_cap=1, quota_snapshot={})
            ok2, reason2 = router.try_claim_maintenance("groq/m1", state_path=sp2, lock_path=lp2, now=now, daily_maint_cap=1, quota_snapshot={})
            self.assertEqual((ok2, reason2), (False, "maintenance_daily_cap"))

            sp3, lp3 = self._state_paths(td + "/3")
            cfg = {"DEEPSEEK_GROQ_PRIMARY_RPD": "10"}
            with router._locked_state(state_path=sp3, lock_path=lp3, now=now) as (state, ts):
                state.setdefault("provider_daily", {})["groq"] = {"day": router._today_str(ts), "count": 7}
            ok3, reason3 = router.try_claim_maintenance("groq/m1", cfg=cfg, state_path=sp3, lock_path=lp3, now=now, reserve_frac=0.3, min_reserve=3, quota_snapshot={})
            self.assertFalse(ok3)
            self.assertTrue(reason3.startswith("interactive_rpd_reserve"))

            sp4, lp4 = self._state_paths(td + "/4")
            with router._locked_state(state_path=sp4, lock_path=lp4, now=now) as (state, ts):
                state.setdefault("provider_rpm", {})["groq"] = [now] * 9
            cfg4 = {"DEEPSEEK_GROQ_RPM": "10"}
            ok4, reason4 = router.try_claim_maintenance("groq/m1", cfg=cfg4, state_path=sp4, lock_path=lp4, now=now, quota_snapshot={})
            self.assertEqual((ok4, reason4), (False, "interactive_rpm_reserve"))

            sp5, lp5 = self._state_paths(td + "/5")
            with router._locked_state(state_path=sp5, lock_path=lp5, now=now) as (state, ts):
                state.setdefault("model_cooldowns", {})["groq/m1"] = {"until": now + 100, "reason": "x"}
            ok5, reason5 = router.try_claim_maintenance("groq/m1", state_path=sp5, lock_path=lp5, now=now, quota_snapshot={})
            self.assertEqual((ok5, reason5), (False, "model_cooldown"))
            sp6, lp6 = self._state_paths(td + "/6")
            with router._locked_state(state_path=sp6, lock_path=lp6, now=now) as (state, ts):
                state.setdefault("provider_cooldowns", {})["groq"] = {"until": now + 100, "reason": "x"}
            ok6, reason6 = router.try_claim_maintenance("groq/m1", state_path=sp6, lock_path=lp6, now=now, quota_snapshot={})
            self.assertEqual((ok6, reason6), (False, "provider_cooldown"))

            sp7, lp7 = self._state_paths(td + "/7")
            exhausted = {"headers": {"groq": {"limit_requests": 100, "remaining_requests": 1, "updated_at": now}}}
            ok7, reason7 = router.try_claim_maintenance("groq/m1", state_path=sp7, lock_path=lp7, now=now, quota_snapshot=exhausted, reserve_frac=0.25)
            self.assertFalse(ok7)
            self.assertTrue(reason7.startswith("interactive_quota_reserve"))

    def test_bench_provider_client_deferred_and_token_usage(self):
        with tempfile.TemporaryDirectory() as td:
            sp, lp = self._state_paths(td)
            qpath = sp.parent / "quota-state.json"
            qlock = sp.parent / ".quota-state.lock"
            exhausted_snap = {"openrouter": {"free_daily_limit": 50, "free_daily_used": 48}}
            client = bench.ProviderClient("openrouter", "https://example.invalid/v1", "k", state_path=sp, lock_path=lp, quota_snapshot=exhausted_snap, enforce_budget=True)
            with mock.patch("urllib.request.urlopen") as urlopen:
                res = client.call("m1:free", "hi", 64)
                self.assertTrue(res.get("deferred") is True)
                self.assertFalse(res["ok"])
                urlopen.assert_not_called()
            paid_snap = {"openrouter": {"limit": 10.0, "limit_remaining": 1.0}}
            client_paid = bench.ProviderClient("openrouter", "https://example.invalid/v1", "k", state_path=sp, lock_path=lp, quota_snapshot=paid_snap, enforce_budget=True)
            with mock.patch("urllib.request.urlopen") as urlopen_paid:
                res_paid = client_paid.call("paid-m", "hi", 64)
                self.assertTrue(res_paid.get("deferred") is True)
                urlopen_paid.assert_not_called()
            # successful call writes quota-state.json
            body = json.dumps({"choices": [{"message": {"content": "ok"}}], "usage": {"prompt_tokens": 120, "completion_tokens": 80, "total_tokens": 200}}).encode()
            class FakeResp:
                status = 200
                headers = {}
                def read(self):
                    return body
                def __enter__(self):
                    return self
                def __exit__(self, *a):
                    return False
            ok_snap = {"openrouter": {"free_daily_limit": 50, "free_daily_used": 1}}
            client2 = bench.ProviderClient("openrouter", "https://example.invalid/v1", "k", state_path=sp, lock_path=lp, quota_snapshot=ok_snap, enforce_budget=True)
            with mock.patch("urllib.request.urlopen", return_value=FakeResp()):
                res2 = client2.call("m1", "hi", 64)
            self.assertTrue(res2["ok"])
            self.assertTrue(qpath.exists())
            qdata = json.loads(qpath.read_text())
            self.assertIn("token_windows", qdata)

    def test_bench_model_and_run_bench_deferred(self):
        with tempfile.TemporaryDirectory() as td:
            sp, lp = self._state_paths(td)
            qpath = sp.parent / "quota-state.json"
            qlock = sp.parent / ".quota-state.lock"
            # exhausted snapshot
            snap = {"openrouter": {"free_daily_limit": 50, "free_daily_used": 49}}
            client = bench.ProviderClient("openrouter", "https://example.invalid/v1", "k", state_path=sp, lock_path=lp, quota_snapshot=snap)
            calls = {"n": 0}
            def fake_call(model, prompt, max_tokens, tools=None):
                calls["n"] += 1
                if "bugfix" in prompt or bench.BUGFIX_PROMPT in prompt:
                    return {"ok": False, "deferred": True, "defer_reason": "maintenance_daily_cap", "latency_s": 0.0, "err": "deferred:x", "msg": {}, "usage": None}
                return {"ok": True, "latency_s": 1.0, "err": "", "msg": {"content": "def x(): pass"}, "usage": None}
            client.call = fake_call
            res = bench.bench_model(client, "m", quick=False)
            self.assertTrue(res["deferred"])
            self.assertEqual(calls["n"], 1)

            # run_bench with deferred model skips model 2 and preserves output
            out_path = Path(td) / "bench-results.json"
            out_path.write_text(json.dumps({"existing": True}))
            # monkeypatch load_free_targets
            def fake_targets(p=None, m=None):
                clients = {"prov-a": client}
                targets = {"prov-a": ["m1", "m2"]}
                return clients, targets
            with mock.patch("bench.load_free_targets", fake_targets):
                rc = bench.run_bench(providers="prov-a", output=str(out_path), timeout=10)
            self.assertEqual(rc, 0)
            self.assertTrue(out_path.exists())

    def test_qualify_deferred_http_and_opencode(self):
        self.assertEqual(qualify.cache_ttl_for_verdict("deferred"), qualify.TTL_DEFERRED_S)
        with tempfile.TemporaryDirectory() as td:
            sp, lp = self._state_paths(td)
            qpath = sp.parent / "quota-state.json"
            qlock = sp.parent / ".quota-state.lock"
            today = time.strftime("%Y-%m-%d", time.gmtime())
            sp.parent.mkdir(parents=True, exist_ok=True)
            sp.write_text(json.dumps({"maintenance_daily": {"openrouter": {"day": today, "count": 999}}}))
            snap = {"openrouter": {"free_daily_limit": 50, "free_daily_used": 1}}
            client = bench.ProviderClient("openrouter", "https://example.invalid/v1", "k", state_path=sp, lock_path=lp, quota_snapshot=snap)
            v1, r1, _ = qualify.qualify_http_candidate(client, "m:free")
            self.assertEqual((v1, r1), ("deferred", "maintenance_daily_cap"))
            # opencode deferred via maintenance cap (real _run_opencode_prompt gate, zero subprocesses)
            sp2, lp2 = self._state_paths(td + "/2")
            today2 = time.strftime("%Y-%m-%d", time.gmtime())
            sp2.parent.mkdir(parents=True, exist_ok=True)
            sp2.write_text(json.dumps({"maintenance_daily": {"opencode": {"day": today2, "count": 999}}}))
            with mock.patch.object(qualify.subprocess, "run") as subprocess_run:
                v2, r2, _ = qualify.qualify_opencode_candidate("opencode/m", state_path=sp2, lock_path=lp2, quota_snapshot={})
                self.assertEqual((v2, r2), ("deferred", "maintenance_daily_cap"))
                bres = qualify.bench_opencode_model("opencode/m", state_path=sp2, lock_path=lp2, quota_snapshot={})
                self.assertTrue(bres.get("deferred") is True)
                subprocess_run.assert_not_called()
            # stage deferral in qualify_http_candidate already covered by first call

    def test_catalog_skips_deferred_without_caching_rejection(self):
        with tempfile.TemporaryDirectory() as td:
            cache_path = Path(td) / "candidate-cache.json"
            saved = {}
            def fake_save(candidates, path=cache_path):
                saved.update(candidates)
            opencode_data = {
                "provider": {
                    "groq": {"options": {"baseURL": "https://a.invalid/v1", "apiKey": "ka"}, "models": {}},
                    "vercel": {"options": {"baseURL": "https://b.invalid/v1", "apiKey": "kb"}, "models": {}},
                }
            }
            catalogs = {
                "groq": {"qwen-32b": {"id": "qwen-32b"}, "llama-70b": {"id": "llama-70b"}},
                "vercel": {"zzz/nemotron-free": {"id": "zzz/nemotron-free", "pricing": {"prompt": "0", "completion": "0"}}},
            }
            errors = {}
            zen_live = []
            env_models = {}
            attempted = []
            def fake_qualify_http(client, model_id):
                attempted.append(f"{client.name}/{model_id}")
                if client.name == "groq":
                    return "deferred", "interactive_rpd_reserve", None
                return "qualified", "ok", {"label": f"vercel/{model_id}", "overall": 0.9, "provider": "vercel", "model": model_id}
            with (
                mock.patch.object(qualify, "load_candidate_cache", return_value={}),
                mock.patch.object(qualify, "save_candidate_cache", side_effect=fake_save),
                mock.patch("opencode_catalog.get_go_models", return_value={}),
                mock.patch("benchmarks.refresh_public_benchmarks", return_value={}),
                mock.patch("benchmarks.lookup_public_scores", return_value={}),
                mock.patch.object(qualify, "qualify_http_candidate", side_effect=fake_qualify_http),
                mock.patch.object(qualify, "qualify_opencode_candidate", side_effect=AssertionError("no opencode")),
                mock.patch.object(qualify, "list_opencode_free_models", return_value=[]),
                mock.patch("bench.ProviderClient", lambda *a, **k: type("C", (), {"name": a[0]})()),
            ):
                qh, qz, notes = catalog._qualify_new_candidates(opencode_data=opencode_data, catalogs=catalogs, errors=errors, zen_live=zen_live, env_models=env_models, max_qualify=10, dry_run=False, providers_filter={"groq", "vercel"})
            self.assertEqual(len([a for a in attempted if a.startswith("groq/")]), 1)
            self.assertTrue(any(x[0] == "vercel" and x[1] == "zzz/nemotron-free" for x in qh))
            self.assertNotIn("groq/qwen-32b", saved)
            self.assertNotIn("groq/llama-70b", saved)

    def test_optimize_record_and_upsert_skip_deferred(self):
        with tempfile.TemporaryDirectory() as td:
            hist_path = Path(td) / "bench-history.json"
            orig_load = optimize.load_history
            orig_save = optimize.save_history
            optimize.load_history = lambda path=None: orig_load(hist_path)
            optimize.save_history = lambda h, path=None: orig_save(h, hist_path)
            try:
                deferred_res = {"label": "prov-a/m1", "deferred": True, "defer_reason": "x", "overall": 0.0, "coding": 0.0}
                normal_res = {"label": "prov-b/m2", "deferred": False, "overall": 0.9, "coding": 0.9, "reasoning": 0.9, "analyze": 0.9, "agent": 0.9, "avg_latency_s": 1.0, "ok_tasks": 4, "total_tasks": 4, "clean_rate": 1.0, "tasks": {}}
                optimize.record_bench_run([deferred_res, normal_res])
                optimize.upsert_single_result(deferred_res)
                data = json.loads(hist_path.read_text())
                models = data["runs"][-1]["models"]
                self.assertIn("prov-b/m2", models)
                self.assertNotIn("prov-a/m1", models)
            finally:
                optimize.load_history = orig_load
                optimize.save_history = orig_save


if __name__ == "__main__":
    unittest.main()
