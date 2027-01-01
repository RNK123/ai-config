from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock
import datetime as dt
import importlib.util

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "free-router/src"))

import catalog
import common
import go_sync
import optimize
import policy
import pricing
import quota
import router
import server
import autoconfig

BIN_PATH = Path(__file__).resolve().parents[1] / "free-router" / "bin" / "free-router"


class TestInfronCreditExclusion(unittest.TestCase):
    def setUp(self):
        self.original_deepseek_api_base = os.environ.get("DEEPSEEK_API_BASE")
        self.addCleanup(self._restore_deepseek_api_base)

    def _restore_deepseek_api_base(self):
        if self.original_deepseek_api_base is not None:
            os.environ["DEEPSEEK_API_BASE"] = self.original_deepseek_api_base
        elif "DEEPSEEK_API_BASE" in os.environ:
            os.environ.pop("DEEPSEEK_API_BASE")

    def test_provider_from_label(self):
        cases = {
            "infron/paid": "infron_paid",
            "infron/deepseek-v4.1-flash": "infron_paid",
            "infron/free": "infron_paid",
            "infron/:free": "infron_paid",
            "infron/deepseek/deepseek-v4.1-flash:free": "infron",
        }
        for label, expected in cases.items():
            self.assertEqual(router.provider_from_label(label), expected)

    def test_is_zero_cost_allowed(self):
        with mock.patch.object(server, "load_opencode_providers", return_value={}):
            with mock.patch.object(pricing, "get_cached_model_pricing", return_value=(1.0, 1.0)):
                self.assertFalse(server._is_zero_cost_allowed("infron", "paid"))
                self.assertFalse(server._is_zero_cost_allowed("infron", "free"))
                self.assertFalse(server._is_zero_cost_allowed("infron", "m:free"))
                self.assertFalse(server._is_zero_cost_allowed("https://api.infron.ai/v1", "m:free"))
            with mock.patch.object(pricing, "get_cached_model_pricing", return_value=(0.0, 0.0)):
                self.assertTrue(server._is_zero_cost_allowed("infron", "m:free"))
                self.assertFalse(server._is_zero_cost_allowed("infron", "paid"))
                self.assertFalse(server._is_zero_cost_allowed("infron", "free"))

    def test_resolve_spec_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            oc = Path(tmp) / "opencode.json"
            oc.write_text(json.dumps({"provider": {"infron": {"options": {"baseURL": "https://api.infron.ai/v1", "apiKey": "k"}}}}))
            os.environ["DEEPSEEK_API_BASE"] = "https://api.infron.ai/v1"
            providers = {"infron": {"options": {"baseURL": "https://api.infron.ai/v1", "apiKey": "k"}}}
            cfg = {"DEEPSEEK_API_BASE": "https://api.infron.ai/v1", "DEEPSEEK_API_KEY": "k"}
            with mock.patch.object(server, "load_opencode_providers", return_value=providers):
                with mock.patch.object(server, "_is_zero_cost_allowed", wraps=server._is_zero_cost_allowed):
                    res = server._resolve_spec_list("infron/paid,bare-paid,bare-model:free", cfg, providers)
            self.assertEqual(len(res), 1)
            self.assertEqual(res[0][3], "bare-model:free")

    def test_call_openai_http(self):
        captured = []

        def fake_once(base, api_key, model, messages, max_tokens, timeout, **kwargs):
            captured.append(model)
            return "ok"

        pools = (
            [("https://api.infron.ai/v1", "k", "infron/paid", "infron/paid")],
            [("https://api.groq.com/openai/v1", "k", "openai/gpt-oss-120b", "groq/openai/gpt-oss-120b")],
        )
        cfg = {"DEEPSEEK_SMART_ROUTING": "0", "DEEPSEEK_TIMEOUT": "75", "DEEPSEEK_TOTAL_TIMEOUT": "180", "DEEPSEEK_TTFT_TIMEOUT": "", "DEEPSEEK_CONTENT_TTFT_TIMEOUT": "", "DEEPSEEK_GROQ_MAX_TPM": "0"}
        with mock.patch.object(server.smart_router, "STATE_DIR", Path(tempfile.gettempdir())):
            with mock.patch.object(server, "_resolve_http_pools", return_value=pools):
                with mock.patch.object(server, "_call_openai_once", side_effect=fake_once):
                    with mock.patch.object(server, "load_opencode_providers", return_value={}):
                        reply, label = server.call_openai_http([{"role": "user", "content": "hi"}], 1024, cfg, allow_paid=True)
        self.assertEqual(reply, "ok")
        self.assertEqual(label, "groq/openai/gpt-oss-120b")
        self.assertNotIn("infron/paid", captured)

    def test_call_opencode(self):
        cfg = {
            "OPENCODE_BIN": "/bin/true",
            "OPENCODE_PRIMARY_MODELS": "infron/paid,infron/free,groq/openai/gpt-oss-120b",
            "OPENCODE_FALLBACK_MODELS": "",
            "DEEPSEEK_SMART_ROUTING": "0",
        }
        seen_models = []

        def fake_oc_once(bin_path, model, prompt, cwd, auto_approve, timeout, cfg=None):
            seen_models.append(model)
            return "opencode-ok"

        with mock.patch("shutil.which", return_value="/bin/true"):
            with mock.patch.object(server, "_run_opencode_once", side_effect=fake_oc_once):
                with mock.patch.object(server.smart_router, "plan_and_claim_first", return_value=([("groq/openai/gpt-oss-120b", True, False)], "groq/openai/gpt-oss-120b")):
                    reply, used = server.call_opencode([{"role": "user", "content": "hi"}], cfg, allow_paid=True)
        self.assertEqual(reply, "opencode-ok")
        self.assertEqual(used, "groq/openai/gpt-oss-120b")
        self.assertNotIn("infron/paid", seen_models)
        self.assertNotIn("infron/free", seen_models)
        self.assertFalse(server._is_opencode_model_allowed("infron/paid", cfg=cfg))
        self.assertFalse(server._is_opencode_model_allowed("infron/free", cfg=cfg))

    def test_optimize_configs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            oc = root / "opencode.json"
            env = root / "free-router.env"
            oc.write_text(json.dumps({"provider": {"infron": {"models": {"paid": {}, "free": {}}}, "requesty": {"models": {"nvidia/nemotron-3.5-lightning-30b-a3b": {}}}}}))
            env.write_text("DEEPSEEK_ASK_PRIMARY=infron/paid,infron/free,requesty/nvidia/nemotron-3.5-lightning-30b-a3b\nDEEPSEEK_FALLBACKS=infron/paid,openrouter/mistralai/mistral-5-flash\n")
            # Hermetic bench profile: optimize_configs bails out with no
            # profiles, and live history must not leak into the test.
            fake_profiles = {
                "requesty/nvidia/nemotron-3.5-lightning-30b-a3b": {
                    "overall": 0.95, "coding": 0.95, "reasoning": 0.95,
                    "analyze": 0.95, "agent": 0.95, "clean_rate": 1.0,
                    "avg_latency_s": 4.0, "consecutive_failures": 0,
                    "latest_ok": True, "runtime_degraded": False, "samples": 3,
                }
            }
            symbiosis = __import__("symbiosis")
            patchers = [
                mock.patch.object(optimize, "OPENCODE_JSON", oc),
                mock.patch.object(optimize, "ENV_FILE", env),
                mock.patch.object(optimize, "CORDIS_YML", root / "cordis.yml"),
                mock.patch.object(optimize, "HISTORY_PATH", root / "h.json"),
                mock.patch.object(optimize, "ROUTES_TS", root / "routes.ts"),
                mock.patch.object(optimize, "load_history", return_value={"runs": []}),
                mock.patch.object(optimize, "compute_rolling_profiles", return_value=fake_profiles),
                mock.patch("opencode_catalog.refresh_opencode_catalog", return_value={"go_models": {}}),
                mock.patch("qualify.list_opencode_go_models", return_value=[]),
                mock.patch("benchmarks.refresh_public_benchmarks", return_value={}),
                mock.patch("benchmarks.lookup_public_scores", return_value={}),
                mock.patch.object(optimize, "_heal_opencode_agents", return_value=[]),
                mock.patch.object(optimize, "_validate_opencode_cli", return_value=(True, "ok")),
                mock.patch("client_model_sync.sync_clients", return_value=[]),
                mock.patch.object(router, "get_runtime_health", return_value={}),
                mock.patch.object(symbiosis, "apply_runtime_reliability", return_value={}),
                mock.patch.object(symbiosis, "parse_demoted_models", return_value=set()),
                mock.patch.object(symbiosis, "heal_refusal_fallback", return_value=[]),
                mock.patch.object(symbiosis, "heal_cordis_defaults", return_value=[]),
                mock.patch.object(symbiosis, "generate_dynamic_routes", return_value=[]),
                mock.patch.object(symbiosis, "regenerate_budget_models_skill", return_value=[]),
            ]
            for patcher in patchers:
                patcher.start()
                self.addCleanup(patcher.stop)
            optimize.optimize_configs(dry_run=False, zen_models=[], refresh_public=False)
            text = env.read_text()
            self.assertNotIn("infron/paid", text)
            self.assertNotIn("infron/free", text)

    def test_run_autoconfig(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".gemini" / "config" / "free-router").mkdir(parents=True, exist_ok=True)
            oc = root / ".config" / "opencode" / "opencode.json"
            oc.parent.mkdir(parents=True, exist_ok=True)
            oc.write_text(json.dumps({"provider": {"infron": {"models": {"paid": {}, "free": {}}}, "groq": {"models": {"openai/gpt-oss-120b": {}}}}}))
            env = root / ".gemini" / "config" / "free-router.env"
            env.parent.mkdir(parents=True, exist_ok=True)
            env.write_text("DEEPSEEK_API_BASE=https://api.infron.ai/v1\n")
            autoconfig.run_autoconfig(home=root, dry_run=False, probe_live=False, probe_local=False, include_paid_fallback=True)
            text = env.read_text() if env.exists() else ""
            self.assertNotIn("infron/paid", text)
            self.assertNotIn("infron/free", text)


class TestOpenRouterPaidLastResort(unittest.TestCase):
    def test_insert_before_paid_tail(self):
        items = ["opencode-go/x", "openrouter/mistralai/mistral-5-flash"]
        catalog._insert_before_paid_tail(items, "opencode-go/z")
        self.assertEqual(items, ["opencode-go/x", "opencode-go/z", "openrouter/mistralai/mistral-5-flash"])

    def test_move_openrouter_paid_last(self):
        items = ["opencode-go/x", "openrouter/mistralai/mistral-5-flash", "openrouter/meta/muse-glimmer-1.5", "infron/paid"]
        r1 = catalog._move_openrouter_paid_last(list(items))
        r2 = optimize._move_openrouter_paid_last(list(items))
        for r in (r1, r2):
            self.assertEqual(r[-1], "openrouter/mistralai/mistral-5-flash")
            self.assertNotIn("openrouter/meta/muse-glimmer-1.5", r)
            self.assertNotIn("infron/paid", r)

    def test_apply_go_chain_policy(self):
        go_models = {"deepseek-v4.1-flash": {"tier": "eco", "apis": ["chat-completions"]}}
        for i in range(max(getattr(go_sync, "MIN_LIVE_GO", 5), 6)):
            go_models[f"extra-eco-{i}"] = {"tier": "eco", "apis": ["chat-completions"]}
        res = go_sync.apply_go_chain_policy("DEEPSEEK_ASK_MODELS", ["groq/openai/gpt-oss-120b", "openrouter/mistralai/mistral-5-flash"], go_models)
        self.assertIn("opencode-go/deepseek-v4.1-flash", res)
        self.assertIn("openrouter/mistralai/mistral-5-flash", res)
        self.assertLess(res.index("opencode-go/deepseek-v4.1-flash"), res.index("openrouter/mistralai/mistral-5-flash"))

    def test_plan_and_claim_first(self):
        now = 1_700_000_000.0
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "rs.json"
            lock_path = Path(td) / ".l"
            plan, claimed = router.plan_and_claim_first(
                ["infron/deepseek/deepseek-v4.1-flash:free"], ["openrouter/mistralai/mistral-5-flash", "groq/b"], {},
                state_path=state_path, lock_path=lock_path, now=now, quota_snapshot={},
            )
            labels = [p[0] for p in plan]
            self.assertIn("openrouter/mistralai/mistral-5-flash", labels)
            self.assertEqual(labels[-1], "openrouter/mistralai/mistral-5-flash")
            self.assertEqual(claimed, "infron/deepseek/deepseek-v4.1-flash:free")

    def test_call_opencode_allow_paid_false(self):
        cfg = {
            "OPENCODE_BIN": "/bin/true",
            "OPENCODE_PRIMARY_MODELS": "openrouter/mistralai/mistral-5-flash,groq/g",
            "OPENCODE_FALLBACK_MODELS": "",
            "DEEPSEEK_SMART_ROUTING": "0",
        }
        seen_models = []

        def fake_oc_once(bin_path, model, prompt, cwd, auto_approve, timeout, cfg=None):
            seen_models.append(model)
            return "groq-ok"

        with mock.patch("shutil.which", return_value="/bin/true"):
            with mock.patch.object(server, "_run_opencode_once", side_effect=fake_oc_once):
                reply, used = server.call_opencode([{"role": "user", "content": "hi"}], cfg, allow_paid=False)
        self.assertEqual(reply, "groq-ok")
        self.assertEqual(used, "groq/g")
        self.assertEqual(seen_models, ["groq/g"])
        self.assertNotIn("openrouter/mistralai/mistral-5-flash", seen_models)

    def test_call_llm_forwards_allow_paid(self):
        cfg = {"DEEPSEEK_BACKEND": "openai"}
        with mock.patch.object(server, "call_openai_http", return_value=("ok", "m")) as m:
            server.call_llm([{"role": "user", "content": "hi"}], cfg=cfg, allow_paid=False)
            self.assertFalse(m.call_args.kwargs.get("allow_paid", True))

    def test_cli_no_allow_paid(self):
        for subcmd in ("ask", "analyze", "draft", "review", "agent"):
            r = subprocess.run([sys.executable, str(BIN_PATH), subcmd, "--help"], capture_output=True, text=True)
            self.assertIn("--no-allow-paid", r.stdout)

    def test_should_attempt_last_resort_paid(self):
        base_cfg = {"DEEPSEEK_ALLOW_PAID": "1", "DEEPSEEK_OPENROUTER_LAST_RESORT": "1"}
        self.assertFalse(server._should_attempt_last_resort_paid({"allow_paid": False}, base_cfg, False, Exception("upstream"), []))
        self.assertFalse(server._should_attempt_last_resort_paid({}, base_cfg, True, Exception("upstream"), []))
        with mock.patch.object(server, "_last_resort_paid_within_budget", return_value=True):
            self.assertFalse(server._should_attempt_last_resort_paid({}, base_cfg, False, ValueError("bad input"), []))
            self.assertFalse(server._should_attempt_last_resort_paid({}, base_cfg, False, FileNotFoundError("missing"), []))

            class E400(Exception):
                status_code = 400

            self.assertFalse(server._should_attempt_last_resort_paid({}, base_cfg, False, E400("bad req"), []))
            self.assertFalse(
                server._should_attempt_last_resort_paid(
                    {}, base_cfg, False, Exception("all failed"), [{"verdict": "CHANGES_REQUESTED"}],
                )
            )
            self.assertTrue(server._should_attempt_last_resort_paid({}, base_cfg, False, RuntimeError("all non-paid failed"), []))

        with mock.patch.object(server.quota_tracker, "read_quota_snapshot", return_value={}):
            with mock.patch.object(server.quota_tracker, "get_provider_pacing", return_value={"hard_block": True}):
                self.assertFalse(server._should_attempt_last_resort_paid({}, base_cfg, False, RuntimeError("all failed"), []))

        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "rs.json"
            lp = Path(td) / ".l"
            now_ts = 1_700_000_000.0
            today = router._today_str(now_ts)
            sp.write_text(json.dumps({"provider_daily": {"openrouter_paid": {"day": today, "count": 25}}}))
            with mock.patch.object(server.quota_tracker, "read_quota_snapshot", return_value={}):
                with mock.patch.object(server.quota_tracker, "get_provider_pacing", return_value={"hard_block": False}):
                    with mock.patch.object(server.smart_router, "STATE_PATH", sp), mock.patch.object(server.smart_router, "LOCK_PATH", lp), mock.patch("time.time", return_value=now_ts):
                        self.assertFalse(server._should_attempt_last_resort_paid({}, base_cfg, False, RuntimeError("all failed"), []))

    def test_attempt_last_resort_paid(self):
        calls = []

        def invoke():
            calls.append(1)
            return ("reply", "model")

        attempts = []
        with mock.patch.object(server, "_should_attempt_last_resort_paid", return_value=True):
            res = server._attempt_last_resort_paid({}, {}, False, Exception("x"), attempts, invoke)
        self.assertEqual(res, ("reply", "model"))
        self.assertEqual(len(calls), 1)
        self.assertTrue(attempts[-1].get("last_resort_paid"))


class TestSubscriptionAndCreditPoolCalibration(unittest.TestCase):
    def test_pacing_normal(self):
        now = 1_700_000_000.0
        def usage(r, w, m):
            import datetime as dt
            def win(v, h):
                return {"percent": v, "resetsAt": dt.datetime.fromtimestamp(now + h * 3600, tz=dt.timezone.utc).isoformat()}
            return {"usage": {"rolling": win(r[0], r[1]), "weekly": win(w[0], w[1]), "monthly": win(m[0], m[1])}}
        u = usage((0, 4), (27, 100), (30, 566.4))
        res = quota.compute_opencode_go_pacing(u, now)
        self.assertEqual(res["mode"], "normal")
        self.assertFalse(res["pace_limited"])
        gp = quota.get_provider_pacing({"opencode_go": res}, "opencode-go", "opencode-go/x", now=now)
        self.assertEqual(gp["rank"], 0)
        self.assertFalse(gp["demote_primary"])

    def test_early_spike(self):
        now = 1_700_000_000.0
        def usage(r, w, m):
            import datetime as dt
            def win(v, h):
                return {"percent": v, "resetsAt": dt.datetime.fromtimestamp(now + h * 3600, tz=dt.timezone.utc).isoformat()}
            return {"usage": {"rolling": win(r[0], r[1]), "weekly": win(w[0], w[1]), "monthly": win(m[0], m[1])}}
        u = usage((0, 4), (9, 109), (25, 717.6))
        res = quota.compute_opencode_go_pacing(u, now)
        self.assertEqual(res["mode"], "conserve")
        self.assertFalse(res["pace_limited"])
        gp = quota.get_provider_pacing({"opencode_go": res}, "opencode-go", "opencode-go/x", now=now)
        self.assertEqual(gp["rank"], 1)
        self.assertFalse(gp["demote_primary"])

    def test_hard_pressure(self):
        now = 1_700_000_000.0
        def usage(r, w, m):
            import datetime as dt
            def win(v, h):
                return {"percent": v, "resetsAt": dt.datetime.fromtimestamp(now + h * 3600, tz=dt.timezone.utc).isoformat(), "status": "rate-limited" if v >= 92 else "ok"}
            return {"usage": {"rolling": win(r[0], r[1]), "weekly": win(w[0], w[1]), "monthly": win(m[0], m[1])}}
        u = usage((0, 4), (90, 100), (92, 566.4))
        res = quota.compute_opencode_go_pacing(u, now)
        self.assertEqual(res["mode"], "conserve")
        gp = quota.get_provider_pacing({"opencode_go": res}, "opencode-go", "opencode-go/x", now=now)
        self.assertGreaterEqual(gp["rank"], 2)
        self.assertTrue(gp["demote_primary"])

    def test_end_of_cycle_surplus(self):
        now = 1_700_000_000.0
        def usage(r, w, m):
            import datetime as dt
            def win(v, h):
                return {"percent": v, "resetsAt": dt.datetime.fromtimestamp(now + h * 3600, tz=dt.timezone.utc).isoformat()}
            return {"usage": {"rolling": win(r[0], r[1]), "weekly": win(w[0], w[1]), "monthly": win(m[0], m[1])}}
        u = usage((10, 0.5), (40, 10), (70, 48))
        res = quota.compute_opencode_go_pacing(u, now)
        self.assertIn(res["mode"], ("burn", "burn_heavy"))

    def test_credit_pools(self):
        now = 1_700_000_000.0
        entry = {"provider": "vercel", "limit_usd": 5.0, "balance_usd": 4.30, "used_usd": 0.70, "cycle_started_at": now - 2.6 * 86400, "cycle_reset_at": now + 27.4 * 86400, "fetched_at": now}
        pol = common.get_credit_pool_config("vercel", None)
        cp = quota.compute_credit_pool_pacing(entry, pol, now)
        self.assertEqual(cp["mode"], "normal")
        self.assertAlmostEqual(cp["daily_budget_usd"], 0.151, delta=0.05)
        entry2 = {"provider": "tokenlab", "limit_usd": 5.0, "balance_usd": 1.41, "used_usd": 3.59, "cycle_started_at": now - 12.5 * 86400, "cycle_reset_at": now + 17.5 * 86400, "fetched_at": now}
        pol2 = common.get_credit_pool_config("tokenlab", None)
        cp2 = quota.compute_credit_pool_pacing(entry2, pol2, now)
        self.assertAlmostEqual(cp2["daily_budget_usd"], 0.072, delta=0.05)
        self.assertNotEqual(cp2["mode"], "hard_block")
        entry3 = {"provider": "vercel", "limit_usd": 5.0, "balance_usd": 2.0, "used_usd": 3.0, "cycle_started_at": now - 10 * 86400, "cycle_reset_at": now + 20 * 86400, "fetched_at": now}
        pol3 = common.get_credit_pool_config("vercel", None)
        cp3 = quota.compute_credit_pool_pacing(entry3, pol3, now)
        self.assertGreater(cp3["affordable_turn_usd"], 0.002)
        snap = {"credit_pools": {"vercel": {**entry3, **cp3}}}
        oc = {
            "vercel": {
                "models": {
                    "m_mid": {"cost": {"input": 0.25, "output": 0.95}},
                    "m_high": {"cost": {"input": 2.0, "output": 8.0}},
                }
            }
        }
        pacing_r = quota.get_provider_pacing(snap, "vercel", "vercel/m_mid", now=now)
        self.assertTrue(router._credit_pool_model_allowed_in_router("vercel", "vercel/m_mid", pacing_r, oc_providers=oc)[0])
        self.assertFalse(router._credit_pool_model_allowed_in_router("vercel", "vercel/m_high", pacing_r, oc_providers=oc)[0])
        with mock.patch.object(server, "load_opencode_providers", return_value=oc), mock.patch.object(pricing, "get_cached_model_pricing", return_value=None):
            self.assertTrue(server._is_credit_pool_model_allowed("vercel", "m_mid", {}, quota_snapshot=snap)[0])
            self.assertFalse(server._is_credit_pool_model_allowed("vercel", "m_high", {}, quota_snapshot=snap)[0])


def _load_verify_stack():
    verify_stack_path = Path(__file__).resolve().parents[1] / "scripts" / "verify-stack.py"
    spec = importlib.util.spec_from_file_location("verify_stack", verify_stack_path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["verify_stack"] = mod
    spec.loader.exec_module(mod)
    return mod


class TestGate2RegressionCoverage(unittest.TestCase):
    def test_infron_variants_rejected_across_all_modules(self):
        infron_labels = ("infron.ai/deepseek-v4.1-flash", "infron/:free", "infron.ai/:free")
        for label in infron_labels:
            prov, model = label.split("/", 1)
            # policy
            self.assertFalse(policy.is_free_provider_model(prov, model))
            self.assertEqual(policy.provider_cost_bucket(label), policy.BUCKET_PAID)
            self.assertFalse(policy.is_catalog_entry_free(prov, model, {}))
            # router
            self.assertEqual(router.provider_from_label(label), "infron_paid")
            # server
            self.assertTrue(server._is_infron_paid_target(label))
            self.assertFalse(server._is_opencode_model_allowed(label))
            self.assertFalse(server._is_zero_cost_allowed(prov, model))
            # optimize
            self.assertTrue(optimize._is_infron_paid_label(label))
            self.assertNotIn(label, optimize._move_openrouter_paid_last([label, "groq/g"]))
            # catalog
            self.assertNotIn(label, catalog._move_openrouter_paid_last([label, "groq/g"]))
            # autoconfig
            with mock.patch.object(pricing, "get_cached_model_pricing", return_value=(0.0, 0.0)):
                self.assertFalse(autoconfig._is_chat_model(prov, model, {}))
            # verify_stack
            vs = _load_verify_stack()
            self.assertTrue(vs._is_forbidden_infron_label(label))

    def test_bare_paid_openrouter_blocked_and_openrouter_free_bucket(self):
        def fake_resolve(cfg, chain_key=None, primary_key=None):
            return (
                [("https://openrouter.ai/api/v1", "k", "mistralai/mistral-5-nano", "mistralai/mistral-5-nano")],
                [("https://api.groq.com/openai/v1", "k", "openai/gpt-oss-120b", "groq/openai/gpt-oss-120b")],
            )

        captured = []

        def fake_once(base, api_key, model, messages, max_tokens, timeout, **kwargs):
            captured.append(model)
            return "ok"

        cfg = {"DEEPSEEK_API_BASE": "https://openrouter.ai/api/v1", "DEEPSEEK_SMART_ROUTING": "0", "DEEPSEEK_TIMEOUT": "75", "DEEPSEEK_TOTAL_TIMEOUT": "180", "DEEPSEEK_TTFT_TIMEOUT": "", "DEEPSEEK_CONTENT_TTFT_TIMEOUT": "", "DEEPSEEK_GROQ_MAX_TPM": "0"}
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(server.smart_router, "STATE_DIR", Path(td)):
                with mock.patch.object(server, "load_opencode_providers", return_value={}):
                    with mock.patch.object(server, "_resolve_http_pools", side_effect=fake_resolve):
                        with mock.patch.object(server, "_call_openai_once", side_effect=fake_once):
                            reply, label = server.call_openai_http([{"role": "user", "content": "hi"}], 1024, cfg, allow_paid=False)
        self.assertEqual(reply, "ok")
        self.assertEqual(label, "groq/openai/gpt-oss-120b")
        self.assertNotIn("mistralai/mistral-5-nano", captured)

        def fake_resolve_empty(cfg, chain_key=None, primary_key=None):
            return ([], [])

        captured2 = []
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(server.smart_router, "STATE_DIR", Path(td)):
                with mock.patch.object(server, "load_opencode_providers", return_value={}):
                    with mock.patch.object(server, "_resolve_http_pools", side_effect=fake_resolve_empty):
                        with mock.patch.object(server, "_call_openai_once", side_effect=lambda *a, **k: "ok"):
                            with self.assertRaises(RuntimeError):
                                server.call_openai_http([{"role": "user", "content": "hi"}], 1024, cfg, allow_paid=False)

        self.assertEqual(policy.provider_cost_bucket("openrouter/free"), policy.BUCKET_RENEWING_FREE)
        self.assertEqual(router.provider_from_label("openrouter/free"), "openrouter")
        self.assertFalse(server._is_openrouter_paid_target("openrouter/free", "https://openrouter.ai/api/v1", "openrouter/free"))

    def test_call_opencode_last_resort_paid_only_with_empty_primaries_and_budget(self):
        cfg = {"OPENCODE_BIN": "/bin/true", "OPENCODE_PRIMARY_MODELS": "groq/g", "OPENCODE_FALLBACK_MODELS": "openrouter/mistralai/mistral-5-flash", "DEEPSEEK_SMART_ROUTING": "1"}
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "rs.json"
            lp = Path(td) / ".l"
            sd = Path(td) / "st"
            sd.mkdir()
            with mock.patch("shutil.which", return_value="/bin/true"):
                with mock.patch.object(server, "_run_opencode_once", return_value="paid-ok"):
                    with mock.patch.object(server.smart_router, "STATE_PATH", sp):
                        with mock.patch.object(server.smart_router, "LOCK_PATH", lp):
                            with mock.patch.object(server.smart_router, "STATE_DIR", sd):
                                spy = mock.patch.object(server.smart_router, "plan_and_claim_first", wraps=server.smart_router.plan_and_claim_first)
                                with spy as spy_plan:
                                    reply, used = server.call_opencode([{"role": "user", "content": "hi"}], cfg, allow_paid=True, last_resort_paid_only=True)
                                self.assertTrue(spy_plan.called)
                                self.assertEqual(spy_plan.call_args.args[0], [])
                                self.assertEqual(spy_plan.call_args.args[1], ["openrouter/mistralai/mistral-5-flash"])
                                self.assertEqual(reply, "paid-ok")
                                self.assertEqual(used, "openrouter/mistralai/mistral-5-flash")

        with tempfile.TemporaryDirectory() as td_b:
            sp_b = Path(td_b) / "rs.json"
            lp_b = Path(td_b) / ".l"
            now_ts = 1_700_000_000.0
            today = router._today_str(now_ts)
            with mock.patch.object(server.smart_router, "STATE_PATH", sp_b), mock.patch.object(server.smart_router, "LOCK_PATH", lp_b), mock.patch("time.time", return_value=now_ts), mock.patch.object(server.quota_tracker, "get_provider_pacing", return_value={"hard_block": False}):
                sp_b.write_text(json.dumps({"provider_daily": {"openrouter_paid": {"day": today, "count": 0}}}))
                with mock.patch.object(server.quota_tracker, "read_quota_snapshot", return_value={"openrouter": {"limit_remaining": 0.25}}):
                    self.assertFalse(server._last_resort_paid_within_budget(cfg))
                with mock.patch.object(server.quota_tracker, "read_quota_snapshot", return_value={"openrouter": {"limit_remaining": 0.26}}):
                    self.assertTrue(server._last_resort_paid_within_budget(cfg))
                    sp_b.write_text(json.dumps({"provider_daily": {"openrouter_paid": {"day": today, "count": 25}}}))
                    self.assertFalse(server._last_resort_paid_within_budget(cfg))
                    sp_b.write_text(json.dumps({"provider_daily": {"openrouter_paid": {"day": today, "count": 24}}}))
                    self.assertTrue(server._last_resort_paid_within_budget(cfg))

    def test_handle_tool_call_free_agent_task_and_background_jobs(self):
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            ws.mkdir()
            jobs_dir = Path(td) / "jobs"
            jobs_dir.mkdir()
            with mock.patch.dict(os.environ, {"FREE_ROUTER_AGENT_JOBS_DIR": str(jobs_dir)}):
                sp = Path(td) / "rs.json"
                lp = Path(td) / ".l"
                sd = Path(td) / "st"
                sd.mkdir()
                cfg = {"DEEPSEEK_BACKEND": "opencode", "OPENCODE_BIN": "/bin/true", "OPENCODE_PRIMARY_MODELS": "groq/g,openrouter/mistralai/mistral-5-flash", "OPENCODE_FALLBACK_MODELS": "", "DEEPSEEK_SMART_ROUTING": "0", "DEEPSEEK_ALLOW_PAID": "0", "DEEPSEEK_ALLOW_PAID_AGENT": "0", "DEEPSEEK_OPENROUTER_LAST_RESORT": "1"}
                with mock.patch.object(server, "load_config", return_value=cfg):
                    with mock.patch.object(server, "_record_ledger_safe"):
                        with mock.patch.object(server, "_last_resort_paid_within_budget", return_value=True):
                            with mock.patch("shutil.which", return_value="/bin/true"):
                                with mock.patch.object(server, "_run_opencode_once", return_value="groq-reply"):
                                    with mock.patch.object(server.smart_router, "STATE_PATH", sp):
                                        with mock.patch.object(server.smart_router, "LOCK_PATH", lp):
                                            with mock.patch.object(server.smart_router, "STATE_DIR", sd):
                                                res = server.handle_tool_call("free_agent_task", {"workspace_dir": str(ws), "task": "do x"})
                                                self.assertFalse(res["isError"])
                                                self.assertIn("groq-reply", res["content"][0]["text"])

                # Test 2
                cfg2 = dict(cfg)
                cfg2["DEEPSEEK_ALLOW_PAID"] = "1"
                cfg2["DEEPSEEK_ALLOW_PAID_AGENT"] = "1"
                seen = []
                def fake_run2(bin_path, model, prompt, cwd, auto_approve, timeout, cfg=None):
                    seen.append(model)
                    if model == "groq/g":
                        raise RuntimeError("fail")
                    return "should-not-run"
                with mock.patch.object(server, "load_config", return_value=cfg2):
                    with mock.patch.object(server, "_record_ledger_safe"):
                        with mock.patch.object(server, "_last_resort_paid_within_budget", return_value=True):
                            with mock.patch("shutil.which", return_value="/bin/true"):
                                with mock.patch.object(server, "_run_opencode_once", side_effect=fake_run2):
                                    with mock.patch.object(server.smart_router, "STATE_PATH", sp):
                                        with mock.patch.object(server.smart_router, "LOCK_PATH", lp):
                                            with mock.patch.object(server.smart_router, "STATE_DIR", sd):
                                                res2 = server.handle_tool_call("free_agent_task", {"workspace_dir": str(ws), "task": "do x", "allow_paid": False})
                                                self.assertTrue(res2["isError"])
                                                self.assertEqual(seen, ["groq/g"])

                # Test 3 background job
                import json as _j
                mock_proc = mock.Mock()
                mock_proc.pid = 12345
                with mock.patch("subprocess.Popen", return_value=mock_proc):
                    server.start_background_agent_job({"workspace_dir": str(ws), "task": "do x", "allow_paid": False})
                job_path = next(jobs_dir.glob("*.json"))
                job = _j.loads(job_path.read_text())
                job_id = job["job_id"]
                self.assertIs(job["allow_paid"], False)
                seen3 = []
                def fake_run3(bin_path, model, prompt, cwd, auto_approve, timeout, cfg=None):
                    seen3.append(model)
                    if model == "groq/g":
                        raise RuntimeError("fail")
                    return "paid-reply"
                with mock.patch.dict(os.environ, {"DEEPSEEK_ALLOW_PAID": "1", "DEEPSEEK_ALLOW_PAID_AGENT": "1"}):
                    with mock.patch.object(server, "load_config", return_value=cfg):
                        with mock.patch.object(server, "_record_ledger_safe"):
                            with mock.patch.object(server, "_last_resort_paid_within_budget", return_value=True):
                                with mock.patch("shutil.which", return_value="/bin/true"):
                                    with mock.patch.object(server, "_run_opencode_once", side_effect=fake_run3):
                                        with mock.patch.object(server.smart_router, "STATE_PATH", sp):
                                            with mock.patch.object(server.smart_router, "LOCK_PATH", lp):
                                                with mock.patch.object(server.smart_router, "STATE_DIR", sd):
                                                    rc = server.run_agent_job(job_id)
                                                    self.assertEqual(rc, 1)
                                                    self.assertEqual(seen3, ["groq/g"])
                                                    updated = _j.loads(job_path.read_text())
                                                    self.assertEqual(updated["status"], "failed")

                # Test 4
                cfg4 = dict(cfg)
                cfg4["DEEPSEEK_ALLOW_PAID"] = "1"
                cfg4["DEEPSEEK_ALLOW_PAID_AGENT"] = "0"
                cfg4["DEEPSEEK_OPENROUTER_LAST_RESORT"] = "1"
                cfg4["OPENCODE_PRIMARY_MODELS"] = "groq/g,openrouter/mistralai/mistral-5-flash"
                seen4 = []
                def fake_run4(bin_path, model, prompt, cwd, auto_approve, timeout, cfg=None):
                    seen4.append(model)
                    if model == "groq/g":
                        raise RuntimeError("upstream 503")
                    return "paid-reply"
                ledger_calls = []
                with mock.patch.dict(os.environ, {"DEEPSEEK_ALLOW_PAID": "1", "DEEPSEEK_ALLOW_PAID_AGENT": "0", "DEEPSEEK_OPENROUTER_LAST_RESORT": "1"}):
                    with mock.patch.object(server, "load_config", return_value=cfg4):
                        with mock.patch.object(server, "_record_ledger_safe", side_effect=lambda *a, **k: ledger_calls.append((a, k))):
                            with mock.patch.object(server, "_last_resort_paid_within_budget", return_value=True):
                                with mock.patch("shutil.which", return_value="/bin/true"):
                                    with mock.patch.object(server, "_run_opencode_once", side_effect=fake_run4):
                                        with mock.patch.object(server.smart_router, "STATE_PATH", sp):
                                            with mock.patch.object(server.smart_router, "LOCK_PATH", lp):
                                                with mock.patch.object(server.smart_router, "STATE_DIR", sd):
                                                    res = server.handle_tool_call("free_agent_task", {"workspace_dir": str(ws), "task": "do x"})
                                                    self.assertFalse(res["isError"])
                                                    self.assertIn("paid-reply", res["content"][0]["text"])
                                                    self.assertEqual(seen4, ["groq/g", "openrouter/mistralai/mistral-5-flash"])
                                                    self.assertTrue(any(k.get("note") == "last_resort_paid=True" for _, k in ledger_calls))
                                                    self.assertTrue(any(len(a) >= 3 and a[2] and a[2][-1].get("last_resort_paid") for a, _ in ledger_calls))

    def test_free_analyze_files_and_free_write_draft_last_resort_bounds(self):
        with tempfile.TemporaryDirectory() as td:
            in_file = Path(td) / "in.txt"
            out_file = Path(td) / "out.txt"
            in_file.write_text("sample")
            cfg = {"DEEPSEEK_BACKEND": "openai", "DEEPSEEK_ALLOW_PAID": "1", "DEEPSEEK_ALLOW_PAID_ANALYZE": "0", "DEEPSEEK_ALLOW_PAID_DRAFT": "0", "DEEPSEEK_OPENROUTER_LAST_RESORT": "1", "DEEPSEEK_DRAFT_CRITIC": "0"}
            ledger_calls = []
            call_llm_calls = []
            def fake_call_llm(messages, cfg=None, **kwargs):
                call_llm_calls.append((messages, cfg, kwargs))
                lr = kwargs.get("last_resort_paid_only", False)
                if not lr:
                    raise RuntimeError("503")
                return ("analysis", "openrouter/mistralai/mistral-5-flash")
            with mock.patch.object(server, "load_config", return_value=cfg):
                with mock.patch.object(server, "_record_ledger_safe", side_effect=lambda *a, **k: ledger_calls.append((a, k))):
                    with mock.patch.object(server, "_last_resort_paid_within_budget", return_value=True):
                        with mock.patch.object(server, "call_llm", side_effect=fake_call_llm):
                            res = server.handle_tool_call("free_analyze_files", {"paths": [str(in_file)], "instruction": "summarize"})
                            self.assertEqual(len(call_llm_calls), 2)
                            self.assertFalse(call_llm_calls[0][2].get("last_resort_paid_only", False))
                            self.assertTrue(call_llm_calls[1][2].get("last_resort_paid_only", False))
                            self.assertFalse(res["isError"])
                            self.assertTrue(any(k.get("note") == "last_resort_paid=True" for _, k in ledger_calls))

            # explicit allow_paid=False
            call_llm_calls.clear()
            ledger_calls.clear()
            def fake_call_llm2(messages, cfg=None, **kwargs):
                call_llm_calls.append((messages, cfg, kwargs))
                raise RuntimeError("503")
            with mock.patch.object(server, "load_config", return_value=cfg):
                with mock.patch.object(server, "_record_ledger_safe", side_effect=lambda *a, **k: ledger_calls.append((a, k))):
                    with mock.patch.object(server, "_last_resort_paid_within_budget", return_value=True):
                        with mock.patch.object(server, "call_llm", side_effect=fake_call_llm2):
                            res_err = server.handle_tool_call("free_analyze_files", {"paths": [str(in_file)], "instruction": "summarize", "allow_paid": False})
                            self.assertTrue(res_err["isError"])
                            self.assertEqual(len(call_llm_calls), 1)
                            self.assertEqual(len([c for c in call_llm_calls if c[2].get("last_resort_paid_only")]), 0)

            # non-retryable
            for exc_factory in (lambda: ValueError("bad"), lambda: FileNotFoundError("missing")):
                call_llm_calls.clear()
                ledger_calls.clear()
                def make_fake(exc):
                    def f(messages, cfg=None, **kwargs):
                        call_llm_calls.append((messages, cfg, kwargs))
                        raise exc
                    return f
                exc = exc_factory()
                with mock.patch.object(server, "load_config", return_value=cfg):
                    with mock.patch.object(server, "_record_ledger_safe", side_effect=lambda *a, **k: ledger_calls.append((a, k))):
                        with mock.patch.object(server, "_last_resort_paid_within_budget", return_value=True):
                            with mock.patch.object(server, "call_llm", side_effect=make_fake(exc)):
                                res_err = server.handle_tool_call("free_analyze_files", {"paths": [str(in_file)], "instruction": "summarize"})
                                self.assertTrue(res_err["isError"])
                            self.assertEqual(len([c for c in call_llm_calls if c[2].get("last_resort_paid_only")]), 0)

            # E400
            call_llm_calls.clear()
            ledger_calls.clear()
            def fake_e400(messages, cfg=None, **kwargs):
                call_llm_calls.append((messages, cfg, kwargs))
                e = Exception("bad")
                e.status_code = 400
                raise e
            with mock.patch.object(server, "load_config", return_value=cfg):
                with mock.patch.object(server, "_record_ledger_safe", side_effect=lambda *a, **k: ledger_calls.append((a, k))):
                    with mock.patch.object(server, "_last_resort_paid_within_budget", return_value=True):
                        with mock.patch.object(server, "call_llm", side_effect=fake_e400):
                            res_err = server.handle_tool_call("free_analyze_files", {"paths": [str(in_file)], "instruction": "summarize"})
                            self.assertTrue(res_err["isError"])
                            self.assertEqual(len([c for c in call_llm_calls if c[2].get("last_resort_paid_only")]), 0)

            # free_write_draft
            out_file2 = Path(td) / "out2.txt"
            call_llm_calls.clear()
            ledger_calls.clear()
            def fake_call_llm3(messages, cfg=None, **kwargs):
                call_llm_calls.append((messages, cfg, kwargs))
                lr = kwargs.get("last_resort_paid_only", False)
                if not lr:
                    raise RuntimeError("503")
                return ("print(1)\n", "openrouter/mistralai/mistral-5-flash")
            with mock.patch.object(server, "load_config", return_value=cfg):
                with mock.patch.object(server, "_record_ledger_safe", side_effect=lambda *a, **k: ledger_calls.append((a, k))):
                    with mock.patch.object(server, "_last_resort_paid_within_budget", return_value=True):
                        with mock.patch.object(server, "call_llm", side_effect=fake_call_llm3):
                            res = server.handle_tool_call("free_write_draft", {"output_path": str(out_file2), "instruction": "write code"})
                            self.assertEqual(len(call_llm_calls), 2)
                            self.assertTrue(out_file2.exists())
                            self.assertTrue(any(k.get("note") == "last_resort_paid=True" for _, k in ledger_calls))

            # explicit allow_paid=False
            call_llm_calls.clear()
            ledger_calls.clear()
            def fake_call_llm4(messages, cfg=None, **kwargs):
                call_llm_calls.append((messages, cfg, kwargs))
                raise RuntimeError("503")
            with mock.patch.object(server, "load_config", return_value=cfg):
                with mock.patch.object(server, "_record_ledger_safe", side_effect=lambda *a, **k: ledger_calls.append((a, k))):
                    with mock.patch.object(server, "_last_resort_paid_within_budget", return_value=True):
                        with mock.patch.object(server, "call_llm", side_effect=fake_call_llm4):
                            res_err = server.handle_tool_call("free_write_draft", {"output_path": str(out_file2), "instruction": "write code", "allow_paid": False})
                            self.assertTrue(res_err["isError"])
                            self.assertEqual(len(call_llm_calls), 1)
                            self.assertEqual(len([c for c in call_llm_calls if c[2].get("last_resort_paid_only")]), 0)

            # non-retryable for draft
            call_llm_calls.clear()
            ledger_calls.clear()
            def fake_val(messages, cfg=None, **kwargs):
                call_llm_calls.append((messages, cfg, kwargs))
                raise ValueError("bad")
            with mock.patch.object(server, "load_config", return_value=cfg):
                with mock.patch.object(server, "_record_ledger_safe", side_effect=lambda *a, **k: ledger_calls.append((a, k))):
                    with mock.patch.object(server, "_last_resort_paid_within_budget", return_value=True):
                        with mock.patch.object(server, "call_llm", side_effect=fake_val):
                            res_err = server.handle_tool_call("free_write_draft", {"output_path": str(out_file2), "instruction": "write code"})
                            self.assertTrue(res_err["isError"])
                            self.assertEqual(len([c for c in call_llm_calls if c[2].get("last_resort_paid_only")]), 0)

            # E400 for draft
            call_llm_calls.clear()
            ledger_calls.clear()
            def fake_e400d(messages, cfg=None, **kwargs):
                call_llm_calls.append((messages, cfg, kwargs))
                e = Exception("bad")
                e.status_code = 400
                raise e
            with mock.patch.object(server, "load_config", return_value=cfg):
                with mock.patch.object(server, "_record_ledger_safe", side_effect=lambda *a, **k: ledger_calls.append((a, k))):
                    with mock.patch.object(server, "_last_resort_paid_within_budget", return_value=True):
                        with mock.patch.object(server, "call_llm", side_effect=fake_e400d):
                            res_err = server.handle_tool_call("free_write_draft", {"output_path": str(out_file2), "instruction": "write code"})
                            self.assertTrue(res_err["isError"])
                            self.assertEqual(len([c for c in call_llm_calls if c[2].get("last_resort_paid_only")]), 0)

            # critic_review
            call_llm_calls.clear()
            ledger_calls.clear()
            def fake_critic(messages, cfg=None, **kwargs):
                call_llm_calls.append((messages, cfg, kwargs))
                if kwargs.get("chain_key") == "DEEPSEEK_CRITIC_MODELS":
                    return ("[VERDICT: CHANGES_REQUESTED]\nfix", "groq/critic")
                return ("print(1)\n", "groq/writer")
            cfg_critic = dict(cfg)
            cfg_critic["DEEPSEEK_DRAFT_CRITIC"] = "1"
            cfg_critic["DEEPSEEK_CRITIC_MODELS"] = "groq/critic"
            with mock.patch.object(server, "load_config", return_value=cfg_critic):
                with mock.patch.object(server, "_record_ledger_safe", side_effect=lambda *a, **k: ledger_calls.append((a, k))):
                    with mock.patch.object(server, "_last_resort_paid_within_budget", return_value=True):
                        with mock.patch.object(server, "call_llm", side_effect=fake_critic):
                            res_err = server.handle_tool_call("free_write_draft", {"output_path": str(out_file2), "instruction": "write code", "critic_review": True})
                            self.assertTrue(res_err["isError"])
                            self.assertIn("Critic requested changes", res_err["content"][0]["text"])
                            self.assertEqual(len([c for c in call_llm_calls if c[2].get("last_resort_paid_only")]), 0)

    def test_verify_stack_check_live_config_go_snapshots(self):
        vs = _load_verify_stack()
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            home_str = str(home)
            with mock.patch.object(vs, "HOME", home), mock.patch.object(vs, "HOME_STR", home_str):
                (home / ".gemini" / "config" / "free-router").mkdir(parents=True, exist_ok=True)
                (home / ".config" / "opencode").mkdir(parents=True, exist_ok=True)
                (home / ".gemini" / "config" / "free-router.env").write_text("DEEPSEEK_ASK_PRIMARY=groq/openai/gpt-oss-120b\nPRIMARY_MODELS=groq/openai/gpt-oss-120b\n")
                (home / ".config" / "opencode" / "opencode.json").write_text(json.dumps({"model": "groq/openai/gpt-oss-120b", "agents": {"worker": {"model": "groq/openai/gpt-oss-120b"}}}))
                (home / ".gemini" / "config" / "free-router" / "dynamic-routes.json").write_text(json.dumps({"free_routes": ["groq/openai/gpt-oss-120b"], "builtin_agent_defaults": {"worker": "groq/openai/gpt-oss-120b"}, "go_off_quota": ["opencode-go/beam-contributor"], "go_eco": ["opencode-go/deepseek-v4.1-flash"]}))
                now = 1_700_000_000.0
                # Case 1
                usage = {"usage": {"rolling": {"percent": 0, "resetsAt": dt.datetime.fromtimestamp(now + 4 * 3600, tz=dt.timezone.utc).isoformat()}, "weekly": {"percent": 27, "resetsAt": dt.datetime.fromtimestamp(now + 100 * 3600, tz=dt.timezone.utc).isoformat()}, "monthly": {"percent": 30, "resetsAt": dt.datetime.fromtimestamp(now + 566.4 * 3600, tz=dt.timezone.utc).isoformat()}}}
                qs = {"opencode_go": quota.compute_opencode_go_pacing(usage, now)}
                (home / ".gemini" / "config" / "free-router" / "quota-state.json").write_text(json.dumps(qs))
                go = qs["opencode_go"]
                self.assertEqual(go["mode"], "normal")
                self.assertFalse(go["pace_limited"])
                self.assertEqual(vs.check_live_config(policy, quota).status, "PASS")
                # Case 2
                usage2 = {"usage": {"rolling": {"percent": 0, "resetsAt": dt.datetime.fromtimestamp(now + 4 * 3600, tz=dt.timezone.utc).isoformat()}, "weekly": {"percent": 9, "resetsAt": dt.datetime.fromtimestamp(now + 109 * 3600, tz=dt.timezone.utc).isoformat()}, "monthly": {"percent": 25, "resetsAt": dt.datetime.fromtimestamp(now + 717.6 * 3600, tz=dt.timezone.utc).isoformat()}}}
                qs2 = {"opencode_go": quota.compute_opencode_go_pacing(usage2, now)}
                (home / ".gemini" / "config" / "free-router" / "quota-state.json").write_text(json.dumps(qs2))
                go2 = qs2["opencode_go"]
                self.assertEqual(go2["mode"], "conserve")
                self.assertFalse(go2["pace_limited"])
                gp = quota.get_provider_pacing(qs2, "opencode-go", "opencode-go/deepseek-v4.1-flash", now=now)
                self.assertEqual(gp["rank"], 1)
                self.assertFalse(gp["demote_primary"])
                self.assertEqual(vs.check_live_config(policy, quota).status, "PASS")


if __name__ == "__main__":
    unittest.main()

