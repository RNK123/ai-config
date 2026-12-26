#!/usr/bin/env python3
"""Unit tests for universal provider automation, quota learning, onboarding, and security hardening."""

import contextlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "free-router" / "src"
SCRIPTS_DIR = REPO_ROOT / "scripts"
for p in (SRC_DIR, SCRIPTS_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import catalog  # noqa: E402
import common  # noqa: E402
import optimize  # noqa: E402
import policy  # noqa: E402
import qualify  # noqa: E402
import quota  # noqa: E402
import router  # noqa: E402
import server  # noqa: E402


def _load_script(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


class TestProviderPolicyRegistry(unittest.TestCase):
    def test_builtin_new_provider_policies(self) -> None:
        expected = {
            "nvidia": ("all", "per_minute", 3),
            "gemini": ("gemini_free", "pacific_midnight", 2),
            "requesty": ("zero_price", "utc_midnight", 2),
            "mistral": ("all", "utc_midnight", 1),
            "vercel": ("zero_price", "monthly", 2),
            "ollama-cloud": ("all", "monthly", 1),
        }
        for prov, (fmode, rpol, conc) in expected.items():
            pol = policy.get_provider_policy(prov)
            self.assertEqual(pol.get("free_mode"), fmode, prov)
            self.assertEqual(pol.get("reset_policy"), rpol, prov)
            self.assertEqual(pol.get("concurrency"), conc, prov)
            self.assertTrue(policy.is_auto_managed_provider(prov), prov)
        self.assertFalse(policy.is_auto_managed_provider("openrouter_paid"))

    def test_normalize_catalog_model_id(self) -> None:
        self.assertEqual(policy.normalize_catalog_model_id("gemini", "models/gemini-2.5-flash"), "gemini-2.5-flash")
        self.assertEqual(policy.normalize_catalog_model_id("gemini", "gemini-2.5-flash"), "gemini-2.5-flash")
        self.assertEqual(policy.normalize_catalog_model_id("nvidia", "models/foo"), "models/foo")

    def test_is_raw_entry_zero_price(self) -> None:
        self.assertTrue(policy.is_raw_entry_zero_price({"input_price": 0, "output_price": 0}))
        self.assertTrue(policy.is_raw_entry_zero_price({"input_price": "0.0", "output_price": "0"}))
        self.assertTrue(policy.is_raw_entry_zero_price({"pricing": {"prompt": "0", "completion": "0"}}))
        self.assertTrue(policy.is_raw_entry_zero_price({"pricing": {"input": 0, "output": 0}}))
        self.assertFalse(policy.is_raw_entry_zero_price({"input_price": 0.0001, "output_price": 0}))
        self.assertFalse(policy.is_raw_entry_zero_price({"pricing": {"prompt": "0", "completion": "0.5"}}))
        self.assertFalse(policy.is_raw_entry_zero_price({}))

    def test_is_catalog_entry_free(self) -> None:
        self.assertTrue(
            policy.is_catalog_entry_free("requesty", "google/gemma-4-31b-it", {"input_price": 0, "output_price": 0})
        )
        self.assertFalse(
            policy.is_catalog_entry_free("requesty", "anthropic/claude-opus-4", {"input_price": 15, "output_price": 75})
        )
        self.assertTrue(
            policy.is_catalog_entry_free("vercel", "stealth/glyph-cluster", {"pricing": {"input": 0, "output": 0}})
        )
        self.assertFalse(
            policy.is_catalog_entry_free("vercel", "openai/gpt-5", {"pricing": {"input": 2, "output": 8}})
        )
        self.assertFalse(policy.is_catalog_entry_free("gemini", "gemini-embedding-001", {"id": "gemini-embedding-001"}))
        self.assertFalse(policy.is_catalog_entry_free("gemini", "imagen-3.0-generate", {"id": "imagen-3.0-generate"}))
        self.assertTrue(policy.is_catalog_entry_free("gemini", "gemini-flash-latest", {"id": "gemini-flash-latest"}))
        # Custom freeRouter provider (both options.freeRouter and top-level freeRouter) and local server
        custom_oc = {"options": {"freeRouter": {"cost_tier": "free", "rpm": 25}}}
        self.assertTrue(policy.is_catalog_entry_free("my-free-gw", "qwen-32b", {"id": "qwen-32b"}, oc_provider=custom_oc))
        custom_top_oc = {"freeRouter": {"cost_tier": "free", "rpm": 25}}
        self.assertTrue(policy.is_catalog_entry_free("my-free-gw", "qwen-32b", {"id": "qwen-32b"}, oc_provider=custom_top_oc))
        local_oc = {"options": {"baseURL": "http://127.0.0.1:11434/v1"}}
        self.assertTrue(policy.is_custom_free_provider("my-local", local_oc))

    def test_get_managed_free_providers(self) -> None:
        oc = {
            "provider": {
                "nvidia": {"options": {"baseURL": "https://integrate.api.nvidia.com/v1"}},
                "gemini": {"options": {"baseURL": "https://generativelanguage.googleapis.com/v1beta/openai"}},
                "requesty": {"options": {"baseURL": "https://router.eu.requesty.ai/v1"}},
                "mistral": {"options": {"baseURL": "https://api.mistral.ai/v1"}},
                "vercel": {"options": {"baseURL": "https://ai-gateway.vercel.sh/v1"}},
                "ollama-cloud": {"options": {"baseURL": "https://ollama.com/v1"}},
                "my-local": {"options": {"baseURL": "http://localhost:8000/v1"}},
                "custom-free": {"freeRouter": {"cost_tier": "free"}, "options": {"baseURL": "https://example.invalid/v1"}},
                "openrouter_paid": {"options": {"baseURL": "https://openrouter.ai/api/v1"}},
                "artificial-analysis": {"options": {"baseURL": "https://artificialanalysis.ai"}},
            }
        }
        managed = policy.get_managed_free_providers(oc)
        for p in ("nvidia", "gemini", "requesty", "mistral", "vercel", "ollama-cloud", "my-local", "custom-free"):
            self.assertIn(p, managed)
        self.assertNotIn("openrouter_paid", managed)
        self.assertNotIn("artificial-analysis", managed)

    def test_effective_provider_caps_env_and_opencode_overrides(self) -> None:
        oc = {
            "provider": {
                "custom-gw": {"freeRouter": {"cost_tier": "free", "rpm": 22, "concurrency": 3}},
            }
        }
        cfg = {
            "DEEPSEEK_OLLAMA_CLOUD_RPM": "7",
            "DEEPSEEK_NVIDIA_RPM": "28",
            "DEEPSEEK_REQUESTY_PRIMARY_RPD": "150",
            "DEEPSEEK_MISTRAL_MAX_TPM": "12000",
        }
        caps = policy.get_effective_provider_caps(cfg=cfg, opencode_data=oc)
        self.assertEqual(caps["rpm"]["ollama-cloud"], 7)
        self.assertEqual(caps["rpm"]["nvidia"], 28)
        self.assertEqual(caps["rpm"]["custom-gw"], 22)
        self.assertEqual(caps["concurrency"]["custom-gw"], 3)
        self.assertEqual(caps["primary_rpd"]["requesty"], 150)
        self.assertEqual(caps["max_tpm"]["mistral"], 12000)


class TestQuotaLearningAndResets(unittest.TestCase):
    def test_record_headers_and_learned_caps(self) -> None:
        now = 1_760_000_000.0
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "quota-state.json"
            lp = Path(td) / ".quota-state.lock"
            # Mistral monthly token header must NOT be learned as per-minute max_tpm
            quota.record_response_headers(
                "mistral",
                {
                    "x-ratelimit-limit-req-minute": "20",
                    "x-ratelimit-remaining-req-minute": "18",
                    "x-ratelimit-limit-tokens-month": "1000000000",
                    "x-ratelimit-remaining-tokens-month": "999999000",
                },
                status_code=200,
                state_path=sp,
                lock_path=lp,
                now=now,
            )
            # Provider with per-minute RPM, daily RPD, and per-minute TPM
            quota.record_response_headers(
                "nvidia",
                {
                    "x-ratelimit-limit-rpm": "40",
                    "x-ratelimit-remaining-rpm": "35",
                    "x-ratelimit-limit-rpd": "1000",
                    "x-ratelimit-remaining-rpd": "950",
                    "x-ratelimit-limit-tpm": "10000",
                    "x-ratelimit-remaining-tpm": "9000",
                    "x-ratelimit-reset-tokens": "45s",
                },
                status_code=200,
                state_path=sp,
                lock_path=lp,
                now=now,
            )
            snap = json.loads(sp.read_text(encoding="utf-8"))
            self.assertTrue(snap["headers"]["mistral"].get("is_monthly_tokens"))

            learned = quota.get_learned_provider_caps(state_path=sp, now=now + 60.0)
            self.assertEqual(learned["rpm"]["mistral"], 17)
            self.assertNotIn("mistral", learned["max_tpm"])
            self.assertEqual(learned["rpm"]["nvidia"], 34)
            self.assertEqual(learned["primary_rpd"]["nvidia"], 850)
            self.assertEqual(learned["hard_rpd"]["nvidia"], 950)
            self.assertEqual(learned["max_tpm"]["nvidia"], 8500)

            # Stale headers beyond max_age_s are ignored
            stale = quota.get_learned_provider_caps(state_path=sp, now=now + 100_000.0, max_age_s=86400.0)
            self.assertEqual(stale["rpm"], {})

    def test_account_wide_402_403_block_and_auto_clear(self) -> None:
        now = 1_760_000_000.0
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "quota-state.json"
            lp = Path(td) / ".quota-state.lock"
            for prov, code in (("mistral", 402), ("ollama-cloud", 402), ("vercel", 403), ("vercel", 402)):
                quota.record_response_headers(prov, {}, status_code=code, state_path=sp, lock_path=lp, now=now)
                snap = json.loads(sp.read_text(encoding="utf-8"))
                pacing = quota.compute_header_pacing(snap["headers"][prov], now + 5.0)
                self.assertTrue(pacing["hard_block"], f"{prov} HTTP {code}")
                self.assertEqual(pacing["mode"], "conserve")
                # HTTP 200 clears the account-wide block automatically
                quota.record_response_headers(prov, {}, status_code=200, state_path=sp, lock_path=lp, now=now + 10.0)
                snap2 = json.loads(sp.read_text(encoding="utf-8"))
                pacing2 = quota.compute_header_pacing(snap2["headers"][prov], now + 15.0)
                self.assertFalse(pacing2["hard_block"], f"{prov} should clear on 200")

    def test_resolve_known_reset_ts_by_policy(self) -> None:
        now = 1_760_000_000.0
        gem_ts = quota.resolve_known_reset_ts({}, "gemini", now=now, reason="http_429_daily", error_text="daily quota exceeded")
        self.assertAlmostEqual(gem_ts, quota._next_pacific_midnight_ts(now), delta=1.0)

        req_ts = quota.resolve_known_reset_ts({}, "requesty", now=now, reason="http_429_daily", error_text="daily limit")
        self.assertAlmostEqual(req_ts, quota._next_utc_midnight_ts(now), delta=1.0)

        ver_ts = quota.resolve_known_reset_ts({}, "vercel", now=now, reason="http_429", error_text="monthly credit limit reached")
        self.assertAlmostEqual(ver_ts, quota._next_month_start_ts(now), delta=1.0)

        oll_ts = quota.resolve_known_reset_ts({}, "ollama-cloud", now=now, reason="http_429", error_text="monthly quota exceeded")
        self.assertAlmostEqual(oll_ts, quota._next_month_start_ts(now), delta=1.0)


class TestUniversalRouterAndZeroCostGuard(unittest.TestCase):
    def test_router_caps_merge_learned_and_respect_env_override(self) -> None:
        now = 1_760_000_000.0
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "quota-state.json"
            lp = Path(td) / ".quota-state.lock"
            # Learned tighter RPM on nvidia (10 -> safe 8 vs static 30) and brand-new unknown provider
            quota.record_response_headers(
                "nvidia",
                {"x-ratelimit-limit-rpm": "10", "x-ratelimit-remaining-rpm": "9"},
                status_code=200,
                state_path=sp,
                lock_path=lp,
                now=now,
            )
            quota.record_response_headers(
                "brandnew-gw",
                {"x-ratelimit-limit-rpm": "20", "x-ratelimit-remaining-rpm": "19"},
                status_code=200,
                state_path=sp,
                lock_path=lp,
                now=now,
            )
            with mock.patch("quota.time.time", return_value=now + 5.0):
                caps_default = router._rpm_caps({}, quota_path=sp)
                self.assertEqual(caps_default["nvidia"], 8)
                self.assertEqual(caps_default["brandnew-gw"], 17)
                # Explicit env override takes precedence over learned cap
                caps_override = router._rpm_caps({"DEEPSEEK_NVIDIA_RPM": "25"}, quota_path=sp)
                self.assertEqual(caps_override["nvidia"], 25)

    def test_strict_zero_cost_guard_requesty_and_vercel(self) -> None:
        mock_oc = {
            "requesty": {
                "models": {
                    "custom/free-discovered-model": {"cost": {"input": 0, "output": 0}},
                    "anthropic/claude-opus-4": {"cost": {"input": 15, "output": 75}},
                }
            },
            "vercel": {
                "models": {
                    "custom/vercel-zero": {"free": True},
                    "openai/gpt-5": {"cost": {"input": 2, "output": 8}},
                }
            },
        }
        with mock.patch.object(server, "load_opencode_providers", return_value=mock_oc):
            # Paid models strictly blocked by both provider name and base URL
            self.assertFalse(server._is_zero_cost_allowed("requesty", "anthropic/claude-opus-4", {}))
            self.assertFalse(server._is_zero_cost_allowed("https://router.eu.requesty.ai/v1", "anthropic/claude-opus-4", {}))
            self.assertFalse(server._is_zero_cost_allowed("vercel", "openai/gpt-5", {}))
            self.assertFalse(server._is_zero_cost_allowed("https://ai-gateway.vercel.sh/v1", "openai/gpt-5", {}))
            # Allowed: default free, :free suffix, env allowlist, and opencode $0 marked model
            self.assertTrue(server._is_zero_cost_allowed("requesty", "google/gemma-4-31b-it", {}))
            self.assertTrue(server._is_zero_cost_allowed("requesty", "custom/free-discovered-model", {}))
            self.assertTrue(server._is_zero_cost_allowed("requesty", "vendor/model:free", {}))
            self.assertTrue(
                server._is_zero_cost_allowed(
                    "requesty",
                    "vendor/env-allowed",
                    {"DEEPSEEK_REQUESTY_FREE_MODELS": "vendor/env-allowed"},
                )
            )
            self.assertTrue(server._is_zero_cost_allowed("vercel", "custom/vercel-zero", {}))
            self.assertTrue(server._is_zero_cost_allowed("vercel", "stealth/glyph-cluster", {}))


class TestCatalogAndQualificationAutomation(unittest.TestCase):
    def test_gemini_normalization_and_mistral_alias_dedup(self) -> None:
        gemini_payload = {"data": [{"id": "models/gemini-2.5-flash"}, {"id": "models/gemma-4-31b-it"}]}
        with mock.patch.object(catalog, "_http_get_json", return_value=gemini_payload):
            models, err = catalog.fetch_provider_models("gemini", "https://generativelanguage.googleapis.com/v1beta/openai", "fake")
            self.assertIsNone(err)
            self.assertIn("gemini-2.5-flash", models)
            self.assertIn("gemma-4-31b-it", models)
            self.assertNotIn("models/gemini-2.5-flash", models)

        mistral_payload = {
            "data": [
                {"id": "mistral-large-2512", "aliases": ["mistral-large-latest"]},
                {"id": "mistral-large-latest", "aliases": ["mistral-large-2512"]},
                {"id": "devstral-medium-2507", "aliases": ["devstral-medium-latest"]},
                {"id": "devstral-medium-latest", "aliases": ["devstral-medium-2507"]},
            ]
        }
        with mock.patch.object(catalog, "_http_get_json", return_value=mistral_payload):
            models, err = catalog.fetch_provider_models("mistral", "https://api.mistral.ai/v1", "fake")
            self.assertIsNone(err)
            self.assertEqual(len(models), 2)
            self.assertIn("mistral-large-2512", models)
            self.assertIn("devstral-medium-2507", models)

    def test_qualify_402_403_ttl_and_provider_short_circuit(self) -> None:
        self.assertEqual(qualify.cache_ttl_for_verdict("rejected_http", "http_402: payment required"), 6 * 3600)
        self.assertEqual(qualify.cache_ttl_for_verdict("rejected_http", "http_403: card required"), 6 * 3600)

        oc_data = {
            "provider": {
                "mistral": {
                    "options": {"baseURL": "https://api.mistral.ai/v1", "apiKey": "fake"},
                    "models": {},
                }
            }
        }
        catalogs = {
            "mistral": {
                "mistral-large-2512": {"id": "mistral-large-2512"},
                "devstral-medium-2507": {"id": "devstral-medium-2507"},
                "codestral-2508": {"id": "codestral-2508"},
            }
        }
        with (
            mock.patch.object(qualify, "load_candidate_cache", return_value={}),
            mock.patch.object(qualify, "save_candidate_cache"),
            mock.patch.object(
                qualify,
                "qualify_http_candidate",
                return_value=("rejected_http", "http_402: billing not activated", None),
            ) as mock_q,
            mock.patch.object(
                qualify,
                "qualify_opencode_candidate",
                side_effect=AssertionError("must not call live opencode qualification"),
            ),
        ):
            q_http, _, notes = catalog._qualify_new_candidates(
                opencode_data=oc_data,
                catalogs=catalogs,
                errors={},
                zen_live=[],
                env_models={},
                max_qualify=6,
                dry_run=False,
                providers_filter={"mistral"},
            )
            self.assertEqual(q_http, [])
            # Must short-circuit after the 1st candidate instead of hammering all 3
            self.assertEqual(mock_q.call_count, 1)
            self.assertTrue(any("short-circuit" in n.lower() or "402" in n for n in notes))

    def test_qualify_model_only_403_does_not_short_circuit_provider(self) -> None:
        oc_data = {"provider": {"vercel": {"options": {"baseURL": "https://ai-gateway.vercel.sh/v1", "apiKey": "fake"}, "models": {}}}}
        catalogs = {
            "vercel": {
                "aaa/pro-only-model": {"id": "aaa/pro-only-model", "pricing": {"input": "0", "output": "0"}},
                "zzz/nemotron-free": {"id": "zzz/nemotron-free", "pricing": {"input": "0", "output": "0"}},
            }
        }
        def _fake_q(_client, mid):
            if mid == "aaa/pro-only-model":
                return ("rejected_http", 'http_403:{"error":{"message":"stealth/glyph-cluster on stealth requires an active Pro pla', None)
            return ("qualified", "ok", {"overall": 82.0})
        with (
            mock.patch.object(qualify, "load_candidate_cache", return_value={}),
            mock.patch.object(qualify, "save_candidate_cache"),
            mock.patch.object(qualify, "qualify_http_candidate", side_effect=_fake_q) as mock_q,
            mock.patch.object(qualify, "qualify_opencode_candidate", side_effect=AssertionError("no opencode")),
        ):
            q_http, _, notes = catalog._qualify_new_candidates(
                opencode_data=oc_data, catalogs=catalogs, errors={}, zen_live=[],
                env_models={}, max_qualify=6, dry_run=False, providers_filter={"vercel"},
            )
            self.assertEqual(mock_q.call_count, 2)
            self.assertEqual([m for _, m, _, _ in q_http], ["zzz/nemotron-free"])
            self.assertFalse(any("short-circuit" in n.lower() for n in notes))


class TestOnboardAntiLoop(unittest.TestCase):
    def test_fingerprint_and_skip_when_unchanged(self) -> None:
        secret_tok = "tok_" + "SecretValue9876543210"
        oc1 = {
            "provider": {
                "nvidia": {
                    "options": {"baseURL": "https://integrate.api.nvidia.com/v1", "apiKey": secret_tok},
                    "models": {"nvidia/llama-3.3-nemotron-super-49b-v1.5": {"name": "Nemotron"}},
                }
            }
        }
        fp1, pfp1, ph1 = optimize._compute_onboard_fingerprint(oc1)
        fp1_again, _, _ = optimize._compute_onboard_fingerprint(oc1)
        self.assertEqual(fp1, fp1_again)
        self.assertNotIn(secret_tok, fp1)
        self.assertNotIn(secret_tok, pfp1)
        self.assertNotIn(secret_tok, json.dumps(ph1))

        # Changing key or models changes full_fp
        oc2 = json.loads(json.dumps(oc1))
        oc2["provider"]["nvidia"]["models"]["qwen/qwen3-coder-480b-a35b-instruct"] = {"name": "Qwen"}
        fp2, pfp2, _ = optimize._compute_onboard_fingerprint(oc2)
        self.assertNotEqual(fp1, fp2)
        self.assertEqual(pfp1, pfp2)

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            oc_path = td_path / "opencode.json"
            ms_path = td_path / "maintenance-state.json"
            oc_path.write_text(json.dumps(oc1), encoding="utf-8")
            ms_path.write_text(json.dumps({"last_onboard_fp": fp1}), encoding="utf-8")

            @contextlib.contextmanager
            def _fake_lock(*_a, **_kw):
                yield True

            with (
                mock.patch.object(optimize, "OPENCODE_JSON", oc_path),
                mock.patch.object(optimize, "MAINT_STATE_PATH", ms_path),
                mock.patch.object(optimize, "maintenance_lock", _fake_lock),
                mock.patch.object(catalog, "run_check") as mock_check,
                mock.patch.object(optimize, "optimize_configs") as mock_opt,
            ):
                rc = optimize.run_maintain(mode="onboard", dry_run=False)
                self.assertEqual(rc, 0)
                mock_check.assert_not_called()
                mock_opt.assert_not_called()

    def test_onboard_scopes_catalog_to_changed_provider_and_skips_pure_removal(self) -> None:
        oc_base = {
            "provider": {
                "gemini": {
                    "options": {"baseURL": "https://generativelanguage.googleapis.com/v1beta/openai", "apiKey": "gemini_key"},
                    "models": {"gemini-2.5-flash": {"name": "Gemini Flash"}},
                },
                "vercel": {
                    "options": {"baseURL": "https://gateway.vercel.ai/v1", "apiKey": "vercel_old"},
                    "models": {"anthropic/claude-sonnet-4": {"name": "Claude Sonnet"}},
                },
            }
        }
        _, _, ph_base = optimize._compute_onboard_fingerprint(oc_base)

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            oc_path = td_path / "opencode.json"
            ms_path = td_path / "maintenance-state.json"

            @contextlib.contextmanager
            def _fake_lock(*_a, **_kw):
                yield True

            # Case (a): vercel apiKey changed
            oc_modified = json.loads(json.dumps(oc_base))
            oc_modified["provider"]["vercel"]["options"]["apiKey"] = "vercel_new"
            oc_path.write_text(json.dumps(oc_modified), encoding="utf-8")
            ms_path.write_text(json.dumps({"last_onboard_provider_hashes": ph_base}), encoding="utf-8")

            import benchmarks as ds_benchmarks
            import qualify as ds_qualify

            with (
                mock.patch.object(optimize, "OPENCODE_JSON", oc_path),
                mock.patch.object(optimize, "MAINT_STATE_PATH", ms_path),
                mock.patch.object(optimize, "maintenance_lock", _fake_lock),
                mock.patch.object(ds_benchmarks, "refresh_public_benchmarks", return_value={}),
                mock.patch.object(ds_qualify, "list_opencode_free_models", return_value=[]),
                mock.patch.object(optimize, "optimize_configs", return_value=[]),
                mock.patch.object(catalog, "run_check", return_value=[]) as mock_check,
            ):
                rc = optimize.run_maintain(mode="onboard", dry_run=True)
                self.assertEqual(rc, 0)
                mock_check.assert_called_once()
                call_kwargs = mock_check.call_args[1]
                self.assertEqual(call_kwargs.get("providers_filter"), {"vercel"})

            # Case (b): vercel is removed (present in prev_hashes, absent in cur_hashes, gemini unchanged)
            oc_removed = {
                "provider": {
                    "gemini": oc_base["provider"]["gemini"]
                }
            }
            oc_path.write_text(json.dumps(oc_removed), encoding="utf-8")
            ms_path.write_text(json.dumps({"last_onboard_provider_hashes": ph_base}), encoding="utf-8")

            with (
                mock.patch.object(optimize, "OPENCODE_JSON", oc_path),
                mock.patch.object(optimize, "MAINT_STATE_PATH", ms_path),
                mock.patch.object(optimize, "maintenance_lock", _fake_lock),
                mock.patch.object(ds_benchmarks, "refresh_public_benchmarks", return_value={}),
                mock.patch.object(ds_qualify, "list_opencode_free_models", return_value=[]),
                mock.patch.object(optimize, "optimize_configs", return_value=[]),
                mock.patch.object(catalog, "run_check") as mock_check2,
            ):
                rc = optimize.run_maintain(mode="onboard", dry_run=True)
                self.assertEqual(rc, 0)
                mock_check2.assert_not_called()


class TestSecretScannerPathUnitsAndRedaction(unittest.TestCase):
    def test_export_sync_secret_regexes_and_verify_redaction(self) -> None:
        export_sync = _load_script("export_sync_mod", SCRIPTS_DIR / "export-sync.py")
        verify_stack = _load_script("verify_stack_mod", SCRIPTS_DIR / "verify-stack.py")

        synthetic_keys = [
            "vck_" + "AbCdEf0123456789" * 2,
            "AQ." + "AbCdEf0123456789_-xYz" * 2,
            "rqsty-sk-" + "AbCdEf01234567890123",
            "mstrl_" + "AbCdEf01234567890123",
            ("0123456789abcdef" * 2) + "." + ("AbCdEf012345_-" * 2),
        ]
        for key in synthetic_keys:
            matched = any(rx.search(key) for _, rx in export_sync.HARD_SECRET_REGEXES)
            self.assertTrue(matched, f"export-sync regex missed key prefix {key[:10]}")
            redacted = verify_stack._redact_secrets(f"header={key} tail")
            self.assertNotIn(key, redacted, f"verify-stack failed to redact key prefix {key[:10]}")

    def test_apply_config_installs_path_units(self) -> None:
        apply_cfg = _load_script("apply_config_mod", SCRIPTS_DIR / "apply-config.py")
        with tempfile.TemporaryDirectory() as td:
            fake_home = Path(td)
            tr = apply_cfg.Tracker(dry_run=False, no_backup=True)
            with mock.patch.object(apply_cfg, "HOME", fake_home):
                apply_cfg.apply_systemd(tr, enable=False)
            sd = fake_home / ".config" / "systemd" / "user"
            self.assertTrue((sd / "free-router-onboard.path").is_file())
            self.assertTrue((sd / "free-router-onboard.service").is_file())
            self.assertTrue((sd / "free-router-sync.timer").is_file())


if __name__ == "__main__":
    unittest.main()
