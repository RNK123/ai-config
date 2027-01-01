#!/usr/bin/env python3
"""Unit tests for universal provider automation, quota learning, onboarding, and security hardening."""

import contextlib
import functools
import importlib.machinery
import importlib.util
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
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
import pricing  # noqa: E402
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
            "vercel": ("credit_pool", "rolling_30d", 2),
            "cohere": ("all", "monthly", None),
            "cloudflare": ("all", "utc_midnight", None),
            "modelscope": ("all", "utc_midnight", 2),
        }
        for prov, (fmode, rpol, conc) in expected.items():
            pol = policy.get_provider_policy(prov)
            self.assertEqual(pol.get("free_mode"), fmode, prov)
            self.assertEqual(pol.get("reset_policy"), rpol, prov)
            self.assertEqual(pol.get("concurrency"), conc, prov)
            self.assertTrue(policy.is_auto_managed_provider(prov), prov)
        for prov in ("ollama-cloud", "cerebras", "sambanova", "huggingface", "ovhcloud", "openrouter_paid"):
            pol = policy.get_provider_policy(prov)
            self.assertEqual(pol.get("free_mode"), "paid", prov)
            self.assertFalse(policy.is_auto_managed_provider(prov), prov)
        self.assertNotIn("github-models", policy.PROVIDER_POLICIES)
        self.assertNotIn("github-models", policy.FREE_TIER_PROVIDERS)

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
        for p in ("nvidia", "gemini", "requesty", "mistral", "vercel", "my-local", "custom-free"):
            self.assertIn(p, managed)
        self.assertNotIn("ollama-cloud", managed)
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
            mock.patch("opencode_catalog.get_go_models", return_value={}),
            mock.patch("benchmarks.refresh_public_benchmarks", return_value={}),
            mock.patch("benchmarks.lookup_public_scores", return_value={}),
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
            mock.patch("opencode_catalog.get_go_models", return_value={}),
            mock.patch("benchmarks.refresh_public_benchmarks", return_value={}),
            mock.patch("benchmarks.lookup_public_scores", return_value={}),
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

    def test_vercel_qualification_discovers_models_beyond_top_portfolio(self) -> None:
        oc_data = {
            "provider": {
                "vercel": {
                    "options": {"baseURL": "https://ai-gateway.vercel.sh/v1", "apiKey": "fake"},
                    "models": {},
                }
            }
        }
        catalogs: dict[str, dict[str, dict]] = {"vercel": {}}
        # 50 cheap models (prices lowered so they outrank the Muse models in the
        # top-16 portfolio; see adaptation note) filling the portfolio
        for i in range(50):
            mid = f"cheap/vendor-{i:02d}a"
            catalogs["vercel"][mid] = {
                "id": mid,
                "tags": ["tool-use"],
                "pricing": {"input": "0.02", "output": "0.05"},
            }
        # Eligible Vercel models ranked outside the top-16 portfolio (real prices)
        catalogs["vercel"]["meta/muse-glimmer-1.5"] = {
            "id": "meta/muse-glimmer-1.5",
            "tags": ["tool-use"],
            "pricing": {"input": "0.30", "output": "1.20"},
        }
        catalogs["vercel"]["meta/muse-glimmer-30b"] = {
            "id": "meta/muse-glimmer-30b",
            "tags": ["tool-use"],
            "pricing": {"input": "0.35", "output": "1.50"},
        }
        # Unpriced entries must stay excluded (require_priced_catalog=True)
        catalogs["vercel"]["auto"] = {"id": "auto"}
        catalogs["vercel"]["meta/unpriced-model"] = {"id": "meta/unpriced-model"}

        # Sanity: the top-16 portfolio excludes the two Muse models
        portfolio = pricing.select_credit_pool_candidates(
            "vercel", catalogs["vercel"], oc_provider=oc_data["provider"]["vercel"], max_candidates=16
        )
        portfolio_ids = [c["model_id"] for c in portfolio]
        self.assertNotIn("meta/muse-glimmer-1.5", portfolio_ids)
        self.assertNotIn("meta/muse-glimmer-30b", portfolio_ids)

        attempted: list[str] = []

        def _fake_q(_client, mid):
            attempted.append(mid)
            return "qualified", "ok", {"overall": 82.0}

        with (
            mock.patch.object(qualify, "load_candidate_cache", return_value={}),
            mock.patch.object(qualify, "save_candidate_cache"),
            mock.patch("opencode_catalog.get_go_models", return_value={}),
            mock.patch("benchmarks.refresh_public_benchmarks", return_value={}),
            mock.patch("benchmarks.lookup_public_scores", return_value={}),
            mock.patch.object(qualify, "qualify_http_candidate", side_effect=_fake_q),
            mock.patch.object(qualify, "qualify_opencode_candidate", side_effect=AssertionError("no opencode")),
        ):
            q_http, _, _ = catalog._qualify_new_candidates(
                opencode_data=oc_data,
                catalogs=catalogs,
                errors={},
                zen_live=[],
                env_models={},
                max_qualify=60,
                dry_run=False,
                providers_filter={"vercel"},
            )
        seen = {m for _, m, _, _ in q_http}
        self.assertIn("meta/muse-glimmer-1.5", seen)
        self.assertIn("meta/muse-glimmer-30b", seen)
        self.assertNotIn("auto", attempted)
        self.assertNotIn("meta/unpriced-model", attempted)
        self.assertEqual(len(q_http), 52)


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


class TestCreditPoolPolicyAndProtectionInvariants(unittest.TestCase):
    """Area 1: declarative credit-pool policies and strict protection of legacy $0 pools."""

    def test_builtin_credit_pool_policies(self) -> None:
        expected = {
            "vercel": (5.0, "rolling_30d", "/credits"),
            "tokenlab": (5.0, "header", ""),
            "amd-radeon": (10.0, "daily", ""),
        }
        for prov, (pool_usd, reset_policy, endpoint) in expected.items():
            pol = policy.get_provider_policy(prov)
            self.assertEqual(pol.get("free_mode"), "credit_pool", prov)
            self.assertEqual(pol.get("credit_pool_usd"), pool_usd, prov)
            self.assertEqual(pol.get("credit_reset_policy"), reset_policy, prov)
            self.assertEqual(pol.get("credits_endpoint"), endpoint, prov)
            self.assertTrue(policy.is_credit_pool_provider(prov), prov)
            cfg = policy.get_credit_pool_config(prov)
            self.assertEqual(cfg["credit_pool_usd"], pool_usd, prov)
            self.assertEqual(cfg["credit_reset_policy"], reset_policy, prov)
            self.assertEqual(cfg["credits_endpoint"], endpoint, prov)
        self.assertTrue(policy.get_provider_policy("vercel").get("require_priced_catalog"))

    def test_custom_credit_pool_provider_overrides(self) -> None:
        oc_provider = {
            "freeRouter": {
                "free_mode": "credit_pool",
                "credit_pool_usd": 20.0,
                "credit_reset_policy": "rolling_30d",
                "max_normal_turn_usd": 0.02,
            }
        }
        self.assertTrue(policy.is_credit_pool_provider("my-credit-gw", oc_provider))
        pol = policy.get_provider_policy("my-credit-gw", oc_provider)
        self.assertEqual(pol.get("credit_pool_usd"), 20.0)
        self.assertEqual(pol.get("credit_reset_policy"), "rolling_30d")
        self.assertEqual(pol.get("max_normal_turn_usd"), 0.02)
        cfg = policy.get_credit_pool_config("my-credit-gw", oc_provider)
        self.assertEqual(cfg["credit_pool_usd"], 20.0)
        self.assertEqual(cfg["credit_reset_policy"], "rolling_30d")
        self.assertEqual(cfg["max_normal_turn_usd"], 0.02)
        self.assertAlmostEqual(cfg["max_burn_turn_usd"], max(0.02, policy.DEFAULT_CREDIT_POOL_MAX_BURN_TURN_USD))

    def test_protected_zero_cost_providers_are_never_credit_pool(self) -> None:
        fake_credit_pool = {"freeRouter": {"free_mode": "credit_pool", "credit_pool_usd": 99.0}}
        self.assertEqual(policy.get_provider_policy("infron").get("free_mode"), "tag")
        self.assertIn("infron", policy.ZERO_COST_FREE_ONLY_PROVIDERS)
        self.assertEqual(policy.get_provider_policy("openrouter").get("free_mode"), "tag")
        self.assertEqual(policy.get_provider_policy("requesty").get("free_mode"), "zero_price")
        self.assertTrue(policy.get_provider_policy("requesty").get("zero_cost_only"))

        for prov in ("infron", "openrouter", "openrouter_paid", "requesty"):
            self.assertFalse(policy.is_credit_pool_provider(prov), prov)
            self.assertFalse(policy.is_credit_pool_provider(prov, fake_credit_pool), prov)
            self.assertFalse(common.is_credit_pool_provider(prov, fake_credit_pool), prov)

        mock_oc = {
            "requesty": {"models": {"anthropic/claude-opus-4": {"cost": {"input": 15, "output": 75}}}},
        }
        with mock.patch.object(server, "load_opencode_providers", return_value=mock_oc):
            # Infron: :free only, non-:free blocked
            self.assertTrue(server._is_zero_cost_allowed("infron", "vendor/model:free", {}))
            self.assertFalse(server._is_zero_cost_allowed("infron", "vendor/model", {}))
            # OpenRouter: :free allowed, non-:free blocked unless allowlisted
            self.assertTrue(server._is_zero_cost_allowed("openrouter", "vendor/model:free", {}))
            self.assertFalse(server._is_zero_cost_allowed("openrouter", "anthropic/claude-opus-4", {}))
            self.assertTrue(
                server._is_zero_cost_allowed(
                    "openrouter",
                    "anthropic/claude-opus-4",
                    {"DEEPSEEK_OPENROUTER_PAID_ALLOWLIST": "anthropic/claude-opus-4"},
                )
            )
            # Requesty: any non-$0 model blocked
            self.assertTrue(server._is_zero_cost_allowed("requesty", "google/gemma-4-31b-it", {}))
            self.assertFalse(server._is_zero_cost_allowed("requesty", "anthropic/claude-opus-4", {}))


class TestCreditPoolPacingAndLiveRefresh(unittest.TestCase):
    """Area 2: unified linear pacing, cycle management, live /credits refresh, and 403 healing."""

    @staticmethod
    def _entry(balance: float, limit: float, started_at: float, reset_at: float) -> dict:
        return {
            "provider": "vercel",
            "limit_usd": limit,
            "balance_usd": balance,
            "used_usd": max(0.0, limit - balance),
            "cycle_started_at": started_at,
            "cycle_reset_at": reset_at,
        }

    def test_compute_credit_pool_pacing_all_modes_all_reset_policies(self) -> None:
        day = 86400.0
        now = 1_760_000_000.0
        cases = [
            # (provider, now, balance, limit, cycle_started_at, cycle_reset_at, expected_mode)
            ("vercel", now, 0.10, 5.0, now - 10 * day, now + 20 * day, "hard_block"),
            ("vercel", now, 2.00, 5.0, now - 10 * day, now + 20 * day, "conserve"),
            ("vercel", now, 4.00, 5.0, now - 10 * day, now + 20 * day, "normal"),
            ("vercel", now, 1.50, 5.0, now - 28 * day, now + 2 * day, "burn"),
            ("vercel", now, 3.00, 5.0, now - 29 * day, now + 1 * day, "burn_heavy"),
            ("tokenlab", now, 0.10, 5.0, now - 1 * day, now + 29 * day, "hard_block"),
            ("tokenlab", now, 3.00, 5.0, now - 1 * day, now + 29 * day, "conserve"),
            ("tokenlab", now, 4.70, 5.0, now - 1 * day, now + 29 * day, "normal"),
            ("tokenlab", now, 1.50, 5.0, now - 28 * day, now + 2 * day, "burn"),
            ("tokenlab", now, 4.00, 5.0, now - 29 * day, now + 1 * day, "burn_heavy"),
        ]
        # AMD Radeon has a daily reset: anchor `now` to specific UTC hours of the same day.
        base_day = 1_760_000_000.0 - (1_760_000_000.0 % day)
        for hour, balance, limit, expected_mode in (
            (12, 0.10, 10.0, "hard_block"),
            (12, 3.00, 10.0, "conserve"),
            (12, 8.00, 10.0, "normal"),
            (20, 8.00, 10.0, "burn"),
            (22, 7.00, 10.0, "burn_heavy"),
        ):
            now_d = base_day + hour * 3600.0
            reset_d = quota._next_utc_midnight_ts(now_d)
            cases.append(("amd-radeon", now_d, balance, limit, reset_d - day, reset_d, expected_mode))

        for prov, ts, bal, lim, started, reset, mode in cases:
            with self.subTest(provider=prov, mode=mode):
                pol = policy.get_credit_pool_config(prov)
                cp = quota.compute_credit_pool_pacing(
                    self._entry(bal, lim, started, reset), pol, ts
                )
                self.assertEqual(cp["mode"], mode, cp.get("reason"))
                self.assertTrue(cp["is_credit_pool"])
                self.assertEqual(cp["reset_policy"], pol["credit_reset_policy"])
                self.assertAlmostEqual(cp["balance_usd"], bal)
                if mode == "hard_block":
                    self.assertTrue(cp["hard_block"])
                    self.assertTrue(cp["demote_primary"])
                elif mode == "conserve":
                    self.assertTrue(cp["pace_limited"])
                    self.assertTrue(cp["demote_primary"])
                    self.assertEqual(cp["rank"], 1)
                elif mode == "normal":
                    self.assertFalse(cp["hard_block"])
                    self.assertFalse(cp["pace_limited"])
                    self.assertEqual(cp["rank"], 0)
                elif mode == "burn":
                    self.assertTrue(cp["unlock_burn"])
                    self.assertFalse(cp["unlock_heavy"])
                    self.assertEqual(cp["rank"], -1)
                elif mode == "burn_heavy":
                    self.assertTrue(cp["unlock_burn"])
                    self.assertTrue(cp["unlock_heavy"])
                    self.assertEqual(cp["rank"], -1)

    def test_refresh_credit_pools_cycle_lifecycle_and_403_auto_heal(self) -> None:
        now = 1_760_000_000.0
        ocp = {"vercel": {"options": {"baseURL": "https://ai-gateway.vercel.sh/v1", "apiKey": "vck_live_unit_test"}}}
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "quota-state.json"
            lp = Path(td) / ".quota-state.lock"
            # Seed a stale poisoned vercel 403 block from headers.
            sp.write_text(
                json.dumps({"headers": {"vercel": {"status_code": 403, "reason": "http 403 card/activation required", "mode": "conserve", "updated_at": now}}, "credit_pools": {}}),
                encoding="utf-8",
            )
            responses = iter([
                {"balance": 4.2, "total_used": 0.8, "limit": 5.0},
                {"balance": 3.6, "total_used": 1.4, "limit": 5.0},
                {"balance": 4.7, "total_used": 0.3, "limit": 5.0},  # total_used drops -> cycle reset
                {"balance": 5.0, "total_used": 1.4, "limit": 6.4},  # balance jumps up -> cycle reset
            ])
            with (
                mock.patch.object(quota, "_http_get_json", side_effect=lambda *a, **kw: next(responses)),
                mock.patch.object(quota.time, "time", return_value=now),
            ):
                quota.refresh_credit_pools(force=True, state_path=sp, lock_path=lp, opencode_providers=ocp)
                snap = json.loads(sp.read_text(encoding="utf-8"))
                first = snap["credit_pools"]["vercel"]
                self.assertGreater(first["cycle_started_at"], 0.0)
                self.assertEqual(first["cycle_reset_at"], first["cycle_started_at"] + quota.CREDIT_POOL_ROLLING_CYCLE_S)
                self.assertAlmostEqual(first["balance_usd"], 4.2)
                self.assertAlmostEqual(first["used_usd"], 0.8)
                # Poisoned 403 block auto-healed when live balance > floor
                self.assertEqual(snap["headers"]["vercel"]["status_code"], 200)
                self.assertEqual(snap["headers"]["vercel"]["reason"], "ok (credits active)")

                with mock.patch.object(quota.time, "time", return_value=now + 3600.0):
                    quota.refresh_credit_pools(force=True, state_path=sp, lock_path=lp, opencode_providers=ocp)
                snap2 = json.loads(sp.read_text(encoding="utf-8"))
                second = snap2["credit_pools"]["vercel"]
                self.assertEqual(second["cycle_started_at"], first["cycle_started_at"])
                self.assertAlmostEqual(second["used_usd"], 1.4)

                with mock.patch.object(quota.time, "time", return_value=now + 7200.0):
                    quota.refresh_credit_pools(force=True, state_path=sp, lock_path=lp, opencode_providers=ocp)
                snap3 = json.loads(sp.read_text(encoding="utf-8"))
                third = snap3["credit_pools"]["vercel"]
                self.assertEqual(third["cycle_started_at"], now + 7200.0)
                self.assertAlmostEqual(third["used_usd"], 0.3)

                with mock.patch.object(quota.time, "time", return_value=now + 10800.0):
                    quota.refresh_credit_pools(force=True, state_path=sp, lock_path=lp, opencode_providers=ocp)
                snap4 = json.loads(sp.read_text(encoding="utf-8"))
                fourth = snap4["credit_pools"]["vercel"]
                self.assertEqual(fourth["cycle_started_at"], now + 10800.0)
                self.assertAlmostEqual(fourth["balance_usd"], 5.0)
                self.assertAlmostEqual(fourth["used_usd"], 1.4)

    def test_record_response_headers_vercel_model_only_vs_account_wide_403(self) -> None:
        now = 1_760_000_000.0
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "quota-state.json"
            lp = Path(td) / ".quota-state.lock"
            sp.write_text(
                json.dumps({"headers": {}, "credit_pools": {"vercel": {"balance_usd": 3.0, "limit_usd": 5.0, "used_usd": 2.0}}}),
                encoding="utf-8",
            )
            rate_headers = {"x-ratelimit-limit-rpm": "15", "x-ratelimit-remaining-rpm": "14"}
            # Model-only 403 must NOT hard-block the provider
            quota.record_response_headers(
                "vercel", rate_headers, status_code=403,
                error_body='{"error":{"message":"Free tier users do not have access to this model."}}',
                state_path=sp, lock_path=lp, now=now,
            )
            snap = json.loads(sp.read_text(encoding="utf-8"))
            hdr = snap["headers"]["vercel"]
            self.assertFalse(hdr.get("account_wide_403"))
            self.assertFalse(quota.compute_header_pacing(hdr, now + 5.0)["hard_block"])

            # Explicit account/card 403 MUST hard-block
            quota.record_response_headers(
                "vercel", rate_headers, status_code=403, error_body="Valid credit card required",
                state_path=sp, lock_path=lp, now=now + 10.0,
            )
            snap2 = json.loads(sp.read_text(encoding="utf-8"))
            hdr2 = snap2["headers"]["vercel"]
            self.assertTrue(hdr2.get("account_wide_403"))
            self.assertTrue(quota.compute_header_pacing(hdr2, now + 15.0)["hard_block"])

            # HTTP 200 auto-clears the block
            quota.record_response_headers(
                "vercel", {}, status_code=200,
                state_path=sp, lock_path=lp, now=now + 20.0,
            )
            snap3 = json.loads(sp.read_text(encoding="utf-8"))
            hdr3 = snap3["headers"]["vercel"]
            self.assertEqual(hdr3.get("status_code"), 200)
            self.assertFalse(quota.compute_header_pacing(hdr3, now + 25.0)["hard_block"])


class TestPriceDiscountTrackerAndValueSelection(unittest.TestCase):
    """Area 3: live price tracking, value-per-dollar model selection, and opencode.json cost sync."""

    def test_record_catalog_prices_events_and_persistence(self) -> None:
        now = 1_760_000_000.0
        with tempfile.TemporaryDirectory() as td:
            hp = Path(td) / "price-history.json"
            pricing.save_price_history(
                {
                    "version": 1,
                    "updated_at": now - 3600.0,
                    "models": {
                        "vercel/cheap/drop-model": {
                            "provider": "vercel", "model_id": "cheap/drop-model",
                            "input_per_mtok": 1.0, "output_per_mtok": 4.0,
                            "turn_cost_usd": 0.014, "baseline_turn_cost_usd": 0.014,
                            "discount_pct": 0.0, "is_zero_promo": False,
                            "last_change_at": now - 3600.0, "updated_at": now - 3600.0,
                        },
                        "vercel/cheap/promo-model": {
                            "provider": "vercel", "model_id": "cheap/promo-model",
                            "input_per_mtok": 0.5, "output_per_mtok": 2.0,
                            "turn_cost_usd": 0.007, "baseline_turn_cost_usd": 0.007,
                            "discount_pct": 0.0, "is_zero_promo": False,
                            "last_change_at": now - 3600.0, "updated_at": now - 3600.0,
                        },
                        "vercel/cheap/hike-model": {
                            "provider": "vercel", "model_id": "cheap/hike-model",
                            "input_per_mtok": 0.25, "output_per_mtok": 0.95,
                            "turn_cost_usd": 0.003425, "baseline_turn_cost_usd": 0.003425,
                            "discount_pct": 0.0, "is_zero_promo": False,
                            "last_change_at": now - 3600.0, "updated_at": now - 3600.0,
                        },
                        "vercel/cheap/promo-end-model": {
                            "provider": "vercel", "model_id": "cheap/promo-end-model",
                            "input_per_mtok": 0.0, "output_per_mtok": 0.0,
                            "turn_cost_usd": 0.0, "baseline_turn_cost_usd": 0.01,
                            "discount_pct": 100.0, "is_zero_promo": True,
                            "last_change_at": now - 3600.0, "updated_at": now - 3600.0,
                        },
                    },
                    "events": [],
                },
                hp,
            )
            catalogs = {
                "vercel": {
                    "cheap/drop-model": {"pricing": {"input": 0.5, "output": 2.0}},
                    "cheap/promo-model": {"pricing": {"input": 0, "output": 0}},
                    "cheap/hike-model": {"pricing": {"input": 0.6, "output": 2.4}},
                    "cheap/promo-end-model": {"pricing": {"input": 0.3, "output": 1.2}},
                }
            }
            report = pricing.record_catalog_prices(catalogs, now=now, history_path=hp)
            self.assertEqual(
                report["invalidate_cache_labels"],
                ["vercel/cheap/drop-model", "vercel/cheap/promo-model"],
            )
            self.assertEqual(
                report["demote_labels"],
                ["vercel/cheap/hike-model", "vercel/cheap/promo-end-model"],
            )
            self.assertEqual(
                sorted(e["kind"] for e in report["drops"]), ["price_drop", "zero_promo"]
            )
            self.assertEqual(sorted(e["kind"] for e in report["hikes"]), ["price_hike", "price_hike"])
            self.assertTrue(hp.is_file())
            hist = pricing.load_price_history(hp)
            self.assertGreaterEqual(hist["models"]["vercel/cheap/drop-model"]["discount_pct"], 20.0)
            self.assertTrue(hist["models"]["vercel/cheap/promo-model"]["is_zero_promo"])
            recent = pricing.get_recent_price_events(now=now, history_path=hp)
            self.assertEqual(len(recent["drops"]), 2)
            self.assertEqual(len(recent["hikes"]), 2)
            self.assertIn("vercel", pricing.get_recent_price_events(provider="vercel", now=now, history_path=hp)["drops"][0]["label"])

    def test_select_credit_pool_candidates_ranking_tiers_and_filters(self) -> None:
        raw_catalog = {
            "zero/free-fast": {"pricing": {"input": 0, "output": 0}, "tags": ["tool-use"], "context_length": 200_000},
            "ultra/glm-4.7-flashx": {"pricing": {"input": 0.06, "output": 0.40}, "tags": ["tool-use"], "context_length": 256_000},
            "normal/deepseek-v3.1": {"pricing": {"input": 0.25, "output": 0.95}, "tags": ["tool-use"]},
            "normal/pricey-model": {"pricing": {"input": 0.50, "output": 2.00}, "tags": ["tool-use"]},
            "burn/gpt-5": {"pricing": {"input": 2, "output": 8}, "tags": ["tool-use"]},
            "expensive/claude-opus-4": {"pricing": {"input": 15, "output": 75}, "tags": ["tool-use"]},
            "deprecated/old-model": {"pricing": {"input": 0.01, "output": 0.02}, "deprecated": True, "tags": ["tool-use"]},
            "embedding/text-embedding": {"type": "embedding", "pricing": {"input": 0, "output": 0}, "tags": ["tool-use"]},
            "no-tools/chat-only": {"pricing": {"input": 0, "output": 0}, "tags": ["chat"]},
        }
        profiles = {
            "vercel/normal/deepseek-v3.1": {"status": "active", "samples": 5, "overall": 82.0, "coding": 80.0},
            "vercel/normal/pricey-model": {"status": "active", "samples": 5, "overall": 82.0, "coding": 80.0},
            "vercel/burn/gpt-5": {"status": "active", "samples": 5, "overall": 94.0, "coding": 94.0},
            "vercel/ultra/glm-4.7-flashx": {"status": "active", "samples": 5, "overall": 65.0, "coding": 65.0},
        }
        discounted_history = {
            "models": {
                "vercel/normal/deepseek-v3.1": {"discount_pct": 40.0, "is_zero_promo": False},
            }
        }
        selected = pricing.select_credit_pool_candidates(
            "vercel", raw_catalog, rolling_profiles=profiles,
            price_history=discounted_history, public_cache={},
        )
        labels = [c["label"] for c in selected]
        forbidden = (
            "vercel/expensive/claude-opus-4",
            "vercel/deprecated/old-model",
            "vercel/embedding/text-embedding",
            "vercel/no-tools/chat-only",
        )
        for lbl in forbidden:
            self.assertNotIn(lbl, labels)
        tiers = {c["tier"] for c in selected}
        self.assertTrue({"zero", "ultra_cheap", "normal", "burn"}.issubset(tiers), tiers)
        by_label = {c["label"]: c for c in selected}
        # Cheaper equal-quality model wins within normal tier (quality per dollar)
        self.assertLess(labels.index("vercel/normal/deepseek-v3.1"), labels.index("vercel/normal/pricey-model"))
        # Discounted model receives a value-score boost
        no_discount = pricing.select_credit_pool_candidates(
            "vercel", raw_catalog, rolling_profiles=profiles, price_history={}, public_cache={},
        )
        nd_by_label = {c["label"]: c for c in no_discount}
        self.assertGreater(
            by_label["vercel/normal/deepseek-v3.1"]["value_score"],
            nd_by_label["vercel/normal/deepseek-v3.1"]["value_score"],
        )

    def test_sync_free_configs_cost_writeback_cache_invalidation_and_hike_drop(self) -> None:
        now = 1_760_000_000.0
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            oc_path = td_path / "opencode.json"
            cordis_path = td_path / "cordis.patch.yml"
            env_path = td_path / "free-router.env"
            routes_path = td_path / "routes.ts"
            dyn_path = td_path / "dynamic-routes.json"
            hp = td_path / "price-history.json"
            cp = td_path / "candidate-cache.json"

            pricing.save_price_history(
                {
                    "version": 1,
                    "updated_at": now - 3600.0,
                    "models": {
                        "vercel/cheap/drop-model": {
                            "provider": "vercel", "model_id": "cheap/drop-model",
                            "input_per_mtok": 1.0, "output_per_mtok": 4.0,
                            "turn_cost_usd": 0.014, "baseline_turn_cost_usd": 0.014,
                            "discount_pct": 0.0, "is_zero_promo": False,
                            "last_change_at": now - 3600.0, "updated_at": now - 3600.0,
                        },
                        "vercel/cheap/cost-model": {
                            "provider": "vercel", "model_id": "cheap/cost-model",
                            "input_per_mtok": 1.0, "output_per_mtok": 4.0,
                            "turn_cost_usd": 0.014, "baseline_turn_cost_usd": 0.014,
                            "discount_pct": 0.0, "is_zero_promo": False,
                            "last_change_at": now - 3600.0, "updated_at": now - 3600.0,
                        },
                        "vercel/cheap/hike-model": {
                            "provider": "vercel", "model_id": "cheap/hike-model",
                            "input_per_mtok": 0.25, "output_per_mtok": 0.95,
                            "turn_cost_usd": 0.003425, "baseline_turn_cost_usd": 0.003425,
                            "discount_pct": 0.0, "is_zero_promo": False,
                            "last_change_at": now - 3600.0, "updated_at": now - 3600.0,
                        },
                    },
                    "events": [],
                },
                hp,
            )
            qualify.save_candidate_cache(
                {
                    "vercel/cheap/drop-model": {"status": "rejected_http", "reason": "http 403"},
                    "vercel/cheap/keep-qualified": {"status": "qualified"},
                },
                path=cp,
            )
            oc_path.write_text("{}", encoding="utf-8")
            opencode_data = {
                "provider": {
                    "vercel": {
                        "options": {"baseURL": "https://ai-gateway.vercel.sh/v1", "apiKey": "vck_unit_test"},
                        "models": {
                            "cheap/cost-model": {"name": "Cost Model"},
                            "cheap/hike-model": {"name": "Hiked Model"},
                        },
                    }
                }
            }
            catalogs = {
                "vercel": {
                    "cheap/drop-model": {"pricing": {"input": 0.5, "output": 2.0}},
                    "cheap/cost-model": {"pricing": {"input": 0.25, "output": 0.95}},
                    "cheap/hike-model": {"pricing": {"input": 5, "output": 25}},
                }
            }
            env_models = {"VERCEL_FREE_MODELS": ["vercel/cheap/hike-model"]}
            fake_pricing = SimpleNamespace(
                record_catalog_prices=functools.partial(pricing.record_catalog_prices, history_path=hp),
                estimate_turn_cost_usd=pricing.estimate_turn_cost_usd,
                load_price_history=lambda: pricing.load_price_history(hp),
                select_credit_pool_candidates=pricing.select_credit_pool_candidates,
            )
            orig_load_cache = qualify.load_candidate_cache
            orig_save_cache = qualify.save_candidate_cache
            with (
                mock.patch.object(catalog, "OPENCODE_JSON", oc_path),
                mock.patch.object(catalog, "CORDIS_YML", cordis_path),
                mock.patch.object(catalog, "ENV_FILE", env_path),
                mock.patch.object(catalog, "ROUTES_TS", routes_path),
                mock.patch.object(catalog, "DYNAMIC_ROUTES_JSON", dyn_path),
                mock.patch.object(catalog, "ds_pricing", fake_pricing),
                mock.patch.object(qualify, "load_candidate_cache", side_effect=lambda *a, **kw: orig_load_cache(path=cp)),
                mock.patch.object(qualify, "save_candidate_cache", side_effect=lambda d, *a, **kw: orig_save_cache(d, path=cp)),
                mock.patch.object(optimize, "load_history", return_value={}),
                mock.patch.object(catalog, "_load_go_models_for_sync", return_value={}),
                mock.patch.object(catalog, "_qualify_new_candidates", return_value=([], [], [])),
                mock.patch.object(catalog.routes_sync, "align_routes_with_opencode"),
            ):
                changes = catalog._sync_free_configs(
                    opencode_data=opencode_data,
                    cordis_header="",
                    cordis_docs=[],
                    catalogs=catalogs,
                    errors={},
                    zen_live=[],
                    env_models=env_models,
                    dry_run=False,
                )

            saved = json.loads(oc_path.read_text(encoding="utf-8"))
            models = saved["provider"]["vercel"]["models"]
            self.assertEqual(models["cheap/cost-model"]["cost"], {"input": 0.25, "output": 0.95})
            self.assertNotIn("cheap/hike-model", models)
            self.assertNotIn("vercel/cheap/hike-model", env_models["VERCEL_FREE_MODELS"])
            self.assertTrue(any("PRICE DROP" in c for c in changes))
            self.assertTrue(any("PRICE HIKE DROP" in c and "cheap/hike-model" in c for c in changes))
            cache_after = qualify.load_candidate_cache(path=cp)
            self.assertNotIn("vercel/cheap/drop-model", cache_after)
            self.assertIn("vercel/cheap/keep-qualified", cache_after)


class TestDynamicBudgetAwareGuardAndPaceAwareRouting(unittest.TestCase):
    """Area 4: server-side per-model credit-pool budget guard and router pacing-aware plans."""

    VERCEL_MODELS = {
        "stealth/glyph-cluster": {"free": True},
        "zai/glm-4.7-flashx": {"cost": {"input": 0.06, "output": 0.40}},
        "deepseek/deepseek-v3.1": {"cost": {"input": 0.25, "output": 0.95}},
        "openai/gpt-5": {"cost": {"input": 2, "output": 8}},
        "anthropic/claude-opus-4": {"cost": {"input": 15, "output": 75}},
    }

    @classmethod
    def _oc_providers(cls) -> dict:
        return {
            "vercel": {
                "options": {"baseURL": "https://ai-gateway.vercel.sh/v1", "apiKey": "vck_unit_test"},
                "models": cls.VERCEL_MODELS,
            },
            "requesty": {
                "options": {"baseURL": "https://router.eu.requesty.ai/v1", "apiKey": "rqsty_unit_test"},
                "models": {"google/gemma-4-31b-it": {"cost": {"input": 0, "output": 0}}},
            },
        }

    @staticmethod
    def _pool_snapshot(mode: str, now: float) -> dict:
        day = 86400.0
        scenarios = {
            "normal": (4.00, now - 10 * day, now + 20 * day),
            "conserve": (2.00, now - 10 * day, now + 20 * day),
            "conserve_tight": (0.65, now - 10 * day, now + 20 * day),
            "burn": (1.50, now - 28 * day, now + 2 * day),
            "burn_heavy": (3.00, now - 29 * day, now + 1 * day),
            "hard_block": (0.10, now - 10 * day, now + 20 * day),
        }
        balance, started, reset = scenarios[mode]
        return {
            "credit_pools": {
                "vercel": {
                    "provider": "vercel",
                    "limit_usd": 5.0,
                    "balance_usd": balance,
                    "used_usd": round(5.0 - balance, 4),
                    "cycle_started_at": started,
                    "cycle_reset_at": reset,
                    "fetched_at": now,
                    "source": "credits_endpoint",
                }
            }
        }

    def test_server_dynamic_credit_pool_model_guard_all_modes(self) -> None:
        now = time.time()
        with (
            mock.patch.object(server, "load_opencode_providers", return_value=self._oc_providers()),
            mock.patch.object(pricing, "get_cached_model_pricing", return_value=None),
        ):
            def allowed(mode: str, mid: str) -> tuple[bool, str]:
                q_snap = self._pool_snapshot(mode, now)
                return server._is_credit_pool_model_allowed(
                    "vercel", mid, {}, quota_snapshot=q_snap
                )

            # normal: $0 + value models allowed; burn-tier and expensive blocked; unpriced fails closed
            self.assertEqual(allowed("normal", "stealth/glyph-cluster"), (True, "zero_cost"))
            self.assertTrue(allowed("normal", "zai/glm-4.7-flashx")[0])
            self.assertTrue(allowed("normal", "deepseek/deepseek-v3.1")[0])
            self.assertFalse(allowed("normal", "openai/gpt-5")[0])
            self.assertFalse(allowed("normal", "anthropic/claude-opus-4")[0])
            self.assertEqual(allowed("normal", "unknown/unpriced"), (False, "unpriced_credit_pool_model"))
            # _is_zero_cost_allowed must delegate to the same dynamic guard
            self.assertFalse(
                server._is_zero_cost_allowed(
                    "vercel", "openai/gpt-5", {}, quota_snapshot=self._pool_snapshot("normal", now)
                )
            )

            # conserve ($2.00 over 20d -> $0.0925/d -> affordable_turn_usd ~$0.00617):
            # value models stay affordable while expensive burn-tier models remain blocked
            self.assertTrue(allowed("conserve", "stealth/glyph-cluster")[0])
            self.assertTrue(allowed("conserve", "zai/glm-4.7-flashx")[0])
            self.assertTrue(allowed("conserve", "deepseek/deepseek-v3.1")[0])
            self.assertFalse(allowed("conserve", "openai/gpt-5")[0])

            # tight conserve ($0.65 over 20d -> $0.025/d < $0.03 -> $0.002/turn floor):
            # only $0 and ultra-cheap (<= $0.002/turn) allowed
            self.assertTrue(allowed("conserve_tight", "stealth/glyph-cluster")[0])
            self.assertTrue(allowed("conserve_tight", "zai/glm-4.7-flashx")[0])
            self.assertFalse(allowed("conserve_tight", "deepseek/deepseek-v3.1")[0])
            self.assertFalse(allowed("conserve_tight", "openai/gpt-5")[0])

            # burn / burn_heavy: unlock burn tier, still reject $15/$75 Opus
            for mode in ("burn", "burn_heavy"):
                self.assertTrue(allowed(mode, "openai/gpt-5")[0], mode)
                self.assertTrue(allowed(mode, "deepseek/deepseek-v3.1")[0], mode)
                self.assertFalse(allowed(mode, "anthropic/claude-opus-4")[0], mode)

            # hard_block: block all non-$0 models, still allow $0
            self.assertTrue(allowed("hard_block", "stealth/glyph-cluster")[0])
            self.assertFalse(allowed("hard_block", "zai/glm-4.7-flashx")[0])
            self.assertFalse(allowed("hard_block", "deepseek/deepseek-v3.1")[0])
            self.assertFalse(allowed("hard_block", "openai/gpt-5")[0])

    def test_router_plan_and_claim_first_conserve_burn_and_hard_block(self) -> None:
        now = time.time()
        primaries = [
            "requesty/google/gemma-4-31b-it",
            "vercel/stealth/glyph-cluster",
            "vercel/deepseek/deepseek-v3.1",
            "vercel/zai/glm-4.7-flashx",
            "vercel/openai/gpt-5",
        ]
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "router-state.json"
            lp = Path(td) / ".router-state.lock"

            def run_plan(mode: str) -> tuple[list[tuple[str, bool, bool]], str | None]:
                return router.plan_and_claim_first(
                    primaries, [], {},
                    state_path=sp, lock_path=lp, now=now,
                    quota_snapshot=self._pool_snapshot(mode, now),
                    oc_providers=self._oc_providers(),
                )

            conserve_plan, conserve_claimed = run_plan("conserve")
            labels = [p[0] for p in conserve_plan]
            self.assertNotIn("vercel/openai/gpt-5", labels)
            # $0 providers lead ahead of demoted affordable credit-pool models
            self.assertIn("requesty/google/gemma-4-31b-it", labels[:2])
            self.assertIn("vercel/stealth/glyph-cluster", labels[:2])
            self.assertGreater(labels.index("vercel/zai/glm-4.7-flashx"), labels.index("requesty/google/gemma-4-31b-it"))
            self.assertFalse(conserve_plan[labels.index("vercel/zai/glm-4.7-flashx")][1])
            self.assertNotEqual(conserve_claimed, "vercel/zai/glm-4.7-flashx")

            sp.unlink(missing_ok=True)
            tight_plan, tight_claimed = run_plan("conserve_tight")
            tight_labels = [p[0] for p in tight_plan]
            self.assertNotIn("vercel/deepseek/deepseek-v3.1", tight_labels)
            self.assertNotIn("vercel/openai/gpt-5", tight_labels)
            self.assertIn("vercel/zai/glm-4.7-flashx", tight_labels)
            self.assertNotEqual(tight_claimed, "vercel/zai/glm-4.7-flashx")

            burn_plan, burn_claimed = run_plan("burn")
            burn_primaries = [p[0] for p in burn_plan if p[1]]
            self.assertIn("vercel/openai/gpt-5", burn_primaries)
            self.assertIn("vercel/zai/glm-4.7-flashx", burn_primaries)
            # rank=-1 promotes credit-pool models ahead of rank-0 $0 providers
            self.assertTrue(burn_claimed and burn_claimed.startswith("vercel/"), burn_plan)
            self.assertEqual(burn_primaries[0], burn_claimed)

            # Reset router state so earlier claims don't affect hard_block ranking
            sp.unlink(missing_ok=True)
            hard_plan, hard_claimed = run_plan("hard_block")
            hard_labels = [p[0] for p in hard_plan]
            self.assertNotIn("vercel/deepseek/deepseek-v3.1", hard_labels)
            self.assertNotIn("vercel/zai/glm-4.7-flashx", hard_labels)
            self.assertNotIn("vercel/openai/gpt-5", hard_labels)
            self.assertIn("requesty/google/gemma-4-31b-it", hard_labels)
            self.assertIn("vercel/stealth/glyph-cluster", hard_labels)
            self.assertIn(hard_claimed, ("requesty/google/gemma-4-31b-it", "vercel/stealth/glyph-cluster"))


class TestDashboardCreditPoolSnapshot(unittest.TestCase):
    """Area 5: dashboard snapshot exposes credit-pool live quota and recent price drops."""

    def test_build_dashboard_snapshot_credit_pool_and_price_drops(self) -> None:
        dashboard_server_path = REPO_ROOT / "antigravity/plugins/free-router-dashboard/bin/dashboard-server"
        loader = importlib.machinery.SourceFileLoader("free_router_dashboard_c2_test", str(dashboard_server_path))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        self.assertIsNotNone(spec)
        dash = importlib.util.module_from_spec(spec)
        loader.exec_module(dash)

        now = time.time()
        day = 86400.0
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            hp = td_path / "price-history.json"
            # Baseline then >=20% price drop on a Vercel credit-pool model
            baseline_catalog = {"vercel": {"deepseek/deepseek-v3.1": {"pricing": {"input": 1.0, "output": 4.0}}}}
            dropped_catalog = {"vercel": {"deepseek/deepseek-v3.1": {"pricing": {"input": 0.25, "output": 0.95}}}}
            pricing.record_catalog_prices(baseline_catalog, now=now - 3600.0, history_path=hp)
            drop_report = pricing.record_catalog_prices(dropped_catalog, now=now, history_path=hp)
            self.assertTrue(drop_report["drops"])

            q_snap = {
                "credit_pools": {
                    "vercel": {
                        "provider": "vercel",
                        "source": "credits_endpoint",
                        "limit_usd": 5.0,
                        "balance_usd": 3.5,
                        "used_usd": 1.5,
                        "cycle_started_at": now - 10 * day,
                        "cycle_reset_at": now + 20 * day,
                        "fetched_at": now,
                    }
                },
                "headers": {},
                "token_windows": {},
                "opencode_go": {},
                "openrouter": {},
            }
            fake_server = SimpleNamespace(
                load_config=lambda: {
                    "OPENCODE_PRIMARY_MODELS": "vercel/deepseek/deepseek-v3.1",
                    "OPENCODE_FALLBACK_MODELS": "",
                    "DEEPSEEK_SMART_ROUTING": "1",
                },
                load_opencode_providers=lambda: {"vercel": {"options": {"baseURL": "https://ai-gateway.vercel.sh/v1"}}},
                discover_local_provider_keys=lambda: {"vercel": "present"},
            )
            fake_router = SimpleNamespace(
                provider_from_label=dash._dashboard_provider_from_label,
                get_status_snapshot=lambda cfg, refresh_quota=False, quota_snapshot=None: {
                    "today": time.strftime("%Y-%m-%d", time.gmtime(now)),
                    "providers": {"vercel": {"today": 0, "rpm_60s": 0}},
                    "cooldowns": {},
                    "stats": {},
                    "history": {},
                },
                get_runtime_health=lambda window_days=3, now=None: {},
            )
            fake_quota = SimpleNamespace(
                get_quota_snapshot=lambda cfg, refresh=False, refresh_async=True: q_snap,
                refresh_quota_sync=lambda cfg, force=True, timeout=6.0: q_snap,
                get_provider_pacing=lambda snap, prov, label, now=None: quota.get_provider_pacing(snap, prov, label, now=now),
                compute_credit_pool_pacing=quota.compute_credit_pool_pacing,
                compute_header_pacing=quota.compute_header_pacing,
                compute_token_window_pacing=quota.compute_token_window_pacing,
            )
            fake_optimize = SimpleNamespace(load_history=lambda: {"runs": []}, compute_rolling_profiles=lambda h: {})
            with (
                mock.patch.dict(os.environ, {"OPENCODE_DB_PATH": str(td_path / "opencode.db")}, clear=False),
                mock.patch.object(
                    dash, "_load_modules",
                    return_value=(fake_server, fake_router, fake_quota, fake_optimize, None, common),
                ),
                mock.patch.object(dash, "_systemd_timers", return_value=[]),
                mock.patch.object(dash, "FREE_ROUTER_DIR", td_path),
                mock.patch.object(
                    pricing, "get_recent_price_events",
                    functools.partial(pricing.get_recent_price_events, history_path=hp),
                ),
            ):
                snap = dash.build_dashboard_snapshot(refresh_quota=False)

            card = next(p for p in snap["providers"] if p["id"] == "vercel")
            live = card["live_quota"]
            self.assertEqual(live["kind"], "credit_pool")
            self.assertAlmostEqual(live["balance_usd"], 3.5)
            self.assertAlmostEqual(live["limit_usd"], 5.0)
            self.assertAlmostEqual(live["used_usd"], 1.5)
            self.assertGreater(live["cycle_reset_at"], now)
            self.assertGreater(live["days_left"], 0)
            self.assertGreater(live["daily_budget_usd"], 0)
            self.assertEqual(live["pacing_mode"], "normal")
            self.assertTrue(live["price_drops"])
            self.assertEqual(live["price_drops"][0]["label"], "vercel/deepseek/deepseek-v3.1")
            self.assertTrue(snap["credit_pools"])
            self.assertEqual(snap["credit_pools"][0]["provider"], "vercel")
            self.assertTrue(snap["price_drops"])
            self.assertEqual(snap["price_drops"][0]["label"], "vercel/deepseek/deepseek-v3.1")

    def test_empty_models_dict_persist_batch_filter_and_quota_dedup(self) -> None:
        raw_cat = {
            "anthropic/claude-haiku-5.5-batch": {"type": "language", "tags": ["tool-use"], "pricing": {"input": 0.4, "output": 2.0}},
            "openai/gpt-5.4-nano": {"type": "language", "tags": ["tool-use"], "pricing": {"input": 0.2, "output": 1.25}, "context_window": 400000},
        }
        picked = pricing.select_credit_pool_candidates("vercel", raw_cat, max_candidates=5, public_cache={})
        self.assertEqual([c["label"] for c in picked], ["vercel/openai/gpt-5.4-nano"])
        lines = quota.format_quota_lines({
            "headers": {"tokenlab": {"remaining_requests": 29, "limit_requests": 30, "budget_remaining_usd": 1.5, "budget_limit_usd": 5.0, "updated_at": 1_800_000_000.0}},
            "credit_pools": {"tokenlab": {"balance_usd": 1.5, "limit_usd": 5.0, "daily_budget_usd": 0.07, "days_left": 20.0, "mode": "conserve", "reason": "ahead"}},
        }, now=1_800_000_010.0)
        self.assertEqual(sum(1 for ln in lines if "tokenlab" in ln), 1)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            oc_path = p / "opencode.json"
            oc_path.write_text("{}", encoding="utf-8")
            oc_data = {"provider": {"vercel": {"options": {"baseURL": "https://ai-gateway.vercel.sh/v1", "apiKey": "vck_t"}, "models": {}}}}
            added = [("vercel", "openai/gpt-5.4-nano", raw_cat["openai/gpt-5.4-nano"], {"label": "vercel/openai/gpt-5.4-nano", "overall": 0.97})]
            fake_pr = SimpleNamespace(record_catalog_prices=lambda *a, **k: {}, estimate_turn_cost_usd=pricing.estimate_turn_cost_usd)
            with (
                mock.patch.object(catalog, "OPENCODE_JSON", oc_path),
                mock.patch.object(catalog, "CORDIS_YML", p / "cordis.yml"),
                mock.patch.object(catalog, "ENV_FILE", p / "free-router.env"),
                mock.patch.object(catalog, "ROUTES_TS", p / "routes.ts"),
                mock.patch.object(catalog, "DYNAMIC_ROUTES_JSON", p / "dyn.json"),
                mock.patch.object(catalog, "ds_pricing", fake_pr),
                mock.patch.object(optimize, "load_history", return_value={}),
                mock.patch.object(optimize, "upsert_single_result"),
                mock.patch.object(catalog, "_load_go_models_for_sync", return_value={}),
                mock.patch.object(catalog, "_qualify_new_candidates", return_value=(added, [], [])),
                mock.patch.object(catalog.routes_sync, "align_routes_with_opencode"),
            ):
                catalog._sync_free_configs(
                    opencode_data=oc_data, cordis_header="", cordis_docs=[],
                    catalogs={"vercel": raw_cat}, errors={}, zen_live=[], env_models={}, dry_run=False, qualify_new=True,
                )
            saved = json.loads(oc_path.read_text(encoding="utf-8"))
            self.assertIn("openai/gpt-5.4-nano", saved["provider"]["vercel"]["models"])
            self.assertEqual(saved["provider"]["vercel"]["models"]["openai/gpt-5.4-nano"]["cost"], {"input": 0.2, "output": 1.25})


if __name__ == "__main__":
    unittest.main()
