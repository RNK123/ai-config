#!/usr/bin/env python3
"""Focused tests for hands-free Go sync, routes.ts default alignment, and DRAFT ranking."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_REPO_SRC = Path(__file__).resolve().parents[1] / "free-router" / "src"
if str(_REPO_SRC) not in sys.path:
    sys.path.insert(0, str(_REPO_SRC))

import catalog  # noqa: E402
import go_sync  # noqa: E402
import opencode_catalog  # noqa: E402
import optimize  # noqa: E402
import qualify  # noqa: E402
import routes_sync  # noqa: E402
import versions  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]
ROUTES_TS = REPO_ROOT / "opencode" / "plugins" / "subagent-model-guard" / "routes.ts"
TEMPLATE_JSON = REPO_ROOT / "opencode" / "opencode.json.template"


def _go_catalog() -> dict[str, dict]:
    return {
        "beam-contributor": {
            "tier": "off_quota",
            "apis": ["chat-completions"],
            "featured": False,
            "vision": False,
            "tools": True,
            "cost_in": 0.0,
            "cost_out": 0.0,
        },
        "iceman-contributor-free": {
            "tier": "off_quota",
            "apis": ["chat-completions"],
            "featured": False,
            "vision": False,
            "tools": True,
            "cost_in": 0.0,
            "cost_out": 0.0,
        },
        "glm-5.3": {
            "tier": "eco",
            "apis": ["chat-completions"],
            "featured": True,
            "vision": False,
            "tools": True,
            "cost_in": 1.4,
            "cost_out": 4.4,
            "monthly_go_usd": 200,
        },
        "subq-savant-1.5": {
            "tier": "eco",
            "apis": ["responses"],
            "featured": True,
            "vision": True,
            "tools": True,
            "cost_in": 0.4,
            "cost_out": 1.2,
            "monthly_go_usd": 180,
        },
        "gpt-6-luna": {
            "tier": "eco",
            "apis": ["responses"],
            "featured": True,
            "vision": True,
            "tools": True,
            "cost_in": 0.5,
            "cost_out": 1.5,
            "monthly_go_usd": 180,
        },
        "gpt-5.6-luna": {
            "tier": "eco",
            "apis": ["responses"],
            "featured": True,
            "vision": True,
            "tools": True,
            "cost_in": 0.6,
            "cost_out": 1.8,
            "monthly_go_usd": 180,
        },
    }


class GoCatalogSyncTests(unittest.TestCase):
    def test_sync_adds_eligible_go_retires_missing_and_guards_http_chains(self) -> None:
        go_models = _go_catalog()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            env_path = tmp_path / "free-router.env"
            oc_path = tmp_path / "opencode.json"
            cp_path = tmp_path / "cordis.patch.yml"
            env_path.write_text(
                "\n".join(
                    [
                        "DEEPSEEK_DRAFT_PRIMARY=groq/openai/gpt-oss-120b,opencode-go/beam-contributor,opencode-go/glm-5.3",
                        "DEEPSEEK_DRAFT_MODELS=groq/openai/gpt-oss-120b,opencode-go/subq-savant-1.4,opencode-go/gpt-5.6-luna,opencode-go/beam-contributor",
                        "OPENCODE_FALLBACK_MODELS=opencode/hy4-flash-free,opencode-go/subq-savant-1.4,opencode-go/gpt-5.6-luna,opencode-go/beam-contributor",
                        "OPENCODE_PRIMARY_MODELS=opencode/hy4-flash-free,opencode-go/beam-contributor,opencode-go/glm-5.3",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            oc_path.write_text(
                json.dumps(
                    {
                        "model": "opencode-go/beam-contributor",
                        "agents": {"vision": {"model": "opencode-go/subq-savant-1.4"}},
                        "provider": {},
                    }
                ),
                encoding="utf-8",
            )
            cp_path.write_text("[]\n", encoding="utf-8")
            env_models = catalog._parse_env_models(env_path)
            with (
                mock.patch.object(catalog, "ENV_FILE", env_path),
                mock.patch.object(catalog, "OPENCODE_JSON", oc_path),
                mock.patch.object(catalog, "CORDIS_YML", cp_path),
                mock.patch.object(catalog, "ROUTES_TS", tmp_path / "routes.ts"),
                mock.patch.object(catalog, "DYNAMIC_ROUTES_JSON", tmp_path / "dynamic-routes.json"),
                mock.patch.object(catalog, "_load_go_models_for_sync", return_value=go_models),
                mock.patch.object(optimize, "load_history", return_value={"runs": []}),
            ):
                changes = catalog._sync_free_configs(
                    opencode_data=json.loads(oc_path.read_text(encoding="utf-8")),
                    cordis_docs=[],
                    cordis_header="",
                    catalogs={},
                    errors={},
                    zen_live=[],
                    env_models=env_models,
                    dry_run=False,
                )

            written = env_path.read_text(encoding="utf-8")
            parsed = catalog._parse_env_models(env_path)
            self.assertTrue(any("subq-savant-1.4" in c for c in changes))
            self.assertNotIn("opencode-go/subq-savant-1.4", written)
            self.assertIn("opencode-go/subq-savant-1.5", parsed["OPENCODE_FALLBACK_MODELS"])
            self.assertNotIn("opencode-go/subq-savant-1.5", parsed["DEEPSEEK_DRAFT_MODELS"])
            self.assertNotIn("opencode-go/subq-savant-1.5", parsed["DEEPSEEK_DRAFT_PRIMARY"])
            self.assertIn("opencode-go/glm-5.3", parsed["DEEPSEEK_DRAFT_MODELS"])
            self.assertIn("opencode-go/glm-5.3", parsed["OPENCODE_FALLBACK_MODELS"])
            self.assertNotIn("opencode-go/glm-5.3", parsed["DEEPSEEK_DRAFT_PRIMARY"])
            self.assertNotIn("opencode-go/glm-5.3", parsed["OPENCODE_PRIMARY_MODELS"])
            self.assertNotIn("opencode-go/gpt-5.6-luna", parsed["OPENCODE_FALLBACK_MODELS"])
            self.assertIn("opencode-go/gpt-6-luna", parsed["OPENCODE_FALLBACK_MODELS"])
            self.assertNotIn("opencode-go/gpt-6-luna", parsed["DEEPSEEK_DRAFT_MODELS"])
            healed = json.loads(oc_path.read_text(encoding="utf-8"))
            self.assertNotEqual(healed["agents"]["vision"]["model"], "opencode-go/subq-savant-1.4")

    def test_http_policy_never_adds_responses_only_or_metered_primary(self) -> None:
        go_models = _go_catalog()
        draft_models = go_sync.apply_go_chain_policy(
            "DEEPSEEK_DRAFT_MODELS",
            ["groq/openai/gpt-oss-120b"],
            go_models,
        )
        self.assertIn("opencode-go/glm-5.3", draft_models)
        self.assertNotIn("opencode-go/subq-savant-1.5", draft_models)
        self.assertNotIn("opencode-go/gpt-6-luna", draft_models)

        fallback = go_sync.apply_go_chain_policy(
            "OPENCODE_FALLBACK_MODELS",
            ["opencode/hy4-flash-free"],
            go_models,
        )
        self.assertIn("opencode-go/subq-savant-1.5", fallback)
        self.assertIn("opencode-go/gpt-6-luna", fallback)
        self.assertNotIn("opencode-go/gpt-5.6-luna", fallback)

        primary = go_sync.apply_go_chain_policy(
            "DEEPSEEK_DRAFT_PRIMARY",
            ["groq/openai/gpt-oss-120b", "opencode-go/glm-5.3"],
            go_models,
        )
        self.assertNotIn("opencode-go/glm-5.3", primary)
        self.assertIn("opencode-go/beam-contributor", primary)
        self.assertEqual(primary[0], "groq/openai/gpt-oss-120b")


class RoutesDefaultAlignmentTests(unittest.TestCase):
    def test_optimize_style_agent_heal_keeps_routes_and_cross_layer_parity(self) -> None:
        routes_text = ROUTES_TS.read_text(encoding="utf-8")
        cur_vision = routes_sync.parse_builtin_defaults(routes_text)["vision"]
        stale = routes_text.replace(
            f'vision: "{cur_vision}"',
            'vision: "opencode-go/subq-savant-1.4"',
        )
        self.assertIn('vision: "opencode-go/subq-savant-1.4"', stale)
        template = json.loads(TEMPLATE_JSON.read_text(encoding="utf-8"))
        template["agents"]["vision"]["model"] = "opencode/hy4-flash-free"
        updated, changes = routes_sync.align_routes_text(
            stale,
            routes_sync.agent_defaults_from_opencode(template),
            retired=["opencode-go/subq-savant-1.4"],
        )
        self.assertTrue(changes)
        defaults = routes_sync.parse_builtin_defaults(updated)
        self.assertEqual(defaults["vision"], "opencode/hy4-flash-free")
        self.assertIn("opencode/hy4-flash-free", routes_sync._array_entries(updated, "VISION_ROUTES"))
        self.assertNotIn("opencode-go/subq-savant-1.4", updated)

        agents = template.get("agents") or {}
        for role, model in defaults.items():
            got = (agents.get(role) or {}).get("model")
            if got:
                self.assertEqual(got, model, f"cross_layer mismatch for {role}")

    def test_align_routes_file_writes_live_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            routes_path = Path(tmp) / "routes.ts"
            orig_text = ROUTES_TS.read_text(encoding="utf-8")
            routes_path.write_text(orig_text, encoding="utf-8")
            cur_vision = routes_sync.parse_builtin_defaults(orig_text)["vision"]
            target_vision = (
                "opencode/hy4-flash-free"
                if cur_vision == "opencode/muse-ember-1.1-free"
                else "opencode/muse-ember-1.1-free"
            )
            notes = routes_sync.align_routes_file(
                routes_path,
                {"vision": target_vision, "worker": "opencode-go/beam-contributor"},
            )
            self.assertTrue(notes)
            parsed = routes_sync.parse_builtin_defaults(routes_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["vision"], target_vision)
            self.assertIn(
                target_vision,
                routes_sync._array_entries(routes_path.read_text(encoding="utf-8"), "VISION_ROUTES"),
            )

    def test_high_stakes_defaults_align_without_touching_primary_routes(self) -> None:
        template = json.loads(TEMPLATE_JSON.read_text(encoding="utf-8"))
        agents = template.get("agents") or {}
        self.assertEqual(template.get("model"), "opencode-go/beam-contributor")
        self.assertEqual(agents["reviewer"]["model"], "opencode-go/deepseek-v4.1-flash")
        self.assertIn(agents["architect"]["model"], {"opencode-go/kimi-k3.2-flash", "opencode-go/kimi-k3.1-pro"})
        self.assertIn(agents["boss"]["model"], {"opencode-go/kimi-k3.2-flash", "opencode-go/kimi-k3.1-pro"})
        self.assertIn(agents["mega"]["model"], {"opencode-go/muse-ember-1.1", "opencode-go/deepseek-v4.1-flash", "opencode-go/hy4-flash"})
        self.assertEqual(agents["worker"]["model"], "opencode-go/beam-contributor")
        self.assertEqual(agents["general"]["model"], "opencode-go/beam-contributor")
        off_quota_go = {"opencode-go/beam-contributor", "opencode-go/iceman-contributor-free"}
        self.assertIn(agents["fast"]["model"], off_quota_go)
        self.assertIn(agents["explore"]["model"], off_quota_go)
        self.assertEqual(agents["summarizer"]["model"], "opencode-go/beam-contributor")
        self.assertEqual(agents["compaction"]["model"], "opencode-go/beam-contributor")

        routes_text = ROUTES_TS.read_text(encoding="utf-8")
        stale = (
            routes_text.replace(
                'architect: "opencode-go/kimi-k3.2-flash"',
                'architect: "opencode-go/beam-contributor"',
            )
            .replace(
                'boss: "opencode-go/kimi-k3.1-pro"',
                'boss: "opencode-go/beam-contributor"',
            )
            .replace(
                f'mega: "{agents["mega"]["model"]}"',
                'mega: "opencode-go/beam-contributor"',
            )
            .replace(
                'reviewer: "opencode-go/deepseek-v4.1-flash"',
                'reviewer: "opencode-go/mimo-v2.6-pro"',
            )
        )
        updated, changes = routes_sync.align_routes_text(
            stale,
            routes_sync.agent_defaults_from_opencode(template),
        )
        self.assertTrue(changes)
        defaults = routes_sync.parse_builtin_defaults(updated)
        self.assertEqual(defaults["architect"], agents["architect"]["model"])
        self.assertEqual(defaults["boss"], agents["boss"]["model"])
        self.assertEqual(defaults["mega"], agents["mega"]["model"])
        self.assertEqual(defaults["reviewer"], "opencode-go/deepseek-v4.1-flash")
        self.assertIn("opencode-go/kimi-k3.1-pro", routes_sync._array_entries(updated, "BOSS_ROUTES"))
        self.assertNotIn("opencode-go/kimi-k3.1-pro", routes_sync._array_entries(updated, "PRIMARY_ROUTES"))
        self.assertIn("opencode-go/kimi-k3.2-flash", routes_sync._array_entries(updated, "ARCHITECT_ROUTES"))
        self.assertIn(agents["mega"]["model"], routes_sync._array_entries(updated, "MEGA_ROUTES"))
        self.assertIn("opencode-go/deepseek-v4.1-flash", routes_sync._array_entries(updated, "REVIEWER_FREE_ROUTES"))


class OptimizeHealPreservesHighStakesGoDefaultsTests(unittest.TestCase):
    def test_heal_keeps_live_go_defaults_for_reviewer_architect_boss_and_mega(self) -> None:
        opencode_data = {
            "model": "opencode-go/beam-contributor",
            "agents": {
                "reviewer": {"model": "opencode-go/deepseek-v4.1-flash"},
                "architect": {"model": "opencode-go/kimi-k3.2-flash"},
                "boss": {"model": "opencode-go/kimi-k3.1-pro"},
                "mega": {"model": "opencode-go/deepseek-v4.1-flash"},
                "worker": {"model": "opencode-go/beam-contributor"},
                "general": {"model": "opencode-go/beam-contributor"},
                "fast": {"model": "opencode-go/iceman-contributor-free"},
                "explore": {"model": "opencode-go/iceman-contributor-free"},
                "summarizer": {"model": "opencode-go/beam-contributor"},
                "compaction": {"model": "opencode-go/beam-contributor"},
            },
        }
        healthy = {
            "overall": 0.99,
            "coding": 0.99,
            "reasoning": 0.99,
            "analyze": 0.99,
            "agent": 0.99,
            "clean_rate": 1.0,
            "avg_latency_s": 1.0,
            "consecutive_failures": 0,
            "latest_ok": True,
            "runtime_degraded": False,
            "samples": 3,
            "status": "healthy",
            "pub_coding": 0.99,
            "pub_agent": 0.99,
            "pub_general": 0.99,
        }
        weaker = dict(healthy)
        weaker.update({"overall": 0.70, "coding": 0.70, "reasoning": 0.70, "analyze": 0.70, "agent": 0.70})
        meta = {
            "infron/deepseek/deepseek-v4.1-flash:free": {
                "provider": "infron",
                "id": "deepseek/deepseek-v4.1-flash:free",
                "ctx": 1_000_000,
                "vision": True,
                "uncensored": False,
                "paid": False,
            },
            "opencode/hy4-flash-free": {
                "provider": "opencode",
                "id": "hy4-flash-free",
                "ctx": 262144,
                "vision": False,
                "uncensored": False,
                "paid": False,
            },
        }
        profiles = {
            "infron/deepseek/deepseek-v4.1-flash:free": healthy,
            "opencode-go/beam-contributor": healthy,
            "opencode-go/deepseek-v4.1-flash": weaker,
            "opencode-go/kimi-k3.2-flash": weaker,
            "opencode-go/kimi-k3.1-pro": weaker,
        }
        go_models = [
            "opencode-go/beam-contributor",
            "opencode-go/iceman-contributor-free",
            "opencode-go/deepseek-v4.1-flash",
            "opencode-go/kimi-k3.2-flash",
            "opencode-go/kimi-k3.1-pro",
        ]
        changes = optimize._heal_opencode_agents(
            opencode_data,
            meta,
            profiles,
            ["opencode/hy4-flash-free"],
            dry_run=False,
            go_models=go_models,
        )
        self.assertEqual(changes, [])
        self.assertEqual(opencode_data["model"], "opencode-go/beam-contributor")
        self.assertEqual(opencode_data["agents"]["reviewer"]["model"], "opencode-go/deepseek-v4.1-flash")
        self.assertEqual(opencode_data["agents"]["architect"]["model"], "opencode-go/kimi-k3.2-flash")
        self.assertEqual(opencode_data["agents"]["boss"]["model"], "opencode-go/kimi-k3.1-pro")
        self.assertEqual(opencode_data["agents"]["mega"]["model"], "opencode-go/deepseek-v4.1-flash")
        self.assertEqual(opencode_data["agents"]["worker"]["model"], "opencode-go/beam-contributor")


class DraftRealWorldCodingWeightTests(unittest.TestCase):
    def _profile(self, **kwargs):
        base = {
            "coding": 1.0,
            "overall": 1.0,
            "clean_rate": 1.0,
            "avg_latency_s": 4.0,
            "consecutive_failures": 0,
            "latest_ok": True,
            "runtime_degraded": False,
            "pub_coding": 0.50,
            "pub_matched": False,
        }
        base.update(kwargs)
        return base

    def test_real_world_coding_outranks_fast_easy_local_perfect_scores(self) -> None:
        labels = [
            "groq/qwen/qwen3.8-27b",
            "groq/openai/gpt-oss-120b",
            "tokenlab/DeepSeek-V4.1-Flash",
            "infron/deepseek/deepseek-v4.1-flash:free",
            "openrouter/z-ai/glm-5.3:free",
        ]
        profiles = {
            "groq/qwen/qwen3.8-27b": self._profile(
                avg_latency_s=0.8,
                pub_coding=0.23,
                pub_matched=True,
            ),
            "groq/openai/gpt-oss-120b": self._profile(
                coding=0.96,
                overall=0.95,
                avg_latency_s=1.4,
                pub_coding=0.71,
                pub_matched=True,
            ),
            "tokenlab/DeepSeek-V4.1-Flash": self._profile(
                coding=0.94,
                overall=0.93,
                avg_latency_s=3.2,
                pub_coding=0.78,
                pub_matched=True,
            ),
            "infron/deepseek/deepseek-v4.1-flash:free": self._profile(
                coding=0.93,
                overall=0.92,
                avg_latency_s=3.8,
                pub_coding=0.76,
                pub_matched=True,
            ),
            "openrouter/z-ai/glm-5.3:free": self._profile(
                coding=0.90,
                overall=0.90,
                avg_latency_s=5.0,
                pub_coding=0.69,
                pub_matched=True,
            ),
        }
        ranked = optimize._rank_candidates(
            labels,
            profiles,
            optimize.draft_rank_score,
            max_per_capped_in_top=1,
            top_window=5,
            coding_rank=True,
        )
        self.assertLess(
            ranked.index("groq/openai/gpt-oss-120b"),
            ranked.index("groq/qwen/qwen3.8-27b"),
        )
        self.assertLess(
            ranked.index("infron/deepseek/deepseek-v4.1-flash:free"),
            ranked.index("groq/qwen/qwen3.8-27b"),
        )
        primaries = optimize._select_primaries(
            ranked,
            profiles,
            optimize.draft_primary_gate,
            max_count=11,
            skip_weak_public_coding=True,
        )
        self.assertNotEqual(primaries[1] if len(primaries) > 1 else None, "groq/qwen/qwen3.8-27b")
        self.assertNotIn("groq/qwen/qwen3.8-27b", primaries[:2])
        self.assertGreater(
            optimize.draft_rank_score(profiles["tokenlab/DeepSeek-V4.1-Flash"]),
            optimize.draft_rank_score(profiles["groq/qwen/qwen3.8-27b"]),
        )


class VersionSupersedeSyncGuardTests(unittest.TestCase):
    def _savant_go_catalog(self) -> dict[str, dict]:
        catalog_map = _go_catalog()
        catalog_map["subq-savant-1.4"] = {
            "tier": "eco",
            "apis": ["responses"],
            "featured": True,
            "vision": True,
            "tools": True,
            "cost_in": 0.4,
            "cost_out": 1.2,
            "monthly_go_usd": 180,
            "turns_5h": 3000,
        }
        catalog_map["subq-savant-1.5"]["turns_5h"] = 3000
        catalog_map["subq-savant-1.5"]["monthly_go_usd"] = 180
        return catalog_map

    def test_qualify_skips_older_when_newer_peer_is_transiently_degraded(self) -> None:
        profiles = {
            "infron/demo-savant-1.5:free": {
                "status": "degraded_temp",
                "consecutive_failures": 1,
                "latest_ok": False,
                "runtime_degraded": True,
            }
        }
        catalogs = {
            "infron": {
                "demo-savant-1.4:free": {"id": "demo-savant-1.4:free", "pricing": {"prompt": 0, "completion": 0}},
                "demo-savant-1.5:free": {"id": "demo-savant-1.5:free", "pricing": {"prompt": 0, "completion": 0}},
            }
        }
        opencode_data = {
            "provider": {
                "infron": {
                    "models": {
                        "demo-savant-1.5:free": {"name": "savant 1.5"},
                    }
                }
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            cache_path = Path(tmp) / "candidate-cache.json"
            with (
                mock.patch.object(qualify, "CACHE_PATH", cache_path),
                mock.patch.object(qualify, "load_candidate_cache", return_value={}),
                mock.patch.object(versions, "load_go_supersede_metadata", return_value={}),
                mock.patch.object(opencode_catalog, "load_opencode_catalog", return_value={}),
                mock.patch.object(opencode_catalog, "get_go_models", return_value={}),
            ):
                _http, _zen, notes = catalog._qualify_new_candidates(
                    opencode_data=opencode_data,
                    catalogs=catalogs,
                    errors={},
                    zen_live=[],
                    env_models={},
                    bench_profiles=profiles,
                    dry_run=True,
                    max_qualify=6,
                )
        joined = "\n".join(notes)
        self.assertNotIn("infron/demo-savant-1.4:free", joined)

        durable = {
            "infron/demo-savant-1.5:free": {
                "status": "unhealthy",
                "consecutive_failures": 2,
                "latest_ok": False,
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            cache_path = Path(tmp) / "candidate-cache.json"
            with (
                mock.patch.object(qualify, "CACHE_PATH", cache_path),
                mock.patch.object(qualify, "load_candidate_cache", return_value={}),
                mock.patch.object(versions, "load_go_supersede_metadata", return_value={}),
                mock.patch.object(opencode_catalog, "load_opencode_catalog", return_value={}),
                mock.patch.object(opencode_catalog, "get_go_models", return_value={}),
            ):
                _http, _zen, notes_durable = catalog._qualify_new_candidates(
                    opencode_data=opencode_data,
                    catalogs=catalogs,
                    errors={},
                    zen_live=[],
                    env_models={},
                    bench_profiles=durable,
                    dry_run=True,
                    max_qualify=6,
                )
        self.assertIn("infron/demo-savant-1.4:free", "\n".join(notes_durable))

        healthy_newer = {
            "infron/demo-savant-1.5:free": {
                "status": "healthy",
                "consecutive_failures": 0,
                "latest_ok": True,
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            cache_path = Path(tmp) / "candidate-cache.json"
            with (
                mock.patch.object(qualify, "CACHE_PATH", cache_path),
                mock.patch.object(qualify, "load_candidate_cache", return_value={}),
                mock.patch.object(versions, "load_go_supersede_metadata", return_value={}),
                mock.patch.object(opencode_catalog, "load_opencode_catalog", return_value={}),
                mock.patch.object(opencode_catalog, "get_go_models", return_value={}),
            ):
                _http, _zen, notes_healthy = catalog._qualify_new_candidates(
                    opencode_data=opencode_data,
                    catalogs=catalogs,
                    errors={},
                    zen_live=[],
                    env_models={},
                    bench_profiles=healthy_newer,
                    dry_run=True,
                    max_qualify=6,
                )
        self.assertNotIn("infron/demo-savant-1.4:free", "\n".join(notes_healthy))

    def test_sync_free_dry_run_names_dropped_superseded_models(self) -> None:
        go_models = self._savant_go_catalog()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            env_path = tmp_path / "free-router.env"
            oc_path = tmp_path / "opencode.json"
            cp_path = tmp_path / "cordis.patch.yml"
            env_path.write_text(
                "OPENCODE_FALLBACK_MODELS=opencode-go/subq-savant-1.4,opencode-go/subq-savant-1.5,opencode-go/beam-contributor\n",
                encoding="utf-8",
            )
            oc_before = json.dumps({"model": "opencode-go/beam-contributor", "provider": {}})
            oc_path.write_text(oc_before, encoding="utf-8")
            cp_path.write_text("[]\n", encoding="utf-8")
            env_models = catalog._parse_env_models(env_path)
            with (
                mock.patch.object(catalog, "ENV_FILE", env_path),
                mock.patch.object(catalog, "OPENCODE_JSON", oc_path),
                mock.patch.object(catalog, "CORDIS_YML", cp_path),
                mock.patch.object(catalog, "ROUTES_TS", tmp_path / "routes.ts"),
                mock.patch.object(catalog, "DYNAMIC_ROUTES_JSON", tmp_path / "dynamic-routes.json"),
                mock.patch.object(catalog, "_load_go_models_for_sync", return_value=go_models),
                mock.patch.object(optimize, "load_history", return_value={"runs": []}),
            ):
                changes = catalog._sync_free_configs(
                    opencode_data=json.loads(oc_before),
                    cordis_docs=[],
                    cordis_header="",
                    catalogs={},
                    errors={},
                    zen_live=[],
                    env_models=env_models,
                    dry_run=True,
                )
            self.assertTrue(any("DROP superseded opencode-go/subq-savant-1.4" in c for c in changes))
            self.assertEqual(oc_path.read_text(encoding="utf-8"), oc_before)
            self.assertIn("opencode-go/subq-savant-1.4", env_path.read_text(encoding="utf-8"))

    def test_check_sync_free_dry_run_never_mutates_opencode_json(self) -> None:
        go_models = self._savant_go_catalog()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            env_path = tmp_path / "free-router.env"
            oc_path = tmp_path / "opencode.json"
            cp_path = tmp_path / "cordis.patch.yml"
            env_path.write_text(
                "OPENCODE_FALLBACK_MODELS=opencode-go/beam-contributor\n",
                encoding="utf-8",
            )
            original = {"model": "opencode-go/beam-contributor", "provider": {}}
            oc_path.write_text(json.dumps(original), encoding="utf-8")
            before = oc_path.read_bytes()
            cp_path.write_text("[]\n", encoding="utf-8")

            def fake_models(timeout=15, force=False):
                data = json.loads(oc_path.read_text(encoding="utf-8"))
                if "$schema" not in data:
                    rewritten = {"$schema": "https://opencode.ai/config.json", **data}
                    oc_path.write_text(json.dumps(rewritten, indent=2) + "\n", encoding="utf-8")
                return [], []

            with (
                mock.patch.object(catalog, "ENV_FILE", env_path),
                mock.patch.object(catalog, "OPENCODE_JSON", oc_path),
                mock.patch.object(catalog, "CORDIS_YML", cp_path),
                mock.patch.object(catalog, "ROUTES_TS", tmp_path / "routes.ts"),
                mock.patch.object(catalog, "DYNAMIC_ROUTES_JSON", tmp_path / "dynamic-routes.json"),
                mock.patch.object(catalog, "_load_go_models_for_sync", return_value=go_models),
                mock.patch.object(catalog, "fetch_all_catalogs", return_value=({}, {}, None)),
                mock.patch.object(optimize, "load_history", return_value={"runs": []}),
                mock.patch.object(qualify, "list_opencode_models", side_effect=fake_models),
            ):
                catalog.run_check(sync_free=True, dry_run=True, return_changes=True)

            self.assertEqual(oc_path.read_bytes(), before)
            self.assertNotIn("$schema", json.loads(oc_path.read_text(encoding="utf-8")))


class SystemdAndHookHardeningTests(unittest.TestCase):
    def test_systemd_services_guard_log_rotation_with_flock(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        for unit_name, lock_name in (
            ("free-router-bench.service", ".bench.log.lock"),
            ("free-router-sync.service", ".sync.log.lock"),
        ):
            text = (repo_root / "free-router" / "systemd" / unit_name).read_text(encoding="utf-8")
            self.assertIn("flock -x", text, unit_name)
            self.assertIn(lock_name, text, unit_name)

    def test_codegraph_auto_sync_has_mkdir_lock_fallback_and_valid_syntax(self) -> None:
        import subprocess

        repo_root = Path(__file__).resolve().parent.parent
        hook = repo_root / "git-hooks" / "codegraph-auto-sync.sh"
        text = hook.read_text(encoding="utf-8")
        self.assertIn('mkdir "$lock_dir"', text)
        self.assertIn("rmdir", text)
        res = subprocess.run(["bash", "-n", str(hook)], capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stderr)


if __name__ == "__main__":
    unittest.main()
