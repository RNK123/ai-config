#!/usr/bin/env python3
"""Unit tests for same-provider model-family version supersede."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "free-router" / "src"))

import autoconfig  # noqa: E402
import go_sync  # noqa: E402
import symbiosis  # noqa: E402
import versions  # noqa: E402


def _go_meta(label: str, *, tier: str, cost: float, quota: float, bucket: int) -> dict:
    return {
        label: {
            "tier": tier,
            "cost": cost,
            "quota": quota,
            "cost_bucket": bucket,
        }
    }


SAVANT_META = {
    **_go_meta("opencode-go/subq-savant-1.4", tier="eco", cost=30.0, quota=3000, bucket=2),
    **_go_meta("opencode-go/subq-savant-1.5", tier="eco", cost=30.0, quota=3000, bucket=2),
}


class VersionSupersedeTests(unittest.TestCase):
    def test_savant_14_dropped_for_healthy_same_bucket_15(self) -> None:
        kept = versions.drop_superseded_versions(
            [
                "opencode-go/subq-savant-1.4",
                "opencode-go/subq-savant-1.5",
                "opencode-go/hy4-flash",
            ],
            metadata=SAVANT_META,
        )
        self.assertEqual(
            kept,
            ["opencode-go/subq-savant-1.5", "opencode-go/hy4-flash"],
        )
        self.assertTrue(
            versions.is_superseded_version(
                "opencode-go/subq-savant-1.4",
                ["opencode-go/subq-savant-1.5"],
                metadata=SAVANT_META,
            )
        )

    def test_variants_sizes_and_providers_are_not_collapsed(self) -> None:
        labels = [
            "opencode-go/mimo-v2.6-flash",
            "opencode-go/mimo-v2.6-pro",
            "openrouter/openai/gpt-oss-20b:free",
            "openrouter/openai/gpt-oss-120b:free",
            "infron/qwen/qwen4-35b-a3b:free",
            "infron/qwen/qwen4-35b-a3b-uncensored:free",
            "opencode/subq-savant-1.4-free",
            "opencode-go/subq-savant-1.5",
            "opencode-go/deepseek-v4.1-flash",
            "opencode-go/deepseek-v4.1-flash-fast",
        ]
        meta = {
            **SAVANT_META,
            **_go_meta("opencode-go/mimo-v2.6-flash", tier="eco", cost=60.0, quota=8571, bucket=2),
            **_go_meta("opencode-go/mimo-v2.6-pro", tier="pro", cost=15.0, quota=732, bucket=3),
            **_go_meta("opencode-go/deepseek-v4.1-flash", tier="eco", cost=100.0, quota=9523, bucket=2),
            **_go_meta("opencode-go/deepseek-v4.1-flash-fast", tier="pro", cost=20.0, quota=952, bucket=3),
        }
        kept = versions.drop_superseded_versions(labels, metadata=meta)
        self.assertEqual(kept, labels)

        flash = versions.parse_model_family("opencode-go/mimo-v2.6-flash")
        pro = versions.parse_model_family("opencode-go/mimo-v2.6-pro")
        self.assertNotEqual(flash.family_key, pro.family_key)

        small = versions.parse_model_family("openrouter/openai/gpt-oss-20b:free")
        large = versions.parse_model_family("openrouter/openai/gpt-oss-120b:free")
        self.assertNotEqual(small.family_key, large.family_key)

        standard = versions.parse_model_family("infron/qwen/qwen4-35b-a3b:free")
        uncensored = versions.parse_model_family("infron/qwen/qwen4-35b-a3b-uncensored:free")
        self.assertNotEqual(standard.family_key, uncensored.family_key)

        zen = versions.parse_model_family("opencode/subq-savant-1.4-free")
        go = versions.parse_model_family("opencode-go/subq-savant-1.5")
        self.assertNotEqual(zen.provider, go.provider)

    def test_older_kept_when_newer_unhealthy(self) -> None:
        profiles = {
            "opencode-go/subq-savant-1.5": {
                "status": "hard_dead",
                "consecutive_failures": 2,
                "latest_ok": False,
            },
            "opencode-go/subq-savant-1.4": {
                "status": "healthy",
                "consecutive_failures": 0,
                "latest_ok": True,
            },
        }
        kept = versions.drop_superseded_versions(
            ["opencode-go/subq-savant-1.4", "opencode-go/subq-savant-1.5"],
            profiles=profiles,
            metadata=SAVANT_META,
        )
        self.assertEqual(
            kept,
            ["opencode-go/subq-savant-1.4", "opencode-go/subq-savant-1.5"],
        )

        degraded = {
            "opencode-go/subq-savant-1.5": {
                "status": "degraded_temp",
                "consecutive_failures": 1,
                "latest_ok": False,
                "runtime_degraded": True,
            }
        }
        kept_degraded = versions.drop_superseded_versions(
            ["opencode-go/subq-savant-1.4", "opencode-go/subq-savant-1.5"],
            profiles=degraded,
            metadata=SAVANT_META,
        )
        self.assertIn("opencode-go/subq-savant-1.4", kept_degraded)

    def test_older_kept_when_newer_is_more_expensive_or_different_bucket(self) -> None:
        expensive_meta = {
            **_go_meta("opencode-go/subq-savant-1.4", tier="eco", cost=30.0, quota=3000, bucket=2),
            **_go_meta("opencode-go/subq-savant-1.5", tier="eco", cost=90.0, quota=3000, bucket=2),
        }
        kept_cost = versions.drop_superseded_versions(
            ["opencode-go/subq-savant-1.4", "opencode-go/subq-savant-1.5"],
            metadata=expensive_meta,
        )
        self.assertEqual(
            kept_cost,
            ["opencode-go/subq-savant-1.4", "opencode-go/subq-savant-1.5"],
        )

        tighter_quota_meta = {
            **_go_meta("opencode-go/subq-savant-1.4", tier="eco", cost=30.0, quota=3000, bucket=2),
            **_go_meta("opencode-go/subq-savant-1.5", tier="eco", cost=30.0, quota=400, bucket=2),
        }
        kept_quota = versions.drop_superseded_versions(
            ["opencode-go/subq-savant-1.4", "opencode-go/subq-savant-1.5"],
            metadata=tighter_quota_meta,
        )
        self.assertIn("opencode-go/subq-savant-1.4", kept_quota)

        different_bucket_meta = {
            **_go_meta("opencode-go/minimax-m3", tier="eco", cost=60.0, quota=1739, bucket=2),
            **_go_meta("opencode-go/minimax-m4", tier="pro", cost=15.0, quota=236, bucket=3),
        }
        kept_bucket = versions.drop_superseded_versions(
            ["opencode-go/minimax-m3", "opencode-go/minimax-m4"],
            metadata=different_bucket_meta,
        )
        self.assertEqual(
            kept_bucket,
            ["opencode-go/minimax-m3", "opencode-go/minimax-m4"],
        )

        same_bucket_meta = {
            **_go_meta("opencode-go/minimax-m3", tier="eco", cost=60.0, quota=1739, bucket=2),
            **_go_meta("opencode-go/minimax-m4", tier="eco", cost=60.0, quota=1739, bucket=2),
        }
        kept_same = versions.drop_superseded_versions(
            ["opencode-go/minimax-m3", "opencode-go/minimax-m4"],
            metadata=same_bucket_meta,
        )
        self.assertEqual(kept_same, ["opencode-go/minimax-m4"])

        cheaper_bucket_meta = {
            **_go_meta("opencode-go/gpt-5.6-luna", tier="pro", cost=15.0, quota=681, bucket=3),
            **_go_meta("opencode-go/gpt-6-luna", tier="eco", cost=15.0, quota=1500, bucket=2),
        }
        kept_cheaper = versions.drop_superseded_versions(
            ["opencode-go/gpt-5.6-luna", "opencode-go/gpt-6-luna"],
            metadata=cheaper_bucket_meta,
        )
        self.assertEqual(kept_cheaper, ["opencode-go/gpt-6-luna"])

    def test_go_sync_keeps_healthy_older_http_when_newer_degraded(self) -> None:
        chain = [
            "infron/demo-savant-1.4:free",
            "infron/demo-savant-1.5:free",
        ]
        profiles = {
            "infron/demo-savant-1.5:free": {
                "status": "degraded_temp",
                "consecutive_failures": 1,
                "latest_ok": False,
                "runtime_degraded": True,
            },
            "infron/demo-savant-1.4:free": {
                "status": "healthy",
                "consecutive_failures": 0,
                "latest_ok": True,
            },
        }
        without = go_sync.apply_go_chain_policy("DEEPSEEK_ASK_MODELS", list(chain), {})
        self.assertEqual(without, ["infron/demo-savant-1.5:free"])
        with_profiles = go_sync.apply_go_chain_policy(
            "DEEPSEEK_ASK_MODELS", list(chain), {}, profiles=profiles
        )
        self.assertEqual(with_profiles, chain)

    def test_go_sync_keeps_healthy_older_go_when_newer_degraded(self) -> None:
        go_models = {
            "subq-savant-1.4": {"tier": "eco", "apis": ["chat-completions"], "featured": True},
            "subq-savant-1.5": {"tier": "eco", "apis": ["chat-completions"], "featured": True},
            "hy4-flash": {"tier": "eco", "apis": ["chat-completions"], "featured": True},
            "glm-5.3": {"tier": "eco", "apis": ["chat-completions"], "featured": True},
        }
        chain = [
            "opencode-go/subq-savant-1.4",
            "opencode-go/subq-savant-1.5",
        ]
        profiles = {
            "opencode-go/subq-savant-1.5": {
                "status": "degraded_temp",
                "runtime_degraded": True,
                "latest_ok": False,
            },
        }
        with mock.patch.object(versions, "metadata_from_go_catalog", return_value=SAVANT_META):
            without = go_sync.apply_go_chain_policy(
                "DEEPSEEK_DRAFT_MODELS",
                list(chain),
                go_models,
                add_missing=False,
            )
            self.assertNotIn("opencode-go/subq-savant-1.4", without)
            self.assertIn("opencode-go/subq-savant-1.5", without)
            with_profiles = go_sync.apply_go_chain_policy(
                "DEEPSEEK_DRAFT_MODELS",
                list(chain),
                go_models,
                add_missing=False,
                profiles=profiles,
            )
        self.assertEqual(
            with_profiles,
            ["opencode-go/subq-savant-1.4", "opencode-go/subq-savant-1.5"],
        )

    def test_merge_then_go_policy_preserves_healthy_older_when_newer_degraded(self) -> None:
        profiles = {
            "infron/demo-savant-1.5:free": {
                "status": "degraded_temp",
                "runtime_degraded": True,
                "latest_ok": False,
            },
        }
        existing = [
            "infron/demo-savant-1.4:free",
            "infron/demo-savant-1.5:free",
        ]
        with mock.patch.object(versions, "load_go_supersede_metadata", return_value={}):
            merged = autoconfig._merge_chain(
                existing,
                [],
                {"infron"},
                profiles=profiles,
            )
        self.assertEqual(merged, existing)
        after_go = go_sync.apply_go_chain_policy(
            "DEEPSEEK_ASK_MODELS",
            merged,
            {},
            profiles=profiles,
        )
        self.assertEqual(after_go, existing)

    def test_load_bench_profiles_respects_custom_home(self) -> None:
        import json
        import tempfile

        history = {
            "runs": [
                {
                    "timestamp": "2025-01-01T00:00:00Z",
                    "models": {
                        "infron/demo-savant-1.5:free": {
                            "overall": 0.5,
                            "coding": 0.5,
                            "ok_tasks": 0,
                            "errors": ["timeout"],
                        }
                    },
                }
            ]
        }
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            hist_path = home / ".gemini" / "config" / "free-router" / "bench-history.json"
            hist_path.parent.mkdir(parents=True, exist_ok=True)
            hist_path.write_text(json.dumps(history), encoding="utf-8")
            profiles = autoconfig._load_bench_profiles(home)
        self.assertIn("infron/demo-savant-1.5:free", profiles)

    def test_tokenlab_v4_dropped_when_v41_in_opencode_peers_only(self) -> None:
        opencode_data = {
            "provider": {
                "tokenlab": {
                    "models": {
                        "DeepSeek-V4-Flash": {"name": "V4"},
                        "DeepSeek-V4.1-Flash": {"name": "V4.1"},
                    }
                }
            }
        }
        meta, peers = versions.build_supersede_bundle(opencode_data=opencode_data)
        chain = [
            "infron/deepseek/deepseek-v4.1-flash:free",
            "tokenlab/DeepSeek-V4-Flash",
            "opencode-go/beam-contributor",
        ]
        kept = versions.drop_superseded_versions(
            chain,
            metadata=meta,
            peers=peers,
        )
        self.assertNotIn("tokenlab/DeepSeek-V4-Flash", kept)
        self.assertIn("infron/deepseek/deepseek-v4.1-flash:free", kept)

    def test_budget_models_skill_omits_superseded_savant_14(self) -> None:
        go_models = {
            "subq-savant-1.4": {
                "tier": "eco",
                "monthly_go_usd": 30,
                "turns_5h": 3000,
                "ctx": 4_194_304,
            },
            "subq-savant-1.5": {
                "tier": "eco",
                "monthly_go_usd": 30,
                "turns_5h": 3000,
                "ctx": 4_194_304,
            },
            "beam-contributor": {"tier": "off_quota", "turns_5h": None, "ctx": 1_000_000},
        }
        with tempfile.TemporaryDirectory() as tmp:
            skill_path = Path(tmp) / "SKILL.md"
            changes = symbiosis.regenerate_budget_models_skill(
                {"go_models": go_models},
                skill_path=skill_path,
                dry_run=False,
            )
            text = skill_path.read_text(encoding="utf-8")
        self.assertTrue(changes)
        self.assertIn("subq-savant-1.5", text)
        self.assertNotIn("subq-savant-1.4", text)

    def test_merge_chain_keeps_healthy_older_when_newer_degraded(self) -> None:
        profiles = {
            "opencode-go/subq-savant-1.5": {
                "status": "degraded_temp",
                "consecutive_failures": 1,
                "latest_ok": False,
                "runtime_degraded": True,
            },
            "opencode-go/subq-savant-1.4": {
                "status": "healthy",
                "consecutive_failures": 0,
                "latest_ok": True,
            },
        }
        with mock.patch.object(versions, "load_go_supersede_metadata", return_value=SAVANT_META):
            kept = autoconfig._merge_chain(
                ["opencode-go/subq-savant-1.4", "opencode-go/subq-savant-1.5"],
                [],
                {"opencode-go"},
                profiles=profiles,
            )
        self.assertEqual(
            kept,
            ["opencode-go/subq-savant-1.4", "opencode-go/subq-savant-1.5"],
        )

    def test_date_suffix_snapshots_supersede_older_same_family(self) -> None:
        older = versions.parse_model_family("infron/deepseek/deepseek-v4.1-flash-1017:free")
        newer = versions.parse_model_family("infron/deepseek/deepseek-v4.1-flash-1214:free")
        rolling = versions.parse_model_family("apinex/free/deepseek-v4.1-flash")
        dated = versions.parse_model_family("apinex/free/deepseek-v4.1-flash-1214")
        self.assertEqual(older.family_key, newer.family_key)
        self.assertEqual(older.snapshot, 1017)
        self.assertEqual(newer.snapshot, 1214)
        self.assertTrue(versions.family_newer(newer, older))
        self.assertEqual(rolling.family_key, dated.family_key)
        self.assertIsNone(rolling.snapshot)
        self.assertEqual(dated.snapshot, 1214)
        self.assertTrue(versions.family_newer(rolling, dated))

        kept_dated = versions.drop_superseded_versions(
            [
                "infron/deepseek/deepseek-v4.1-flash-1017:free",
                "infron/deepseek/deepseek-v4.1-flash-1214:free",
            ]
        )
        self.assertEqual(kept_dated, ["infron/deepseek/deepseek-v4.1-flash-1214:free"])

        kept_rolling = versions.drop_superseded_versions(
            [
                "apinex/free/deepseek-v4.1-flash-1214",
                "apinex/free/deepseek-v4.1-flash",
            ]
        )
        self.assertEqual(kept_rolling, ["apinex/free/deepseek-v4.1-flash"])

        kept_tokenlab = versions.drop_superseded_versions(
            [
                "tokenlab/DeepSeek-V4-Flash",
                "tokenlab/DeepSeek-V4.1-Flash",
            ]
        )
        self.assertEqual(kept_tokenlab, ["tokenlab/DeepSeek-V4.1-Flash"])

    def test_transient_degraded_temp_does_not_requalify_older_version(self) -> None:
        profiles = {
            "tokenlab/DeepSeek-V4.1-Flash": {
                "status": "degraded_temp",
                "consecutive_failures": 1,
                "latest_ok": False,
                "runtime_degraded": True,
            }
        }
        peers = ["tokenlab/DeepSeek-V4.1-Flash"]
        self.assertTrue(
            versions.is_superseded_for_add(
                "tokenlab/DeepSeek-V4-Flash",
                peers,
                profiles=profiles,
            )
        )
        kept_fallback = versions.drop_superseded_versions(
            ["tokenlab/DeepSeek-V4-Flash", "tokenlab/DeepSeek-V4.1-Flash"],
            profiles=profiles,
        )
        self.assertIn("tokenlab/DeepSeek-V4-Flash", kept_fallback)

        durable = {
            "tokenlab/DeepSeek-V4.1-Flash": {
                "status": "hard_dead",
                "consecutive_failures": 2,
                "consecutive_hard_dead": 2,
                "latest_ok": False,
            }
        }
        self.assertFalse(
            versions.is_superseded_for_add(
                "tokenlab/DeepSeek-V4-Flash",
                peers,
                profiles=durable,
            )
        )

    def test_primary_promotion_skips_older_while_newer_not_durably_down(self) -> None:
        import optimize

        profiles = {
            "tokenlab/DeepSeek-V4.1-Flash": {
                "status": "degraded_temp",
                "consecutive_failures": 1,
                "latest_ok": False,
                "runtime_degraded": True,
            },
            "tokenlab/DeepSeek-V4-Flash": {
                "status": "healthy",
                "consecutive_failures": 0,
                "latest_ok": True,
            },
        }
        promoted = versions.drop_superseded_for_add(
            ["tokenlab/DeepSeek-V4-Flash", "tokenlab/MiniCPM-V-4.7-35B-A3B"],
            profiles=profiles,
            peers=["tokenlab/DeepSeek-V4.1-Flash", "tokenlab/DeepSeek-V4-Flash"],
        )
        self.assertNotIn("tokenlab/DeepSeek-V4-Flash", promoted)
        self.assertIn("tokenlab/MiniCPM-V-4.7-35B-A3B", promoted)
        self.assertTrue(hasattr(optimize, "optimize_configs"))

    def test_go_active_excludes_zen_free_from_primary_slots(self) -> None:
        primary = go_sync.prefer_go_head_when_go_active(
            "OPENCODE_PRIMARY_MODELS",
            [
                "opencode/nemotron-3.5-super-vl-free",
                "opencode/big-pickle",
                "opencode-go/beam-contributor",
                "tokenlab/DeepSeek-V4.1-Flash",
            ],
            go_active=True,
        )
        self.assertEqual(
            primary,
            ["opencode-go/beam-contributor", "tokenlab/DeepSeek-V4.1-Flash"],
        )
        self.assertNotIn("opencode/nemotron-3.5-super-vl-free", primary)
        self.assertNotIn("opencode/big-pickle", primary)
        model = go_sync.prefer_go_head_when_go_active(
            "OPENCODE_MODEL",
            ["opencode/big-pickle", "tokenlab/DeepSeek-V4.1-Flash"],
            go_active=True,
        )
        self.assertEqual(model, ["opencode-go/beam-contributor"])
        fallback = go_sync.prefer_go_head_when_go_active(
            "OPENCODE_FALLBACK_MODELS",
            ["opencode/nemotron-3.5-super-vl-free", "opencode/big-pickle", "tokenlab/DeepSeek-V4.1-Flash"],
            go_active=True,
        )
        self.assertIn("opencode/nemotron-3.5-super-vl-free", fallback)
        self.assertIn("opencode/big-pickle", fallback)

    def test_templates_omit_regressed_older_and_zen_primary(self) -> None:
        repo = Path(__file__).resolve().parents[1]
        env_text = (repo / "free-router" / "free-router.env.template").read_text(encoding="utf-8")
        oc_text = (repo / "opencode" / "opencode.json.template").read_text(encoding="utf-8")
        self.assertNotIn("tokenlab/DeepSeek-V4-Flash", env_text)
        self.assertNotIn("apinex/free/deepseek-v4.1-flash-1214", env_text)
        primary = [
            line.split("=", 1)[1]
            for line in env_text.splitlines()
            if line.startswith("OPENCODE_PRIMARY_MODELS=")
        ][0]
        self.assertNotIn("opencode/nemotron-3.5-super-vl-free", primary)
        self.assertNotIn("DeepSeek-V4-Flash", oc_text)
        self.assertNotIn("free/deepseek-v4.1-flash-1214", oc_text)


class VersionSupersedeCatalogPurgeTests(unittest.TestCase):
    def test_sync_purges_superseded_versions_from_opencode_and_cordis(self) -> None:
        import json
        import catalog
        import optimize

        opencode_data = {
            "model": "opencode-go/beam-contributor",
            "provider": {
                "tokenlab": {
                    "models": {
                        "DeepSeek-V4-Flash": {"name": "V4"},
                        "DeepSeek-V4.1-Flash": {"name": "V4.1"},
                    }
                },
                "apinex": {
                    "models": {
                        "free/deepseek-v4.1-flash": {"name": "rolling"},
                        "free/deepseek-v4.1-flash-1214": {"name": "1214"},
                    }
                },
            },
        }
        cordis_docs = [
            {
                "id": "llm-pi-ai",
                "config": {
                    "providers": {
                        "tokenlab": {
                            "models": [
                                {"id": "DeepSeek-V4-Flash"},
                                {"id": "DeepSeek-V4.1-Flash"},
                            ]
                        },
                        "apinex": {
                            "models": [
                                {"id": "free/deepseek-v4.1-flash"},
                                {"id": "free/deepseek-v4.1-flash-1214"},
                            ]
                        },
                    }
                },
            },
            {
                "id": "subagent-model-selection-settings",
                "config": {
                    "allowedModels": [
                        {"provider": "tokenlab", "model": "DeepSeek-V4-Flash"},
                        {"provider": "tokenlab", "model": "DeepSeek-V4.1-Flash"},
                        {"provider": "apinex", "model": "free/deepseek-v4.1-flash"},
                        {"provider": "apinex", "model": "free/deepseek-v4.1-flash-1214"},
                    ]
                },
            },
        ]
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            env_path = tmp_path / "free-router.env"
            oc_path = tmp_path / "opencode.json"
            cp_path = tmp_path / "cordis.patch.yml"
            env_path.write_text(
                "DEEPSEEK_ASK_MODELS=tokenlab/DeepSeek-V4-Flash,tokenlab/DeepSeek-V4.1-Flash\n",
                encoding="utf-8",
            )
            oc_path.write_text(json.dumps(opencode_data), encoding="utf-8")
            cp_path.write_text("[]\n", encoding="utf-8")
            catalogs = {
                "tokenlab": {
                    "DeepSeek-V4-Flash": {"id": "DeepSeek-V4-Flash"},
                    "DeepSeek-V4.1-Flash": {"id": "DeepSeek-V4.1-Flash"},
                },
                "apinex": {
                    "free/deepseek-v4.1-flash": {"id": "free/deepseek-v4.1-flash"},
                    "free/deepseek-v4.1-flash-1214": {"id": "free/deepseek-v4.1-flash-1214"},
                },
            }
            with (
                mock.patch.object(catalog, "ENV_FILE", env_path),
                mock.patch.object(catalog, "OPENCODE_JSON", oc_path),
                mock.patch.object(catalog, "CORDIS_YML", cp_path),
                mock.patch.object(catalog, "ROUTES_TS", tmp_path / "routes.ts"),
                mock.patch.object(catalog, "DYNAMIC_ROUTES_JSON", tmp_path / "dynamic-routes.json"),
                mock.patch.object(catalog, "_load_go_models_for_sync", return_value={}),
                mock.patch.object(optimize, "load_history", return_value={"runs": []}),
            ):
                changes = catalog._sync_free_configs(
                    opencode_data=opencode_data,
                    cordis_docs=cordis_docs,
                    cordis_header="",
                    catalogs=catalogs,
                    errors={},
                    zen_live=[],
                    env_models=catalog._parse_env_models(env_path),
                    dry_run=False,
                )
            written_oc = json.loads(oc_path.read_text(encoding="utf-8"))
            self.assertNotIn("DeepSeek-V4-Flash", written_oc["provider"]["tokenlab"]["models"])
            self.assertIn("DeepSeek-V4.1-Flash", written_oc["provider"]["tokenlab"]["models"])
            self.assertNotIn("free/deepseek-v4.1-flash-1214", written_oc["provider"]["apinex"]["models"])
            self.assertIn("free/deepseek-v4.1-flash", written_oc["provider"]["apinex"]["models"])
            tokenlab_ids = [
                item["id"]
                for item in cordis_docs[0]["config"]["providers"]["tokenlab"]["models"]
            ]
            apinex_ids = [
                item["id"]
                for item in cordis_docs[0]["config"]["providers"]["apinex"]["models"]
            ]
            allowed = [
                f"{row['provider']}/{row['model']}"
                for row in cordis_docs[1]["config"]["allowedModels"]
            ]
            self.assertNotIn("DeepSeek-V4-Flash", tokenlab_ids)
            self.assertNotIn("free/deepseek-v4.1-flash-1214", apinex_ids)
            self.assertNotIn("tokenlab/DeepSeek-V4-Flash", allowed)
            self.assertNotIn("apinex/free/deepseek-v4.1-flash-1214", allowed)
            self.assertTrue(any("PURGE superseded tokenlab/DeepSeek-V4-Flash" in c for c in changes))


if __name__ == "__main__":
    unittest.main()
