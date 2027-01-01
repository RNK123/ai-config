#!/usr/bin/env python3
"""Regression tests for free-router quality, context, config, critic, and cordis parity fixes."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "free-router" / "src"
CLI_BIN = REPO_ROOT / "free-router" / "bin" / "free-router"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import catalog  # noqa: E402
import optimize  # noqa: E402
import server  # noqa: E402
import symbiosis  # noqa: E402


def _load_cli():
    loader = importlib.machinery.SourceFileLoader("free_router_cli_opt_test", str(CLI_BIN))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class FreeRouterQualityOptimizationTests(unittest.TestCase):
    def _prof(self, **kwargs):
        base = {
            "coding": 1.0,
            "overall": 1.0,
            "reasoning": 1.0,
            "analyze": 1.0,
            "agent": 1.0,
            "clean_rate": 1.0,
            "avg_latency_s": 3.0,
            "consecutive_failures": 0,
            "latest_ok": True,
            "runtime_degraded": False,
            "pub_coding": 0.50,
            "pub_agent": 0.50,
            "pub_reasoning": 0.50,
            "pub_general": 0.50,
            "pub_matched": False,
        }
        base.update(kwargs)
        return base

    def test_draft_primary_gate_symmetry_keeps_benchmarked_coders_ahead_of_unmatched_nano(self) -> None:
        labels = [
            "tokenlab/DeepSeek-V4.1-Flash",
            "groq/openai/gpt-oss-120b",
            "infron/deepseek/deepseek-v4.1-flash:free",
            "openrouter/z-ai/glm-5.3:free",
            "vercel/openai/gpt-5.4-nano",
            "gemini/gemini-3.1-flash-lite-preview",
            "groq/qwen/qwen3.8-27b",
        ]
        profiles = {
            "tokenlab/DeepSeek-V4.1-Flash": self._prof(coding=0.95, overall=0.95, pub_coding=0.78, pub_matched=True),
            "groq/openai/gpt-oss-120b": self._prof(coding=0.96, overall=0.95, pub_coding=0.71, pub_matched=True),
            "infron/deepseek/deepseek-v4.1-flash:free": self._prof(coding=0.94, overall=0.94, pub_coding=0.76, pub_matched=True),
            "openrouter/z-ai/glm-5.3:free": self._prof(coding=0.92, overall=0.92, pub_coding=0.69, pub_matched=True),
            "vercel/openai/gpt-5.4-nano": self._prof(coding=1.0, overall=1.0, pub_coding=0.50, pub_matched=False),
            "gemini/gemini-3.1-flash-lite-preview": self._prof(coding=1.0, overall=1.0, pub_coding=0.50, pub_matched=False),
            "groq/qwen/qwen3.8-27b": self._prof(coding=1.0, overall=1.0, pub_coding=0.23, pub_matched=True),
        }
        ranked = optimize._rank_candidates(labels, profiles, optimize.draft_rank_score, coding_rank=True)
        primaries = optimize._select_primaries(
            ranked,
            profiles,
            optimize.draft_primary_gate,
            min_score=0.80,
            max_count=11,
            skip_weak_public_coding=True,
        )
        self.assertIn("tokenlab/DeepSeek-V4.1-Flash", primaries)
        self.assertIn("groq/openai/gpt-oss-120b", primaries)
        self.assertIn("infron/deepseek/deepseek-v4.1-flash:free", primaries)
        self.assertIn("openrouter/z-ai/glm-5.3:free", primaries)
        self.assertNotIn("groq/qwen/qwen3.8-27b", primaries)
        # Unmatched nano/flash-lite models must not lock out or outrank matched strong coders.
        self.assertLess(
            primaries.index("groq/openai/gpt-oss-120b"),
            primaries.index("vercel/openai/gpt-5.4-nano") if "vercel/openai/gpt-5.4-nano" in primaries else 999,
        )

    def test_opencode_primary_models_filters_lightweight_nano_and_flash_lite_when_strong_exist(self) -> None:
        go_meta = {"beam-contributor": {"tier": "off_quota", "ctx": 1_000_000, "apis": ["chat-completions"]}}
        merged = optimize._merge_primary_go_models(
            "OPENCODE_PRIMARY_MODELS",
            [
                "vercel/openai/gpt-5.4-nano",
                "gemini/gemini-3.1-flash-lite-preview",
                "tokenlab/DeepSeek-V4.1-Flash",
            ],
            ["opencode-go/beam-contributor"],
            go_models_meta=go_meta,
        )
        self.assertEqual(merged, ["opencode-go/beam-contributor", "tokenlab/DeepSeek-V4.1-Flash"])
        self.assertNotIn("vercel/openai/gpt-5.4-nano", merged)
        self.assertNotIn("gemini/gemini-3.1-flash-lite-preview", merged)

        # Safety fallback: if ONLY lightweight models exist, do not empty the primary list.
        fallback_only = optimize._merge_primary_go_models(
            "OPENCODE_PRIMARY_MODELS",
            ["vercel/openai/gpt-5.4-nano", "gemini/gemini-3.1-flash-lite-preview"],
            [],
            go_models_meta={},
        )
        self.assertEqual(fallback_only, ["vercel/openai/gpt-5.4-nano", "gemini/gemini-3.1-flash-lite-preview"])

    def test_mega_context_inference_respects_explicit_limits_and_name_tags(self) -> None:
        oc_data = {
            "provider": {
                "requesty": {
                    "models": {
                        "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning": {
                            "name": "Nemotron 3 Nano Omni 30B (Requesty Free 131K)",
                            "cost": {"input": 0, "output": 0},
                        },
                        "nvidia/nemotron-3-ultra-550b-a55b": {
                            "name": "Nemotron 3 Ultra 550B (Requesty Free 1M)",
                            "cost": {"input": 0, "output": 0},
                        },
                    }
                },
                "vercel": {
                    "models": {
                        "nvidia/nemotron-3-super-120b-a12b": {
                            "name": "NVIDIA Nemotron 3 Super 120B A12B",
                            "cost": {"input": 0.15, "output": 0.65},
                            "limit": {"context": 256000, "output": 65536},
                        }
                    }
                },
                "gemini": {
                    "models": {
                        "gemini-3.6-flash": {
                            "name": "Gemini 3.6 Flash",
                        }
                    }
                },
            }
        }
        meta = optimize._build_model_metadata(oc_data, [], [])
        self.assertEqual(meta["requesty/nvidia/nemotron-3-nano-omni-30b-a3b-reasoning"]["ctx"], 131072)
        self.assertEqual(meta["vercel/nvidia/nemotron-3-super-120b-a12b"]["ctx"], 256000)
        self.assertEqual(meta["requesty/nvidia/nemotron-3-ultra-550b-a55b"]["ctx"], 1000000)
        self.assertEqual(meta["gemini/gemini-3.6-flash"]["ctx"], 1000000)
        mega = [lbl for lbl, m in meta.items() if m["ctx"] >= 900_000]
        self.assertNotIn("requesty/nvidia/nemotron-3-nano-omni-30b-a3b-reasoning", mega)
        self.assertNotIn("vercel/nvidia/nemotron-3-super-120b-a12b", mega)
        self.assertIn("requesty/nvidia/nemotron-3-ultra-550b-a55b", mega)
        self.assertIn("gemini/gemini-3.6-flash", mega)

    def test_load_config_preserves_dynamic_deepseek_and_opencode_env_keys(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env_file = Path(td) / "free-router.env"
            env_file.write_text(
                "\n".join(
                    [
                        "DEEPSEEK_GEMINI_RPM=12",
                        "DEEPSEEK_VERCEL_RPM=10",
                        "DEEPSEEK_CRITIC_REASONING_EFFORT=high",
                        "DEEPSEEK_MCP_AGENT_MAX_TIMEOUT=150",
                        "OPENCODE_CUSTOM_FLAG=1",
                        "UNRELATED_KEY=should_ignore",
                        "_PRIVATE_KEY=should_ignore",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            server._LOAD_CONFIG_CACHE = None
            with (
                mock.patch.object(server, "ENV_PATH", env_file),
                mock.patch.object(server, "_cached_discover_local_provider_keys", return_value={}),
                mock.patch.dict(os.environ, {"DEEPSEEK_NVIDIA_RPM": "30"}, clear=False),
            ):
                cfg = server.load_config()
            self.assertEqual(cfg.get("DEEPSEEK_GEMINI_RPM"), "12")
            self.assertEqual(cfg.get("DEEPSEEK_VERCEL_RPM"), "10")
            self.assertEqual(cfg.get("DEEPSEEK_NVIDIA_RPM"), "30")
            self.assertEqual(cfg.get("DEEPSEEK_CRITIC_REASONING_EFFORT"), "high")
            self.assertEqual(cfg.get("DEEPSEEK_MCP_AGENT_MAX_TIMEOUT"), "150")
            self.assertEqual(cfg.get("OPENCODE_CUSTOM_FLAG"), "1")
            self.assertNotIn("UNRELATED_KEY", cfg)
            self.assertNotIn("_PRIVATE_KEY", cfg)

    def test_critic_mode_uses_draft_chain_and_medium_effort_and_cli_review_no_double_prompt(self) -> None:
        captured: dict = {}

        def fake_call_llm(messages, **kwargs):
            captured["messages"] = messages
            captured["kwargs"] = kwargs
            return "[VERDICT: PASS]", "opencode-go/beam-contributor"

        cfg = {
            "DEEPSEEK_BACKEND": "openai",
            "DEEPSEEK_ASK_PRIMARY": "gemini/gemini-3.1-flash-lite-preview",
            "DEEPSEEK_ASK_MODELS": "gemini/gemini-3.1-flash-lite-preview",
            "DEEPSEEK_DRAFT_PRIMARY": "opencode-go/beam-contributor,infron/deepseek/deepseek-v4.1-flash:free",
            "DEEPSEEK_DRAFT_MODELS": "opencode-go/beam-contributor,infron/deepseek/deepseek-v4.1-flash:free",
        }
        with (
            mock.patch.object(server, "load_config", return_value=cfg),
            mock.patch.object(server, "call_llm", side_effect=fake_call_llm),
        ):
            res = server.handle_tool_call("free_ask", {"prompt": "diff --git a/f b/f", "mode": "critic"})
        self.assertFalse(res["isError"])
        self.assertEqual(captured["kwargs"]["primary_key"], "DEEPSEEK_DRAFT_PRIMARY")
        self.assertEqual(captured["kwargs"]["chain_key"], "DEEPSEEK_DRAFT_MODELS")
        self.assertEqual(captured["kwargs"]["reasoning_effort"], "medium")
        self.assertGreaterEqual(captured["kwargs"]["max_tokens"], 4096)

        cli = _load_cli()
        dispatched: dict = {}

        def fake_dispatch(tool, args):
            dispatched["tool"] = tool
            dispatched["args"] = args

        ns = SimpleNamespace(
            diff=True,
            staged=False,
            cached=False,
            diff_range=None,
            files=[],
            cwd=".",
            instruction="Focus on auth",
            max_tokens=4096,
            exclude_model=None,
            allow_paid=False,
        )
        with (
            mock.patch.object(cli, "read_git_diff", return_value="diff --git a/a.py b/a.py\n+x = 1\n"),
            mock.patch.object(cli, "dispatch", side_effect=fake_dispatch),
        ):
            cli.cmd_review(ns)
        self.assertEqual(dispatched["tool"], "free_ask")
        self.assertEqual(dispatched["args"]["mode"], "critic")
        self.assertNotIn("system", dispatched["args"])
        self.assertNotIn("Perform an independent adversarial review", dispatched["args"]["prompt"])
        self.assertIn("Focus on auth", dispatched["args"]["prompt"])

    def test_write_draft_upgrades_to_mega_for_large_context_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            big_ref = root / "ref.txt"
            big_ref.write_text("x" * 2000, encoding="utf-8")
            small_ref = root / "small.txt"
            small_ref.write_text("y" * 100, encoding="utf-8")
            out_file = root / "out.py"
            calls: list[dict] = []

            def fake_call_llm(messages, **kwargs):
                calls.append({"messages": messages, "kwargs": kwargs})
                return "print('ok')", "opencode-go/beam-contributor"

            cfg = {
                "DEEPSEEK_BACKEND": "openai",
                "DEEPSEEK_DRAFT_PRIMARY": "groq/openai/gpt-oss-120b",
                "DEEPSEEK_DRAFT_MODELS": "groq/openai/gpt-oss-120b",
                "DEEPSEEK_ANALYZE_MEGA_PRIMARY": "opencode-go/beam-contributor",
                "DEEPSEEK_ANALYZE_MEGA_MODELS": "opencode-go/beam-contributor",
            }
            with (
                mock.patch.object(server, "load_config", return_value=cfg),
                mock.patch.object(server, "MAX_CONTEXT_BYTES_HTTP", 500),
                mock.patch.object(server, "MAX_CONTEXT_BYTES_MEGA", 10000),
                mock.patch.object(server, "call_llm", side_effect=fake_call_llm),
            ):
                res_big = server.handle_tool_call(
                    "free_write_draft",
                    {"output_path": str(out_file), "instruction": "write script", "context_paths": [str(big_ref)]},
                )
                res_small = server.handle_tool_call(
                    "free_write_draft",
                    {"output_path": str(out_file), "instruction": "write script", "context_paths": [str(small_ref)]},
                )
            self.assertFalse(res_big["isError"])
            self.assertFalse(res_small["isError"])
            self.assertEqual(calls[0]["kwargs"]["primary_key"], "DEEPSEEK_ANALYZE_MEGA_PRIMARY")
            self.assertEqual(calls[0]["kwargs"]["chain_key"], "DEEPSEEK_ANALYZE_MEGA_MODELS")
            self.assertEqual(calls[0]["kwargs"]["per_attempt_timeout_override"], 90)
            self.assertNotIn("[TRUNCATED]", calls[0]["messages"][1]["content"])
            self.assertEqual(calls[1]["kwargs"]["primary_key"], "DEEPSEEK_DRAFT_PRIMARY")
            self.assertEqual(calls[1]["kwargs"]["chain_key"], "DEEPSEEK_DRAFT_MODELS")

    def test_symbiosis_dynamic_routes_uses_pub_scores_for_unbenchmarked_go_models(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_path = Path(td) / "dynamic-routes.json"
            meta = {
                "vercel/openai/gpt-5.4-nano": {"provider": "vercel", "id": "openai/gpt-5.4-nano", "paid": False, "ctx": 400000},
            }
            profiles = {
                "vercel/openai/gpt-5.4-nano": {"overall": 1.0, "reasoning": 1.0, "coding": 1.0, "avg_latency_s": 1.0},
            }
            cat = {
                "go_models": {
                    "kimi-k3.1-pro": {"tier": "pro", "ctx": 1_000_000, "reasoning": True},
                    "beam-contributor": {"tier": "off_quota", "ctx": 1_000_000, "reasoning": True},
                }
            }
            pub_scores = {
                "opencode-go/kimi-k3.1-pro": {"matched": True, "pub_reasoning": 0.92, "pub_coding": 0.90, "pub_general": 0.90},
                "vercel/openai/gpt-5.4-nano": {"matched": True, "pub_reasoning": 0.35, "pub_coding": 0.35, "pub_general": 0.35},
            }
            symbiosis.generate_dynamic_routes(
                {"model": "opencode-go/beam-contributor"},
                meta,
                profiles,
                cat,
                output_path=out_path,
                dry_run=False,
                pub_scores=pub_scores,
            )
            dyn = json.loads(out_path.read_text(encoding="utf-8"))
            for role in ("boss", "architect", "reviewer"):
                pool = dyn["suggestion_pools"][role]
                self.assertLess(
                    pool.index("opencode-go/kimi-k3.1-pro"),
                    pool.index("vercel/openai/gpt-5.4-nano"),
                    f"expected kimi-k3.1-pro ahead of nano in {role}: {pool}",
                )

    def test_cordis_heal_checks_profile_failures_and_template_has_zero_orphan_allowed_models(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cordis_p = Path(td) / "cordis.patch.yml"
            doc = [
                {"id": "agent-default-model", "config": {"provider": "openrouter", "model": "recursive/flint-v1.1:free"}},
                {
                    "id": "subagent-model-selection-settings",
                    "config": {
                        "defaultModel": {"provider": "openrouter", "model": "recursive/flint-v1.1:free"},
                        "allowedModels": [
                            {"provider": "openrouter", "model": "recursive/flint-v1.1:free"},
                            {"provider": "infron", "model": "deepseek/deepseek-v4.1-flash:free"},
                        ],
                    },
                },
            ]
            cordis_p.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
            meta = {
                "openrouter/recursive/flint-v1.1:free": {"provider": "openrouter", "paid": False, "uncensored": False},
                "infron/deepseek/deepseek-v4.1-flash:free": {"provider": "infron", "paid": False, "uncensored": False},
            }
            profiles = {
                "openrouter/recursive/flint-v1.1:free": {"overall": 0.50, "consecutive_failures": 2},
                "infron/deepseek/deepseek-v4.1-flash:free": {"overall": 0.98, "consecutive_failures": 0},
            }
            changes = symbiosis.heal_cordis_defaults(cordis_p, meta, profiles, dry_run=False)
            self.assertEqual(len(changes), 2)
            healed = yaml.safe_load(cordis_p.read_text(encoding="utf-8"))
            self.assertEqual(healed[0]["config"], {"provider": "infron", "model": "deepseek/deepseek-v4.1-flash:free"})

        # Verify repo template has zero orphan allowedModels providers and a valid non-orphan default
        tpl = yaml.safe_load((REPO_ROOT / "dsh" / "cordis.patch.yml.template").read_text(encoding="utf-8"))
        c_provs, def_entry, sub_entry = catalog._cordis_sections(tpl)
        def_cfg = (def_entry or {}).get("config") or {}
        sub_def = (sub_entry or {}).get("config", {}).get("defaultModel") or {}
        self.assertTrue(def_cfg.get("provider") and def_cfg.get("model"), f"invalid cordis default: {def_cfg}")
        self.assertIn(def_cfg["provider"], c_provs, f"orphan default provider: {def_cfg}")
        self.assertEqual(sub_def, def_cfg)
        for row in (sub_entry or {}).get("config", {}).get("allowedModels", []):
            self.assertIn(row["provider"], c_provs, f"orphan provider in allowedModels: {row}")

    def test_catalog_sync_persists_limits_and_filters_orphan_cordis_providers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_path = Path(td)
            env_path = tmp_path / "free-router.env"
            oc_path = tmp_path / "opencode.json"
            cp_path = tmp_path / "cordis.patch.yml"
            env_path.write_text("DEEPSEEK_ASK_MODELS=infron/deepseek/deepseek-v4.1-flash:free\n", encoding="utf-8")
            oc_data = {
                "provider": {
                    "infron": {"models": {"deepseek/deepseek-v4.1-flash:free": {"name": "DeepSeek V4.1 Flash"}}},
                    "requesty": {"models": {}},
                }
            }
            oc_path.write_text(json.dumps(oc_data), encoding="utf-8")
            cordis_docs = [
                {
                    "id": "llm-pi-ai",
                    "name": "@deepseek-ai/dsh-llm-pi-ai",
                    "config": {
                        "providers": {
                            "infron": {
                                "models": [{"id": "deepseek/deepseek-v4.1-flash:free", "name": "DeepSeek V4.1 Flash"}]
                            }
                        }
                    },
                },
                {
                    "id": "subagent-model-selection-settings",
                    "name": "@deepseek-ai/dsh-tool-subagent/model-selection-settings",
                    "config": {
                        "allowedModels": [
                            {"provider": "infron", "model": "deepseek/deepseek-v4.1-flash:free"},
                            {"provider": "gemini", "model": "gemini-3.6-flash"},
                        ]
                    },
                },
            ]
            cp_path.write_text(yaml.safe_dump(cordis_docs, sort_keys=False), encoding="utf-8")
            raw_req = {
                "id": "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning",
                "context_length": 131072,
                "max_output_tokens": 16384,
                "pricing": {"prompt": "0", "completion": "0"},
            }
            with (
                mock.patch.object(catalog, "ENV_FILE", env_path),
                mock.patch.object(catalog, "OPENCODE_JSON", oc_path),
                mock.patch.object(catalog, "CORDIS_YML", cp_path),
                mock.patch.object(catalog, "ROUTES_TS", tmp_path / "routes.ts"),
                mock.patch.object(catalog, "DYNAMIC_ROUTES_JSON", tmp_path / "dynamic-routes.json"),
                mock.patch.object(catalog, "_load_go_models_for_sync", return_value={}),
                mock.patch.object(
                    catalog,
                    "_qualify_new_candidates",
                    return_value=([("requesty", raw_req["id"], raw_req, {"ok": True})], [], []),
                ),
                mock.patch.object(optimize, "load_history", return_value={"runs": []}),
            ):
                catalog._sync_free_configs(
                    opencode_data=oc_data,
                    cordis_docs=cordis_docs,
                    cordis_header="",
                    catalogs={
                        "infron": {"deepseek/deepseek-v4.1-flash:free": {"id": "deepseek/deepseek-v4.1-flash:free"}},
                        "requesty": {raw_req["id"]: raw_req},
                    },
                    errors={},
                    zen_live=[],
                    env_models={"DEEPSEEK_ASK_MODELS": ["infron/deepseek/deepseek-v4.1-flash:free"]},
                    dry_run=False,
                    qualify_new=True,
                )
            saved_oc = json.loads(oc_path.read_text(encoding="utf-8"))
            req_entry = saved_oc["provider"]["requesty"]["models"][raw_req["id"]]
            self.assertEqual(req_entry.get("limit"), {"context": 131072, "output": 16384})
            saved_cordis = yaml.safe_load(cp_path.read_text(encoding="utf-8"))
            allowed = saved_cordis[1]["config"]["allowedModels"]
            self.assertEqual(allowed, [{"provider": "infron", "model": "deepseek/deepseek-v4.1-flash:free"}])


if __name__ == "__main__":
    unittest.main()
