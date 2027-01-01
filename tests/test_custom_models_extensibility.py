import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "free-router" / "src"))

import policy
import common
import optimize
import symbiosis
import routes_sync
import autoconfig

apply_config_path = REPO_ROOT / "scripts" / "apply-config.py"
spec = importlib.util.spec_from_file_location("apply_config_custom_test", apply_config_path)
apply_config = importlib.util.module_from_spec(spec)
spec.loader.exec_module(apply_config)


class PolicyFreePaidTaxonomyTests(unittest.TestCase):
    def test_local_and_free_tier_providers_are_classified_free(self):
        for model in ["ollama/qwen3:32b", "lmstudio/devstral"]:
            self.assertEqual(policy.provider_cost_bucket(model), policy.BUCKET_RENEWING_FREE)
            provider, name = model.split("/", 1)
            self.assertTrue(policy.is_free_provider_model(provider, name))
        for model in ["gemini/gemini-2.5-flash", "nvidia/nemotron", "mistral/codestral", "cloudflare/llama-3.3", "cohere/command-a", "modelscope/qwen3", "llm7/gemma4", "amd-radeon/deepseek"]:
            self.assertEqual(policy.provider_cost_bucket(model), policy.BUCKET_SECONDARY_FREE)
            provider, name = model.split("/", 1)
            self.assertTrue(policy.is_free_provider_model(provider, name))
        self.assertIs(common.LOCAL_FREE_PROVIDERS, policy.LOCAL_FREE_PROVIDERS)
        self.assertIs(common.FREE_TIER_PROVIDERS, policy.FREE_TIER_PROVIDERS)

    def test_paid_and_unknown_providers_are_classified_paid(self):
        for model in ["openai/gpt-5", "anthropic/claude-opus-4-6", "xai/grok-4", "deepseek/deepseek-reasoner", "moonshot/kimi-k2", "zai/glm-5", "together/qwen", "fireworks/llama", "perplexity/sonar", "my-custom-proxy/model", "infron/paid-model", "openrouter/anthropic/claude-opus-4.6", "inferaft/paid-model", "inferaft/deepseek-v4.1-flash", "cerebras/llama-3.3-70b", "sambanova/llama", "huggingface/qwen", "ollama-cloud/qwen3", "ovhcloud/llama"]:
            self.assertEqual(policy.provider_cost_bucket(model), policy.BUCKET_PAID)
            provider, name = model.split("/", 1)
            self.assertFalse(policy.is_free_provider_model(provider, name))
        # Removed provider: absent from every free registry and autoconfig.
        self.assertNotIn("inferaft", policy.RENEWING_FREE_PROVIDERS)
        self.assertNotIn("inferaft", policy.PROVIDER_POLICIES)
        self.assertNotIn("inferaft", policy.FREE_ALLOWLIST_PROVIDERS)
        self.assertNotIn("inferaft", autoconfig.KNOWN_PROVIDERS)


class MoonshotFallbackModelsTests(unittest.TestCase):
    def test_moonshot_fallback_models_are_not_retired_k2(self):
        ids = [m["id"] for m in autoconfig.KNOWN_PROVIDERS["moonshot"].fallback_models]
        self.assertTrue(ids)
        self.assertFalse(any(i.startswith("kimi-k2") for i in ids), ids)


class OptimizeAndSymbiosisCustomModelsTests(unittest.TestCase):
    def test_is_paid_label_handles_all_user_providers_and_custom_local(self):
        paid = ["openai/gpt-5", "anthropic/claude-opus-4-6", "xai/grok-4", "deepseek/deepseek-reasoner", "my-company-proxy/coder", "infron/paid-model", "openrouter/openai/gpt-5", "inferaft/other", "inferaft/deepseek-v4.1-flash", "opencode-go/beam-contributor", "cerebras/llama-3.3-70b", "sambanova/llama", "huggingface/qwen", "ollama-cloud/qwen3", "ovhcloud/llama"]
        free = ["ollama/qwen3:32b", "lmstudio/devstral", "gemini/gemini-2.5-flash", "mistral/codestral", "infron/model:free", "openrouter/model:free", "routeway/model:free"]
        for label in paid:
            self.assertTrue(optimize._is_paid_label(label))
        for label in free:
            self.assertFalse(optimize._is_paid_label(label))
        self.assertFalse(optimize._is_paid_label("my-vllm/qwen3", local_providers={"my-vllm"}))
        self.assertTrue(optimize._is_paid_label("my-vllm/qwen3"))

    def test_build_model_metadata_and_dynamic_routes_never_leak_paid_user_models(self):
        opencode_data = {
            "provider": {
                "openai": {"options": {"baseURL": "https://api.openai.com/v1", "apiKey": "sk-test"}, "models": {"gpt-5": {}}},
                "anthropic": {"options": {"baseURL": "https://api.anthropic.com/v1", "apiKey": "sk-ant-test"}, "models": {"claude-opus-4-6": {}}},
                "my-remote": {"options": {"baseURL": "https://proxy.example.com/v1", "apiKey": "tok"}, "models": {"private-coder": {}}},
                "my-local": {"options": {"baseURL": "http://127.0.0.1:8000/v1"}, "models": {"qwen3-local": {}}},
                "ollama": {"options": {"baseURL": "http://localhost:11434/v1"}, "models": {"qwen3:32b": {}}},
                "gemini": {"options": {"apiKey": "AIza-test"}, "models": {"gemini-2.5-flash": {}}},
                "infron": {"models": {"good:free": {}, "paid-trap": {}}},
            }
        }
        meta = optimize._build_model_metadata(opencode_data, [], [])
        for key in ["openai/gpt-5", "anthropic/claude-opus-4-6", "my-remote/private-coder", "infron/paid-trap"]:
            self.assertNotIn(key, meta)
        for key in ["ollama/qwen3:32b", "my-local/qwen3-local", "gemini/gemini-2.5-flash", "infron/good:free"]:
            self.assertIn(key, meta)
            self.assertFalse(meta[key].get("paid"))
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "routes.json"
            symbiosis.generate_dynamic_routes(opencode_data, meta, {}, {}, output_path=out, dry_run=False)
            data = json.loads(out.read_text())
            routes = data.get("free_routes", data)
            for key in ["ollama/qwen3:32b", "my-local/qwen3-local", "gemini/gemini-2.5-flash", "infron/good:free"]:
                self.assertIn(key, routes)
            for key in ["openai/gpt-5", "anthropic/claude-opus-4-6", "my-remote/private-coder", "infron/paid-trap"]:
                self.assertNotIn(key, routes)

    def test_heal_opencode_agents_preserves_explicit_paid_top_and_agent_models(self):
        opencode_data = {
            "model": "anthropic/claude-opus-4-6",
            "agents": {"architect": {"model": "openai/gpt-5"}, "worker": {"model": "infron/good:free"}},
            "provider": {"infron": {"models": {"good:free": {}}}},
        }
        meta = {
            "infron/good:free": {
                "provider": "infron",
                "id": "good:free",
                "ctx": 1_000_000,
                "vision": False,
                "uncensored": False,
                "paid": False,
            }
        }
        profiles = {
            "infron/good:free": {
                "overall": 0.90,
                "coding": 0.90,
                "agent": 0.90,
                "analyze": 0.90,
                "reasoning": 0.90,
                "consecutive_failures": 0,
                "latest_ok": True,
                "samples": 3,
                "avg_latency_s": 1.2,
                "status": "healthy",
            }
        }
        optimize._heal_opencode_agents(opencode_data, meta, profiles, [], dry_run=False, go_models=[])
        self.assertEqual(opencode_data["model"], "anthropic/claude-opus-4-6")
        self.assertEqual(opencode_data["agents"]["architect"]["model"], "openai/gpt-5")

    def test_split_paid_tail_keeps_user_paid_models_in_paid_tail(self):
        free_items, paid_items = optimize._split_paid_tail(["infron/good:free", "ollama/qwen3:32b", "openai/gpt-5", "anthropic/claude-opus-4-6"])
        self.assertEqual(free_items, ["infron/good:free", "ollama/qwen3:32b"])
        self.assertEqual(paid_items, ["openai/gpt-5", "anthropic/claude-opus-4-6"])


class RoutesSyncPaidGuardTests(unittest.TestCase):
    def test_align_routes_does_not_inject_paid_model_into_free_route_arrays(self):
        routes_text = (REPO_ROOT / "opencode" / "plugins" / "subagent-model-guard" / "routes.ts").read_text(encoding="utf-8")
        updated, changes = routes_sync.align_routes_text(
            routes_text,
            {"architect": "anthropic/claude-opus-4-6", "worker": "ollama/qwen3:32b", "fast": "gemini/gemini-2.5-flash"},
        )
        self.assertTrue(changes)
        defaults = routes_sync.parse_builtin_defaults(updated)
        self.assertEqual(defaults["architect"], "anthropic/claude-opus-4-6")
        self.assertEqual(defaults["worker"], "ollama/qwen3:32b")
        self.assertEqual(defaults["fast"], "gemini/gemini-2.5-flash")
        self.assertNotIn("anthropic/claude-opus-4-6", routes_sync._array_entries(updated, "ARCHITECT_ROUTES"))
        self.assertIn("ollama/qwen3:32b", routes_sync._array_entries(updated, "CODING_WORKER_ROUTES"))
        self.assertIn("gemini/gemini-2.5-flash", routes_sync._array_entries(updated, "FAST_ROUTES"))


class ApplyOpencodePluginMergeTests(unittest.TestCase):
    def _setup(self, td):
        repo = Path(td) / "repo"
        home = Path(td) / "home"
        (repo / "opencode").mkdir(parents=True)
        template_obj = {
            "plugins": [
                "$HOME/.config/opencode/plugins/desktop-notify",
                {
                    "package": "$HOME/.config/opencode/plugins/refusal-fallback",
                    "options": {"chain": ["routeway/default:free"]},
                },
                {
                    "package": "$HOME/.config/opencode/plugins/subagent-model-guard",
                    "options": {"maxFollowUpsPerChild": 1},
                },
            ],
            "provider": {},
        }
        (repo / "opencode" / "opencode.json.template").write_text(json.dumps(template_obj, indent=2), encoding="utf-8")
        (repo / "opencode" / "AGENTS.md").write_text("agents", encoding="utf-8")
        (home / ".config" / "opencode").mkdir(parents=True)
        return repo, home

    def _run(self, force):
        with tempfile.TemporaryDirectory() as td:
            repo, home = self._setup(td)
            local = home / ".config" / "opencode" / "opencode.json"
            plugin_path = str(home / ".config" / "opencode" / "plugins" / "my-custom-plugin")
            guard_pkg = str(home / ".config" / "opencode" / "plugins" / "subagent-model-guard")
            rf_pkg = str(home / ".config" / "opencode" / "plugins" / "refusal-fallback")
            local.write_text(json.dumps({
                "plugins": [
                    str(home / ".config" / "opencode" / "plugins" / "desktop-notify"),
                    {"package": rf_pkg, "options": {"chain": ["routeway/custom:free"]}},
                    {"package": guard_pkg, "options": {"maxFollowUpsPerChild": 1, "allowUnknownRoutes": True, "allowPaidP2": True}},
                    plugin_path,
                    {"package": "my-npm-plugin@1.0.0", "options": {"debug": True}},
                ],
                "provider": {},
            }, indent=2), encoding="utf-8")
            template = repo / "opencode" / "opencode.json.template"
            os.utime(template, (local.stat().st_mtime + 10, local.stat().st_mtime + 10))
            tracker = apply_config.Tracker(dry_run=False, no_backup=True)
            with patch.object(apply_config, "REPO_DIR", repo), patch.object(apply_config, "HOME", home):
                apply_config.apply_opencode(tracker, force_templates=force)
            self.assertFalse(tracker.errors)
            result = json.loads(local.read_text(encoding="utf-8"))
            plugins = result["plugins"]
            guard = next(p for p in plugins if isinstance(p, dict) and "subagent-model-guard" in str(p.get("package") or ""))
            if force:
                self.assertNotIn("allowUnknownRoutes", guard.get("options", {}))
                self.assertNotIn("allowPaidP2", guard.get("options", {}))
                self.assertNotIn(plugin_path, plugins)
                self.assertFalse(any(isinstance(p, dict) and p.get("package") == "my-npm-plugin@1.0.0" for p in plugins))
            else:
                self.assertTrue(guard["options"]["allowUnknownRoutes"])
                self.assertTrue(guard["options"]["allowPaidP2"])
                self.assertEqual(guard["options"]["maxFollowUpsPerChild"], 1)
                self.assertIn(plugin_path, plugins)
                self.assertTrue(any(isinstance(p, dict) and p.get("package") == "my-npm-plugin@1.0.0" for p in plugins))

    def test_apply_opencode_preserves_custom_plugin_options_and_extra_plugins_even_when_template_is_newer(self):
        self._run(False)

    def test_apply_opencode_force_templates_resets_plugins(self):
        self._run(True)


if __name__ == "__main__":
    unittest.main()
