import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC = REPO_ROOT / "free-router" / "src"
sys.path.insert(0, str(SRC))

import client_model_sync as cms  # noqa: E402


def _routes():
    return {
        "go_off_quota": ["opencode-go/beam-contributor", "opencode-go/iceman-contributor-free"],
        "go_eco": [
            "opencode-go/claude-haiku-5-5",
            "opencode-go/deepseek-v4.1-flash",
            "opencode-go/glm-5.3",
        ],
        "go_pro": ["opencode-go/deepseek-v4-pro", "opencode-go/kimi-k3.1-pro"],
        "go_reviewer": ["opencode-go/glm-5.4"],
        "go_heavy": ["opencode-go/grok-4.7"],
        "suggestion_pools": {
            "worker": ["opencode/deepseek-v4.1-flash-free", "opencode-go/deepseek-v4.1-flash", "opencode-go/beam-contributor"],
            "general": ["opencode-go/muse-ember-1.1"],
        },
        "builtin_agent_defaults": {"default": "opencode-go/beam-contributor", "worker": "opencode-go/beam-contributor"},
        "free_routes": ["apinex/free/claude-sonnet-4.6"],
    }


class TestClientModelSync(unittest.TestCase):
    def test_ordered_labels_dedup_and_priority(self):
        r = _routes()
        labels = cms.ordered_opencode_labels(r)
        self.assertEqual(labels[0], "opencode-go/beam-contributor")
        self.assertEqual(labels[1], "opencode-go/iceman-contributor-free")
        self.assertEqual(labels.count("opencode-go/beam-contributor"), 1)
        self.assertIn("apinex/free/claude-sonnet-4.6", labels)

    def test_ordered_labels_missing_none(self):
        self.assertEqual(cms.ordered_opencode_labels(None), [])
        self.assertEqual(cms.ordered_opencode_labels({}), [])
        self.assertEqual(cms.ordered_opencode_labels({"go_eco": None}), [])

    def test_load_dynamic_routes_missing_invalid(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            self.assertEqual(cms.load_dynamic_routes(tmp / "nope.json"), {})
            bad = tmp / "bad.json"
            bad.write_text("{not json")
            self.assertEqual(cms.load_dynamic_routes(bad), {})

    def test_split_labels(self):
        r = _routes()
        api, gozen = cms.split_labels(r)
        # gozen contains opencode-go/ and opencode/
        self.assertTrue(all(l.startswith("opencode-go/") or l.startswith("opencode/") for l in gozen))
        # api contains neither
        self.assertTrue(all(not (l.startswith("opencode-go/") or l.startswith("opencode/")) for l in api))
        self.assertIn("opencode-go/beam-contributor", gozen)
        self.assertIn("opencode/deepseek-v4.1-flash-free", gozen)
        self.assertIn("apinex/free/claude-sonnet-4.6", api)
        # no overlap
        self.assertEqual(set(api) & set(gozen), set())

    def test_derive_t3_no_favorites(self):
        r = _routes()
        d = cms.derive_t3_sync(r)
        self.assertNotIn("favorites", d)
        self.assertNotIn("freerouter_favorites", d)
        self.assertNotIn("opencode_favorites", d)

    def test_derive_t3_no_known_hidden_none(self):
        d = cms.derive_t3_sync(_routes())
        self.assertIsNone(d["hidden_models"])

    def test_derive_t3_known_hidden_exact(self):
        r = _routes()
        known = ["opencode-go/beam-contributor", "opencode-go/claude-haiku-5-5", "gemini/gemini-3.6-flash", "apinex/free/claude-sonnet-4.6"]
        d = cms.derive_t3_sync(r, known_models=known)
        api, gozen = cms.split_labels(r)
        self.assertEqual(d["hidden_models"]["freerouter"], sorted(set(known) - set(api)))
        self.assertEqual(d["hidden_models"]["opencode"], sorted(set(known) - set(gozen)))

    def test_derive_t3_provider_instances(self):
        r = _routes()
        settings = {"providerInstances": {"opencode": {"driver": "opencode", "enabled": True, "usageAccess": "allowed"}}}
        d = cms.derive_t3_sync(r, existing_settings=settings)
        self.assertIn("freerouter", d["providerInstances"])
        self.assertEqual(d["providerInstances"]["freerouter"]["driver"], "opencode")
        self.assertEqual(d["providerInstances"]["freerouter"]["displayName"], "FreeRouter")
        # opencode displayName added because absent
        self.assertIn("opencode", d["providerInstances"])
        self.assertEqual(d["providerInstances"]["opencode"].get("displayName"), "OpenCode Go/Zen")

    def test_sync_t3_preserves_and_dry_run(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            settings = {
                "favorites": [
                    {"provider": "opencode", "model": "opencode-go/old"},
                    {"provider": "freerouter", "model": "api/old"},
                    {"provider": "antigravity", "model": "gemini-4-neon"},
                ],
                "providerModelPreferences": {
                    "opencode": {"hiddenModels": ["x"], "modelOrder": [], "extraKey": 42},
                    "antigravity": {"modelOrder": ["gemini-4-neon"], "hiddenModels": []},
                    "other": {"foo": "bar"},
                },
                "defaultModelSelection": {"instanceId": "antigravity", "model": "gemini-4-neon"},
                "textGenerationModelSelection": {"instanceId": "opencode", "model": "gemini/gemini-3.5-flash-lite"},
                "providerInstances": {
                    "antigravity": {"driver": "antigravity", "enabled": True, "usageAccess": "allowed"},
                    "opencode": {"driver": "opencode", "enabled": True, "usageAccess": "allowed"},
                    "codex": {"driver": "codex", "enabled": True, "usageAccess": "allowed"},
                    "claudeAgent": {"driver": "claudeAgent", "enabled": True, "usageAccess": "allowed"},
                },
            }
            sp = tmp / "settings.json"
            sp.write_text(json.dumps(settings, indent=2))
            rp = tmp / "routes.json"
            rp.write_text(json.dumps(_routes()))

            known = ["opencode-go/beam-contributor", "opencode-go/claude-haiku-5-5", "gemini/gemini-3.6-flash"]

            mtime_before = sp.stat().st_mtime
            changes = cms.sync_t3_settings(settings_path=sp, routes_path=rp, known_models=known, dry_run=True)
            self.assertTrue(changes)
            self.assertEqual(sp.stat().st_mtime, mtime_before)

            changes2 = cms.sync_t3_settings(settings_path=sp, routes_path=rp, known_models=known, dry_run=False)
            self.assertTrue(changes2)
            data = json.loads(sp.read_text())
            # favorites untouched (user-managed)
            self.assertEqual(data["favorites"], settings["favorites"])
            # defaultModelSelection preserved
            self.assertEqual(data["defaultModelSelection"]["model"], "gemini-4-neon")
            self.assertEqual(data["defaultModelSelection"]["instanceId"], "antigravity")
            # other provider preserved
            self.assertEqual(data["providerModelPreferences"]["other"], {"foo": "bar"})
            # antigravity prefs preserved
            self.assertEqual(data["providerModelPreferences"]["antigravity"], {"modelOrder": ["gemini-4-neon"], "hiddenModels": []})
            # extraKey preserved
            self.assertEqual(data["providerModelPreferences"]["opencode"]["extraKey"], 42)
            # hiddenModels updated
            self.assertIsInstance(data["providerModelPreferences"]["opencode"]["hiddenModels"], list)
            self.assertIsInstance(data["providerModelPreferences"]["freerouter"]["hiddenModels"], list)
            # exact complement per instance
            api, gozen = cms.split_labels(_routes())
            oc_hidden = data["providerModelPreferences"]["opencode"]["hiddenModels"]
            fr_hidden = data["providerModelPreferences"]["freerouter"]["hiddenModels"]
            self.assertEqual(sorted(oc_hidden), sorted(set(known) - set(gozen)))
            self.assertEqual(sorted(fr_hidden), sorted(set(known) - set(api)))
            # modelOrder per instance no mixing
            oc_order = data["providerModelPreferences"]["opencode"]["modelOrder"]
            fr_order = data["providerModelPreferences"]["freerouter"]["modelOrder"]
            self.assertTrue(all(l.startswith("opencode-go/") or l.startswith("opencode/") for l in oc_order))
            self.assertTrue(all(not (l.startswith("opencode-go/") or l.startswith("opencode/")) for l in fr_order))
            # providerInstances preserved + freerouter created
            pis = data["providerInstances"]
            for k in ("antigravity", "opencode", "codex", "claudeAgent"):
                self.assertIn(k, pis)
            self.assertIn("freerouter", pis)
            self.assertEqual(pis["freerouter"]["displayName"], "FreeRouter")
            self.assertEqual(pis["opencode"].get("displayName"), "OpenCode Go/Zen")
            # textGeneration moved to freerouter (free non-Go model preserved)
            self.assertEqual(data["textGenerationModelSelection"]["instanceId"], "freerouter")
            self.assertEqual(data["textGenerationModelSelection"]["model"], "gemini/gemini-3.5-flash-lite")
            # mode 0600
            self.assertEqual(stat.S_IMODE(sp.stat().st_mode), 0o600)

            # idempotence
            changes3 = cms.sync_t3_settings(settings_path=sp, routes_path=rp, known_models=known, dry_run=False)
            self.assertEqual(changes3, [])

    def test_sync_t3_textgen_opencode_stays(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            settings = {
                "textGenerationModelSelection": {"instanceId": "freerouter", "model": "opencode-go/beam-contributor"},
            }
            sp = tmp / "settings.json"
            sp.write_text(json.dumps(settings))
            rp = tmp / "routes.json"
            rp.write_text(json.dumps(_routes()))
            cms.sync_t3_settings(settings_path=sp, routes_path=rp, known_models=[], dry_run=False)
            data = json.loads(sp.read_text())
            self.assertEqual(data["textGenerationModelSelection"]["instanceId"], "opencode")

    def test_sync_t3_remediates_paid_textgen_and_excludes_groq(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            routes = _routes()
            routes["free_routes"] = ["groq/openai/gpt-oss-120b", "gemini/gemini-3.5-flash-lite"]
            settings = {
                "textGenerationModelSelection": {"instanceId": "freerouter", "model": "openrouter/~openai/gpt-luna-latest"},
            }
            sp = tmp / "settings.json"
            sp.write_text(json.dumps(settings))
            rp = tmp / "routes.json"
            rp.write_text(json.dumps(routes))
            known = ["groq/openai/gpt-oss-120b", "gemini/gemini-3.5-flash-lite", "opencode-go/beam-contributor"]
            cms.sync_t3_settings(settings_path=sp, routes_path=rp, known_models=known, dry_run=False)
            data = json.loads(sp.read_text())
            self.assertNotIn("groq/openai/gpt-oss-120b", data["providerModelPreferences"]["freerouter"]["modelOrder"])
            self.assertIn("groq/openai/gpt-oss-120b", data["providerModelPreferences"]["freerouter"]["hiddenModels"])
            self.assertEqual(data["textGenerationModelSelection"]["model"], "gemini/gemini-3.5-flash-lite")
            self.assertEqual(data["textGenerationModelSelection"]["instanceId"], "freerouter")

    def test_json_absent_invalid_fallbacks(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            sp = tmp / "missing.json"  # absent
            rp = tmp / "routes.json"
            rp.write_text(json.dumps(_routes()))
            changes = cms.sync_t3_settings(settings_path=sp, routes_path=rp, known_models=[], dry_run=False)
            self.assertTrue(changes)
            self.assertTrue(sp.exists())
            # invalid json
            sp2 = tmp / "invalid.json"
            sp2.write_text("{bad")
            changes2 = cms.sync_t3_settings(settings_path=sp2, routes_path=rp, known_models=[], dry_run=False)
            self.assertTrue(changes2)

    def test_no_codex_claude_functions(self):
        for name in ("derive_codex_model", "derive_claude_models", "sync_codex_model", "sync_claude_models"):
            self.assertFalse(hasattr(cms, name), name)

    def test_sync_clients_no_codex_claude_writes(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            home = tmp / "home"
            home.mkdir()
            (home / ".t3" / "userdata").mkdir(parents=True)
            with mock.patch.dict(os.environ, {"HOME": str(home)}, clear=False):
                changes = cms.sync_clients(
                    dry_run=True,
                    routes_path=tmp / "missing_routes.json",
                    settings_path=home / ".t3" / "userdata" / "settings.json",
                    known_models=[],
                )
            self.assertIsInstance(changes, list)
            self.assertFalse((home / ".codex").exists())
            self.assertFalse((home / ".claude").exists())

    def test_list_known_opencode_models_mock(self):
        fake = subprocess.CompletedProcess(args=["opencode", "models"], returncode=0, stdout="opencode-go/a\nfoo/bar\nbadline\nopencode-go/a\n", stderr="")
        with mock.patch("client_model_sync.subprocess.run", return_value=fake):
            res = cms.list_known_opencode_models()
        self.assertEqual(res, ["foo/bar", "opencode-go/a"])

    def test_cli_dry_run(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            routes = tmp / "routes.json"
            routes.write_text(json.dumps(_routes()))
            proc = subprocess.run(
                [sys.executable, str(SRC / "client_model_sync.py"), "--dry-run", "--routes", str(routes)],
                capture_output=True,
                text=True,
                timeout=30,
                env={**os.environ, "HOME": td},
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
