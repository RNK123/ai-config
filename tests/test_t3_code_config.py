import datetime as dt
import importlib.util
import json
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
FREE_ROUTER_SRC = Path(__file__).resolve().parent.parent / "free-router" / "src"
if str(FREE_ROUTER_SRC) not in sys.path:
    sys.path.insert(0, str(FREE_ROUTER_SRC))

import policy  # noqa: E402
import quota  # noqa: E402


def _load_module(name):
    path = SCRIPTS_DIR / f"{name}.py"
    mod_name = name.replace("-", "_")
    spec = importlib.util.spec_from_file_location(mod_name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module


apply_config = _load_module("apply-config")
export_sync = _load_module("export-sync")
verify_stack = _load_module("verify-stack")


class TestApplyT3Code(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.home = Path(self.td.name) / "home"
        self.home.mkdir()
        self.patches = [
            mock.patch.object(apply_config, "HOME", self.home),
        ]
        if hasattr(apply_config, "HOME_STR"):
            self.patches.append(mock.patch.object(apply_config, "HOME_STR", str(self.home)))
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.td.cleanup()

    def test_components_registered(self):
        self.assertIn("t3-code", apply_config.ALL_COMPONENTS)

    def test_merge_preserves_unknown_keys_and_mirrors_skills(self):
        userdata = self.home / ".t3/userdata"
        userdata.mkdir(parents=True)
        settings = userdata / "settings.json"
        initial = {
            "favorites": ["thread-1", "thread-2"],
            "telemetryTier": "anonymous",
            "providerModelPreferences": {"opencode": {"favoriteModel": "x"}},
            "deleteOldToolCalls": False,
            "idleCompaction": "never",
            "providerInstances": {
                "antigravity_2": {"driver": "antigravity", "enabled": True, "usageAccess": "allowed"},
                "opencode": {"customField": "keep-me"},
            },
            "mcpServers": {
                "custom-local": {"enabled": True, "transport": {"type": "stdio", "command": "x", "args": [], "env": []}},
            },
        }
        settings.write_text(json.dumps(initial), encoding="utf-8")

        tr = apply_config.Tracker(dry_run=False, no_backup=True)
        apply_config.apply_t3_code(tr)

        self.assertEqual(tr.errors, [])
        data = json.loads(settings.read_text(encoding="utf-8"))
        self.assertEqual(data["favorites"], ["thread-1", "thread-2"])
        self.assertEqual(data["telemetryTier"], "anonymous")
        self.assertEqual(data["providerModelPreferences"], {"opencode": {"favoriteModel": "x"}})
        self.assertIs(data["deleteOldToolCalls"], True)
        self.assertEqual(data["idleCompaction"], "onReturn")
        self.assertEqual(data["defaultTheme"], "freerouter")
        self.assertEqual(
            data["defaultModelSelection"],
            {
                "instanceId": "opencode",
                "model": "opencode-go/kimi-k3.2-flash",
                "options": [],
            },
        )
        self.assertEqual(
            data["fallbackModelSelection"],
            {
                "instanceId": "opencode",
                "model": "opencode-go/deepseek-v4.1-flash",
                "options": [{"id": "variant", "value": "max"}],
            },
        )
        theme_dst = userdata / "themes" / "freerouter.json"
        self.assertTrue(theme_dst.is_file(), "missing installed freerouter theme")
        # Managed providers merged, extra provider and unknown provider keys preserved.
        self.assertEqual(data["providerInstances"]["antigravity_2"]["driver"], "antigravity")
        self.assertIn("opencode", data["providerInstances"])
        for prov in ("antigravity", "opencode", "claudeAgent", "codex"):
            self.assertTrue(data["providerInstances"][prov]["enabled"])
            self.assertEqual(data["providerInstances"][prov]["driver"], prov)
            self.assertEqual(data["providerInstances"][prov]["usageAccess"], "allowed")
        # Managed MCP servers added with $HOME expanded; custom server preserved.
        self.assertIn("custom-local", data["mcpServers"])
        self.assertIn("free-router", data["mcpServers"])
        self.assertIn("codegraph", data["mcpServers"])
        self.assertEqual(
            data["mcpServers"]["free-router"]["transport"]["args"],
            [f"{self.home}/.gemini/config/free-router/server.py"],
        )
        self.assertEqual(stat.S_IMODE(settings.stat().st_mode), 0o600)

        # Skills mirrored to ~/.agents/skills with $HOME expanded and 0644 perms.
        repo_skills = apply_config.REPO_DIR / "antigravity/skills"
        for skill in ("blood-browser", "budget-models"):
            src = repo_skills / skill / "SKILL.md"
            dst = self.home / ".agents/skills" / skill / "SKILL.md"
            self.assertTrue(dst.is_file(), f"missing mirrored skill {skill}")
            self.assertEqual(
                dst.read_text(encoding="utf-8"),
                src.read_text(encoding="utf-8").replace("$HOME", str(self.home)),
            )
            self.assertEqual(stat.S_IMODE(dst.stat().st_mode), 0o644)

    def test_malformed_json_refused(self):
        userdata = self.home / ".t3/userdata"
        userdata.mkdir(parents=True)
        settings = userdata / "settings.json"
        settings.write_text("{bad", encoding="utf-8")
        tr = apply_config.Tracker(dry_run=False, no_backup=True)
        apply_config.apply_t3_code(tr)
        self.assertTrue(tr.errors)
        self.assertEqual(settings.read_text(encoding="utf-8"), "{bad")

    def test_absent_userdata_does_not_create_settings(self):
        tr = apply_config.Tracker(dry_run=False, no_backup=True)
        apply_config.apply_t3_code(tr)
        self.assertEqual(tr.errors, [])
        self.assertFalse((self.home / ".t3/userdata/settings.json").exists())
        self.assertTrue((self.home / ".agents/skills/blood-browser/SKILL.md").is_file())


class TestExportT3Code(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.home = Path(self.td.name) / "home"
        self.home.mkdir()
        self.patches = [
            mock.patch.object(export_sync, "HOME", self.home),
            mock.patch.object(export_sync, "HOME_STR", str(self.home)),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.td.cleanup()

    def test_export_preserves_display_name_and_strips_extra_provider_fields(self):
        userdata = self.home / ".t3/userdata"
        userdata.mkdir(parents=True)
        (userdata / "settings.json").write_text(
            json.dumps({
                "deleteOldToolCalls": True,
                "idleCompaction": "onReturn",
                "defaultTheme": "ai-config",
                "defaultModelSelection": {
                    "instanceId": "opencode",
                    "model": "opencode-go/kimi-k3.2-flash",
                    "options": [],
                },
                "fallbackModelSelection": {
                    "instanceId": "opencode",
                    "model": "opencode-go/deepseek-v4.1-flash",
                    "options": [{"id": "variant", "value": "max"}],
                },
                "providerModelPreferences": {"antigravity": {"favorite": True}},
                "favorites": ["thread-1"],
                "providerInstances": {
                    "antigravity_2": {
                        "driver": "antigravity",
                        "displayName": "Antigravity 2",
                        "enabled": True,
                        "usageAccess": "allowed",
                        "apiKey": "dummy-secret-should-be-dropped",
                    },
                },
                "mcpServers": {
                    "free-router": {
                        "enabled": True,
                        "transport": {
                            "type": "stdio",
                            "command": "python3",
                            "args": [f"{self.home}/.gemini/config/free-router/server.py"],
                            "env": [],
                        },
                    },
                },
            }),
            encoding="utf-8",
        )
        (userdata / "themes").mkdir(parents=True)
        (userdata / "themes" / "ai-config.json").write_text(
            json.dumps({"version": 1, "name": "ai-config", "appearance": "dark"}),
            encoding="utf-8",
        )
        plan = export_sync.build_export_plan()
        self.assertIn("t3-code/settings.managed.json", plan)
        self.assertIn("t3-code/themes/ai-config.json", plan)
        exported = json.loads(plan["t3-code/settings.managed.json"][0])
        self.assertEqual(exported["defaultTheme"], "ai-config")
        self.assertEqual(
            exported["defaultModelSelection"],
            {
                "instanceId": "opencode",
                "model": "opencode-go/kimi-k3.2-flash",
                "options": [],
            },
        )
        self.assertEqual(
            exported["fallbackModelSelection"],
            {
                "instanceId": "opencode",
                "model": "opencode-go/deepseek-v4.1-flash",
                "options": [{"id": "variant", "value": "max"}],
            },
        )
        self.assertNotIn("providerModelPreferences", exported)
        self.assertNotIn("favorites", exported)
        self.assertNotIn("apiKey", json.dumps(exported))
        self.assertEqual(
            exported["providerInstances"]["antigravity_2"],
            {
                "driver": "antigravity",
                "displayName": "Antigravity 2",
                "enabled": True,
                "usageAccess": "allowed",
            },
        )
        self.assertEqual(
            exported["mcpServers"]["free-router"]["transport"]["args"],
            ["$HOME/.gemini/config/free-router/server.py"],
        )


class _LiveConfigFixture(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.home = Path(self.td.name) / "home"
        self.home.mkdir()
        self.patches = [
            mock.patch.object(verify_stack, "HOME", self.home),
        ]
        if hasattr(verify_stack, "HOME_STR"):
            self.patches.append(mock.patch.object(verify_stack, "HOME_STR", str(self.home)))
        for p in self.patches:
            p.start()
        self._write_live_fixture()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.td.cleanup()

    def _write_t3_settings(self, **overrides):
        managed = json.loads(
            (apply_config.REPO_DIR / "t3-code/settings.managed.json")
            .read_text(encoding="utf-8")
            .replace("$HOME", str(self.home))
        )
        managed.update(overrides)
        path = self.home / ".t3/userdata/settings.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(managed), encoding="utf-8")
        return path

    def _write_live_fixture(self):
        cfg_dir = self.home / ".gemini/config/free-router"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        oc_dir = self.home / ".config/opencode"
        oc_dir.mkdir(parents=True, exist_ok=True)
        (cfg_dir.parent / "free-router.env").write_text(
            "DEEPSEEK_ASK_PRIMARY=groq/openai/gpt-oss-120b\n"
            "PRIMARY_MODELS=groq/openai/gpt-oss-120b\n",
            encoding="utf-8",
        )
        (oc_dir / "opencode.json").write_text(
            json.dumps({
                "model": "groq/openai/gpt-oss-120b",
                "agents": {"worker": {"model": "groq/openai/gpt-oss-120b"}},
            }),
            encoding="utf-8",
        )
        (cfg_dir / "dynamic-routes.json").write_text(
            json.dumps({
                "free_routes": ["groq/openai/gpt-oss-120b"],
                "builtin_agent_defaults": {"worker": "groq/openai/gpt-oss-120b"},
                "go_off_quota": ["opencode-go/beam-contributor"],
                "go_eco": ["opencode-go/deepseek-v4.1-flash"],
            }),
            encoding="utf-8",
        )
        now = 1_700_000_000.0
        usage = {
            "usage": {
                "rolling": {
                    "percent": 0,
                    "resetsAt": dt.datetime.fromtimestamp(now + 4 * 3600, tz=dt.timezone.utc).isoformat(),
                },
                "weekly": {
                    "percent": 27,
                    "resetsAt": dt.datetime.fromtimestamp(now + 100 * 3600, tz=dt.timezone.utc).isoformat(),
                },
                "monthly": {
                    "percent": 30,
                    "resetsAt": dt.datetime.fromtimestamp(now + 566.4 * 3600, tz=dt.timezone.utc).isoformat(),
                },
            }
        }
        qs = {"opencode_go": quota.compute_opencode_go_pacing(usage, now)}
        (cfg_dir / "quota-state.json").write_text(json.dumps(qs), encoding="utf-8")
        self._write_t3_settings()
        for skill in ("blood-browser", "budget-models"):
            dst = self.home / ".agents/skills" / skill / "SKILL.md"
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(f"# {skill}\n", encoding="utf-8")


class TestVerifyT3CodeLiveConfig(_LiveConfigFixture):
    def _live_result(self):
        return verify_stack.check_live_config(policy, quota)

    def test_live_config_passes_when_t3_aligned(self):
        res = self._live_result()
        self.assertEqual(res.status, "PASS", msg=f"{res.errors}")

    def test_live_config_detects_idle_compaction_drift(self):
        self._write_t3_settings(idleCompaction="never")
        res = self._live_result()
        self.assertEqual(res.status, "FAIL")
        self.assertTrue(any("idleCompaction drift" in e for e in res.errors), msg=f"{res.errors}")

    def test_live_config_detects_delete_old_tool_calls_drift(self):
        self._write_t3_settings(deleteOldToolCalls=False)
        res = self._live_result()
        self.assertEqual(res.status, "FAIL")
        self.assertTrue(any("deleteOldToolCalls drift" in e for e in res.errors), msg=f"{res.errors}")

    def test_live_config_detects_default_model_selection_drift(self):
        self._write_t3_settings(
            defaultModelSelection={
                "instanceId": "antigravity",
                "model": "gemini-4-neon",
                "options": [{"id": "thought_level", "value": "medium"}],
            }
        )
        res = self._live_result()
        self.assertEqual(res.status, "FAIL")
        self.assertTrue(any("defaultModelSelection drift" in e for e in res.errors), msg=f"{res.errors}")

    def test_live_config_detects_fallback_model_selection_drift(self):
        self._write_t3_settings(
            fallbackModelSelection={
                "instanceId": "antigravity",
                "model": "gemini-4-neon",
                "options": [],
            }
        )
        res = self._live_result()
        self.assertEqual(res.status, "FAIL")
        self.assertTrue(any("fallbackModelSelection drift" in e for e in res.errors), msg=f"{res.errors}")

    def test_live_config_detects_missing_skill(self):
        (self.home / ".agents/skills/budget-models/SKILL.md").unlink()
        res = self._live_result()
        self.assertEqual(res.status, "FAIL")
        self.assertTrue(any("budget-models/SKILL.md missing" in e for e in res.errors), msg=f"{res.errors}")


class TestVerifyT3CodeParity(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.repo = self.root / "repo"
        self.home = self.root / "home"
        self.repo.mkdir()
        self.home.mkdir()
        self.patches = [
            mock.patch.object(verify_stack, "REPO_DIR", self.repo),
            mock.patch.object(verify_stack, "HOME", self.home),
        ]
        if hasattr(verify_stack, "HOME_STR"):
            self.patches.append(mock.patch.object(verify_stack, "HOME_STR", str(self.home)))
        for p in self.patches:
            p.start()
        self._write_parity_fixture()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.td.cleanup()

    def _put_repo(self, rel, content, *, executable=False):
        path = self.repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        if executable:
            path.chmod(0o755)
        return path

    def _put_home(self, rel, content, *, executable=False):
        path = self.home / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        if executable:
            path.chmod(0o755)
        return path

    def _write_parity_fixture(self):
        for d in (
            "antigravity/hooks",
            "antigravity/plugins/free-router-dashboard",
            "free-router/src",
            "free-router/systemd",
            "systemd",
            "opencode/plugins",
        ):
            (self.repo / d).mkdir(parents=True, exist_ok=True)

        text_pairs = [
            ("antigravity/GEMINI.md", ".gemini/config/GEMINI.md", False),
            ("antigravity/agy-guard.json", ".gemini/config/agy-guard.json", False),
            ("antigravity/hooks.json", ".gemini/config/hooks.json", False),
            ("antigravity/skills/blood-browser/SKILL.md", ".gemini/config/skills/blood-browser/SKILL.md", False),
            ("antigravity/skills/budget-models/SKILL.md", ".gemini/config/skills/budget-models/SKILL.md", False),
            ("free-router/bin/free-router", ".local/bin/free-router", True),
            ("opencode/AGENTS.md", ".config/opencode/AGENTS.md", False),
            ("rtk/config.toml", ".config/rtk/config.toml", False),
        ]
        for rel, home_rel, live_exec in text_pairs:
            content = f"fixture for {rel}\n"
            repo_exec = live_exec and rel == "free-router/bin/free-router"
            self._put_repo(rel, content, executable=repo_exec)
            self._put_home(home_rel, content, executable=live_exec)

        for hook in ("codegraph-auto-sync.sh", "post-commit", "post-merge", "post-checkout", "pre-push"):
            content = f"#!/bin/sh\n# {hook}\n"
            self._put_repo(f"git-hooks/{hook}", content, executable=True)
            self._put_home(f".local/share/git-hooks/{hook}", content, executable=True)

        for tool in (
            "bg-build", "bench-run", "blood-browser", "ai-config-sync",
            "ai-config-verify", "ai-config-update-devtools", "agy-disk-cleanup",
        ):
            content = f"#!/bin/sh\n# {tool}\n"
            self._put_repo(f"bin/{tool}", content)
            self._put_home(f".local/bin/{tool}", content, executable=True)

        self.managed = {
            "deleteOldToolCalls": True,
            "idleCompaction": "onReturn",
            "defaultModelSelection": {
                "instanceId": "opencode",
                "model": "opencode-go/kimi-k3.2-flash",
                "options": [],
            },
            "fallbackModelSelection": {
                "instanceId": "opencode",
                "model": "opencode-go/deepseek-v4.1-flash",
                "options": [{"id": "variant", "value": "max"}],
            },
            "disabledSkills": ["unused-skill"],
            "providerInstances": {
                "opencode": {"driver": "opencode", "enabled": True, "usageAccess": "allowed"},
            },
            "mcpServers": {
                "free-router": {
                    "enabled": True,
                    "transport": {
                        "type": "stdio",
                        "command": "python3",
                        "args": ["$HOME/.gemini/config/free-router/server.py"],
                        "env": [],
                    },
                },
            },
        }
        self.live_t3 = json.loads(json.dumps(self.managed).replace("$HOME", str(self.home)))
        self.live_t3["favorites"] = ["keep-me"]
        self._put_repo("t3-code/settings.managed.json", json.dumps(self.managed, indent=2) + "\n")
        self._put_home(".t3/userdata/settings.json", json.dumps(self.live_t3, indent=2) + "\n")

        for skill in ("blood-browser", "budget-models"):
            content = f"# {skill}\n"
            self._put_repo(f"antigravity/skills/{skill}/SKILL.md", content)
            self._put_home(f".agents/skills/{skill}/SKILL.md", content)
            self._put_home(f".gemini/config/skills/{skill}/SKILL.md", content)

    def test_parity_passes_when_t3_aligned(self):
        res = verify_stack.check_parity()
        self.assertEqual(res.status, "PASS", msg=f"{res.errors}")

    def test_parity_detects_idle_compaction_drift(self):
        live = dict(self.live_t3, idleCompaction="never")
        self._put_home(".t3/userdata/settings.json", json.dumps(live))
        res = verify_stack.check_parity()
        self.assertEqual(res.status, "FAIL")
        self.assertTrue(any("drift in idleCompaction" in e for e in res.errors), msg=f"{res.errors}")

    def test_parity_detects_delete_old_tool_calls_drift(self):
        live = dict(self.live_t3, deleteOldToolCalls=False)
        self._put_home(".t3/userdata/settings.json", json.dumps(live))
        res = verify_stack.check_parity()
        self.assertEqual(res.status, "FAIL")
        self.assertTrue(any("drift in deleteOldToolCalls" in e for e in res.errors), msg=f"{res.errors}")

    def test_parity_detects_disabled_skills_drift(self):
        live = dict(self.live_t3, disabledSkills=[])
        self._put_home(".t3/userdata/settings.json", json.dumps(live))
        res = verify_stack.check_parity()
        self.assertEqual(res.status, "FAIL")
        self.assertTrue(any("drift in disabledSkills" in e for e in res.errors), msg=f"{res.errors}")

    def test_parity_detects_default_model_selection_drift(self):
        live = dict(
            self.live_t3,
            defaultModelSelection={
                "instanceId": "antigravity",
                "model": "gemini-4-neon",
                "options": [],
            },
        )
        self._put_home(".t3/userdata/settings.json", json.dumps(live))
        res = verify_stack.check_parity()
        self.assertEqual(res.status, "FAIL")
        self.assertTrue(
            any("drift in defaultModelSelection" in e for e in res.errors), msg=f"{res.errors}"
        )

    def test_parity_detects_fallback_model_selection_drift(self):
        live = dict(
            self.live_t3,
            fallbackModelSelection={
                "instanceId": "antigravity",
                "model": "gemini-4-neon",
                "options": [],
            },
        )
        self._put_home(".t3/userdata/settings.json", json.dumps(live))
        res = verify_stack.check_parity()
        self.assertEqual(res.status, "FAIL")
        self.assertTrue(
            any("drift in fallbackModelSelection" in e for e in res.errors), msg=f"{res.errors}"
        )

    def test_parity_detects_skill_content_drift(self):
        self._put_home(".agents/skills/budget-models/SKILL.md", "divergent\n")
        res = verify_stack.check_parity()
        self.assertEqual(res.status, "FAIL")
        self.assertTrue(any("budget-models" in e and "drift" in e for e in res.errors), msg=f"{res.errors}")

    def test_parity_detects_missing_skill(self):
        (self.home / ".agents/skills/blood-browser/SKILL.md").unlink()
        res = verify_stack.check_parity()
        self.assertEqual(res.status, "FAIL")
        self.assertTrue(any("blood-browser" in e and "missing" in e for e in res.errors), msg=f"{res.errors}")


if __name__ == "__main__":
    unittest.main()
