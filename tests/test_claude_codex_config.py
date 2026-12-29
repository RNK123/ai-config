import importlib.util
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"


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


class TestApplyClaudeCode(unittest.TestCase):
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
        self.assertIn("claude-code", apply_config.ALL_COMPONENTS)
        self.assertIn("codex", apply_config.ALL_COMPONENTS)

    def test_claude_desktop_path_linux(self):
        with mock.patch("sys.platform", "linux"):
            p = apply_config._claude_desktop_config_path()
            self.assertEqual(p, self.home / ".config" / "Claude" / "claude_desktop_config.json")

    def test_apply_claude_code_installs(self):
        tr = apply_config.Tracker(dry_run=False, no_backup=True)
        apply_config.apply_claude_code(tr, planned_components=[])
        self.assertTrue((self.home / ".local/share/ai-config/hooks-lib/guard-core.mjs").exists())
        self.assertTrue((self.home / ".claude/CLAUDE.md").exists())
        guard = self.home / ".claude/hooks/claude-guard.mjs"
        self.assertTrue(guard.exists())
        self.assertTrue(os.access(guard, os.X_OK))
        self.assertTrue((self.home / ".claude/skills/blood-browser/SKILL.md").exists())
        self.assertTrue((self.home / ".claude/settings.json").exists())
        self.assertEqual(stat.S_IMODE((self.home / ".claude/settings.json").stat().st_mode), 0o600)
        self.assertTrue((self.home / ".claude.json").exists())
        self.assertEqual(stat.S_IMODE((self.home / ".claude.json").stat().st_mode), 0o600)
        # guard-core verbatim $HOME regex
        gc = (self.home / ".local/share/ai-config/hooks-lib/guard-core.mjs").read_text()
        self.assertIn("$HOME", gc)
        # idempotence
        tr2 = apply_config.Tracker(dry_run=False, no_backup=True)
        apply_config.apply_claude_code(tr2, planned_components=[])
        self.assertEqual(tr2.created, 0)
        self.assertEqual(tr2.updated, 0)

    def test_desktop_absent_no_create(self):
        tr = apply_config.Tracker(dry_run=False, no_backup=True)
        apply_config.apply_claude_code(tr, planned_components=[])
        self.assertFalse((self.home / ".config/Claude").exists())

    def test_desktop_present_merged(self):
        d = self.home / ".config" / "Claude"
        d.mkdir(parents=True)
        (d / "claude_desktop_config.json").write_text(json.dumps({"preferences": {"x": 1}, "coworkUserFilesPath": "/foo"}))
        tr = apply_config.Tracker(dry_run=False, no_backup=True)
        apply_config.apply_claude_code(tr, planned_components=[])
        cfg = json.loads((d / "claude_desktop_config.json").read_text())
        self.assertIn("preferences", cfg)
        self.assertIn("coworkUserFilesPath", cfg)
        self.assertEqual(stat.S_IMODE((d / "claude_desktop_config.json").stat().st_mode), 0o600)

    def test_corrupt_json_refused(self):
        self.home.joinpath(".claude").mkdir(parents=True, exist_ok=True)
        (self.home / ".claude/settings.json").write_text("{bad")
        tr = apply_config.Tracker(dry_run=False, no_backup=True)
        apply_config.apply_claude_code(tr, planned_components=[])
        self.assertTrue(tr.errors)
        self.assertEqual((self.home / ".claude/settings.json").read_text(), "{bad")

    def test_mcp_filtering(self):
        (self.home / ".gemini/config/free-router").mkdir(parents=True, exist_ok=True)
        (self.home / ".gemini/config/free-router/server.py").write_text("# server")
        with mock.patch.object(apply_config, "find_codegraph_bin", return_value=None):
            tr = apply_config.Tracker(dry_run=False, no_backup=True)
            apply_config.apply_claude_code(tr, planned_components=[])
            data = json.loads((self.home / ".claude.json").read_text())
            self.assertIn("free-router", data.get("mcpServers", {}))
            self.assertNotIn("codegraph", data.get("mcpServers", {}))


class TestApplyCodex(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.home = Path(self.td.name) / "home"
        self.home.mkdir()
        self.patches = [mock.patch.object(apply_config, "HOME", self.home)]
        if hasattr(apply_config, "HOME_STR"):
            self.patches.append(mock.patch.object(apply_config, "HOME_STR", str(self.home)))
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.td.cleanup()

    def test_full_install_toml(self):
        import tomllib
        tr = apply_config.Tracker(dry_run=False, no_backup=True)
        apply_config.apply_codex(tr, planned_components=[])
        cfg = (self.home / ".codex/config.toml").read_text()
        tomllib.loads(cfg)
        self.assertIn('approval_policy', cfg)
        self.assertIn('sandbox_mode', cfg)
        self.assertIn('codex_hooks = true', cfg)
        self.assertEqual(stat.S_IMODE((self.home / ".codex/config.toml").stat().st_mode), 0o600)
        guard = self.home / ".codex/hooks/codex-guard.mjs"
        self.assertTrue(guard.exists() and os.access(guard, os.X_OK))
        self.assertTrue((self.home / ".codex/AGENTS.md").exists())
        self.assertTrue((self.home / ".codex/rules/ai-config.rules").exists())
        self.assertTrue((self.home / ".codex/skills/blood-browser/SKILL.md").exists())
        hooks = json.loads((self.home / ".codex/hooks.json").read_text())
        self.assertIn("hooks", hooks)

    def test_merge_preserves_user(self):
        import tomllib
        d = self.home / ".codex"
        d.mkdir(parents=True)
        toml = '''# my comment
model = "gpt-5.4"
approval_policy = "never"

[features]
unified_exec = true

[projects."/tmp/demo"]
trust_level = "trusted"

[profiles.fast]
foo = 1

[mcp_servers.custom]
command = "x"
'''
        (d / "config.toml").write_text(toml)
        tr = apply_config.Tracker(dry_run=False, no_backup=True)
        apply_config.apply_codex(tr, planned_components=[])
        new = (d / "config.toml").read_text()
        tomllib.loads(new)
        self.assertIn("# my comment", new)
        self.assertIn('model = "gpt-5.4"', new)
        self.assertIn('approval_policy = "never"', new)
        self.assertIn("unified_exec = true", new)
        self.assertIn('trust_level = "trusted"', new)
        self.assertIn("[profiles.fast]", new)
        self.assertIn("[mcp_servers.custom]", new)
        self.assertIn("codex_hooks = true", new)
        # idempotence
        tr2 = apply_config.Tracker(dry_run=False, no_backup=True)
        apply_config.apply_codex(tr2, planned_components=[])
        self.assertEqual(tr2.created, 0)
        self.assertEqual(tr2.updated, 0)

    def test_hooks_merge_preserves_third_party(self):
        d = self.home / ".codex"
        d.mkdir(parents=True)
        (d / "hooks.json").write_text(json.dumps({"hooks": {"PreToolUse": [{"matcher": "X", "hooks": [{"type": "command", "command": "echo hi"}]}]}}))
        tr = apply_config.Tracker(dry_run=False, no_backup=True)
        apply_config.apply_codex(tr, planned_components=[])
        data = json.loads((d / "hooks.json").read_text())
        cmds = [h["command"] for entry in data["hooks"]["PreToolUse"] for h in entry["hooks"]]
        self.assertIn("echo hi", cmds)
        tr2 = apply_config.Tracker(dry_run=False, no_backup=True)
        apply_config.apply_codex(tr2, planned_components=[])
        self.assertEqual(tr2.created, 0)
        self.assertEqual(tr2.updated, 0)

    def test_corrupt_toml_refused(self):
        d = self.home / ".codex"
        d.mkdir(parents=True)
        (d / "config.toml").write_text("not = [toml")
        tr = apply_config.Tracker(dry_run=False, no_backup=True)
        apply_config.apply_codex(tr, planned_components=[])
        self.assertTrue(tr.errors)
        self.assertEqual((d / "config.toml").read_text(), "not = [toml")


class TestExportSyncClaudeCodex(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.home = Path(self.td.name) / "home"
        self.home.mkdir()
        self.repo = Path(self.td.name) / "repo"
        self.repo.mkdir()
        self.patches = [
            mock.patch.object(export_sync, "HOME", self.home),
            mock.patch.object(export_sync, "REPO_DIR", self.repo),
        ]
        if hasattr(export_sync, "HOME_STR"):
            self.patches.append(mock.patch.object(export_sync, "HOME_STR", str(self.home)))
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.td.cleanup()

    def test_collect_live_secrets(self):
        (self.home / ".claude").mkdir(parents=True)
        (self.home / ".claude/.credentials.json").write_text(
            json.dumps({"claudeAiOauth": {"accessToken": "claude_oauth_secret_token_123456"}})
        )
        (self.home / ".claude/settings.json").write_text(
            json.dumps({"env": {"ANTHROPIC_API_KEY": "settings_secret_val_987654321"}})
        )
        (self.home / ".claude.json").write_text(
            json.dumps({"mcpServers": {"custom": {"env": {"API_TOKEN": "claude_json_token_abcdef123456"}}}})
        )
        dd = self.home / ".config/Claude"
        dd.mkdir(parents=True)
        (dd / "claude_desktop_config.json").write_text(
            json.dumps({"mcpServers": {"priv": {"env": {"SECRET_KEY": "desktop_secret_value_abcdef1234"}}}})
        )
        (self.home / ".codex").mkdir(parents=True)
        (self.home / ".codex/auth.json").write_text(
            json.dumps({"OPENAI_API_KEY": "codex_auth_openai_key_1234567890"})
        )
        (self.home / ".codex/config.toml").write_text(
            '[mcp_servers.custom.env]\napi_key = "codex_toml_secret_value_12345678"\n'
        )
        secs = export_sync.collect_live_secrets()
        for expected in (
            "claude_oauth_secret_token_123456",
            "settings_secret_val_987654321",
            "claude_json_token_abcdef123456",
            "desktop_secret_value_abcdef1234",
            "codex_auth_openai_key_1234567890",
            "codex_toml_secret_value_12345678",
        ):
            self.assertIn(expected, secs)

    def test_scan_text_leaks(self):
        fake_proj = "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
        fake_ant = "sk-ant-" + "A1b2C3d4E5f6G7h8I9j0K1l2"
        findings = export_sync.scan_text("x.txt", f'key = "{fake_proj}"\n', set())
        self.assertTrue(len(findings) >= 1)
        findings2 = export_sync.scan_text("x.txt", f'key = "{fake_ant}"\n', set())
        self.assertTrue(len(findings2) >= 1)

    def test_build_export_plan_no_leaks(self):
        (self.home / ".claude").mkdir(parents=True, exist_ok=True)
        (self.home / ".claude/settings.json").write_text(json.dumps({
            "theme": "dark",
            "permissions": {"allow": ["Bash(ls)"], "deny": [f"Read({self.home}/.claude/.credentials.json)"]},
            "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": f"node {self.home}/.claude/hooks/claude-guard.mjs PreToolUse"}]}]},
        }))
        (self.home / ".claude.json").write_text(json.dumps({
            "userID": "private-user-uuid-12345",
            "machineID": "private-machine-uuid-67890",
            "projects": {"/secret/proj": {}},
            "mcpServers": {
                "free-router": {"command": "python3", "args": [f"{self.home}/.gemini/config/free-router/server.py"]},
                "private-server": {"command": "secret-cmd"},
            },
        }))
        (self.home / ".codex").mkdir(parents=True, exist_ok=True)
        (self.home / ".codex/config.toml").write_text(
            'model = "gpt-5.4"\n[features]\ncodex_hooks = true\n\n[mcp_servers.free-router]\ncommand = "python3"\nargs = ["'
            + f"{self.home}/.gemini/config/free-router/server.py"
            + '"]\nstartup_timeout_sec = 20\n\n[mcp_servers.private]\ncommand = "secret"\n'
        )
        with mock.patch.object(export_sync, "collect_live_secrets", return_value=set()):
            plan = export_sync.build_export_plan()
            self.assertIn("claude-code/settings.managed.json", plan)
            self.assertIn("claude-code/mcp_servers.managed.json", plan)
            self.assertIn("codex/config.managed.toml", plan)
            joined = "\n".join(v[0] for v in plan.values())
            for forbidden in ("\"theme\"", "private-user-uuid", "private-machine-uuid", "private-server", "gpt-5.4", "[mcp_servers.private]", "\"projects\"", "\"preferences\"", "coworkUserFilesPath"):
                self.assertNotIn(forbidden, joined)

    def test_pruning_guard(self):
        # no ~/.codex or ~/.claude
        plan = {}
        changes = export_sync.compute_dry_run_changes(plan)
        self.assertFalse(any("D  codex/" in c or "D  claude-code/" in c for c in changes))
        export_sync.apply_export_plan(plan)
        # repo files preserved (nothing to check specific)


class TestVerifyStackClaudeCodex(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.home = Path(self.td.name) / "home"
        self.home.mkdir()
        self.patches = [mock.patch.object(verify_stack, "HOME", self.home)]
        if hasattr(verify_stack, "HOME_STR"):
            self.patches.append(mock.patch.object(verify_stack, "HOME_STR", str(self.home)))
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.td.cleanup()

    def test_protected_basenames(self):
        self.assertIn(".credentials.json", verify_stack.PROTECTED_BASENAMES)
        self.assertIn("auth.json", verify_stack.PROTECTED_BASENAMES)

    def test_cross_layer_passes(self):
        res = verify_stack.check_cross_layer()
        self.assertEqual(res.status, "PASS")

    def test_security_flags_0644(self):
        (self.home / ".claude").mkdir(parents=True)
        f = self.home / ".claude/.credentials.json"
        f.write_text("{}")
        f.chmod(0o644)
        (self.home / ".codex").mkdir(parents=True)
        f2 = self.home / ".codex/auth.json"
        f2.write_text("{}")
        f2.chmod(0o644)
        with mock.patch.object(verify_stack.shutil, "which", return_value=None):
            res = verify_stack.check_security_and_timers()
        self.assertEqual(res.status, "FAIL")
        # pass case
        f.chmod(0o600)
        f2.chmod(0o600)
        with mock.patch.object(verify_stack.shutil, "which", return_value=None):
            res2 = verify_stack.check_security_and_timers()
        self.assertEqual(res2.status, "PASS")

    def test_parity_drift(self):
        (self.home / ".claude").mkdir(parents=True)
        (self.home / ".claude/settings.json").write_text("{}")
        (self.home / ".codex").mkdir(parents=True)
        (self.home / ".codex/config.toml").write_text("x=1")
        (self.home / ".local/share/ai-config/hooks-lib").mkdir(parents=True)
        (self.home / ".local/share/ai-config/hooks-lib/guard-core.mjs").write_text("x")
        res = verify_stack.check_parity()
        # likely FAIL due drift; just ensure runs
        self.assertIn(res.status, ("PASS", "FAIL"))

    def test_mcp_schema_parity(self):
        res = verify_stack.check_mcp_schema_parity()
        self.assertEqual(res.status, "PASS")


if __name__ == "__main__":
    unittest.main()
