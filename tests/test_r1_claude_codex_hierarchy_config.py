import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
REPO_DIR = Path(__file__).resolve().parents[1]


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
claude_codex_support = _load_module("claude_codex_support")


class TestClaudeCodexHierarchyApply(unittest.TestCase):
    def _setup_home(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.home = Path(self.td.name) / "home"
        self.home.mkdir()
        self.patches = [
            mock.patch.object(apply_config, "HOME", self.home),
            mock.patch.dict(os.environ, {"HOME": str(self.home)}),
            mock.patch("pathlib.Path.home", return_value=self.home),
        ]
        if hasattr(apply_config, "HOME_STR"):
            self.patches.append(mock.patch.object(apply_config, "HOME_STR", str(self.home)))
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def test_claude_hierarchy_merge(self):
        self._setup_home()
        for initial in (
            {"model": "opus", "theme": "dark", "env": {"MY_CUSTOM": "1"}},
            {},
        ):
            cdir = self.home / ".claude"
            cdir.mkdir(parents=True, exist_ok=True)
            (cdir / "settings.json").write_text(json.dumps(initial))
            (cdir / "settings.json").chmod(0o600)
            tr = apply_config.Tracker(dry_run=False, no_backup=True)
            apply_config.apply_claude_code(tr, planned_components=[])
            data = json.loads((cdir / "settings.json").read_text())
            if initial:
                self.assertEqual(data["model"], "opus")
                self.assertEqual(data["theme"], "dark")
                self.assertEqual(data["env"]["MY_CUSTOM"], "1")
            else:
                self.assertEqual(data["model"], "sonnet")
                self.assertEqual(data["effortLevel"], "medium")
                self.assertEqual(data["env"]["CLAUDE_CODE_SUBAGENT_MODEL"], "haiku")
            self.assertEqual(stat.S_IMODE((cdir / "settings.json").stat().st_mode), 0o600)
            tr2 = apply_config.Tracker(dry_run=False, no_backup=True)
            apply_config.apply_claude_code(tr2, planned_components=[])
            self.assertEqual(tr2.updated, 0)
            self.assertEqual(tr2.created, 0)

    def test_codex_hierarchy_merge(self):
        self._setup_home()
        d = self.home / ".codex"
        d.mkdir(parents=True)
        (d / "config.toml").write_text('model = "custom-flagship"\n\n[profiles.fast]\nfoo = 1\n')
        (d / "config.toml").chmod(0o600)
        tr = apply_config.Tracker(dry_run=False, no_backup=True)
        apply_config.apply_codex(tr, planned_components=[])
        text = (d / "config.toml").read_text()
        parsed = tomllib.loads(text)
        self.assertEqual(parsed["model"], "custom-flagship")
        self.assertIn("fast", parsed.get("profiles", {}))
        self.assertEqual(parsed["model_reasoning_effort"], "medium")
        for p in ("routine", "subagent", "deep"):
            self.assertIn(p, parsed.get("profiles", {}))
        self.assertEqual(parsed["agents"]["max_threads"], 4)
        self.assertEqual(parsed["agents"]["max_depth"], 2)
        self.assertEqual(stat.S_IMODE((d / "config.toml").stat().st_mode), 0o600)
        tr2 = apply_config.Tracker(dry_run=False, no_backup=True)
        apply_config.apply_codex(tr2, planned_components=[])
        self.assertEqual(tr2.updated, 0)
        self.assertEqual(tr2.created, 0)


class TestClaudeCodexHierarchySanitizeAndScan(unittest.TestCase):
    def test_sanitize(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "home"
            home.mkdir()
            src = home / "settings.json"
            src.write_text(json.dumps({
                "model": "sonnet",
                "effortLevel": "medium",
                "env": {"CLAUDE_CODE_SUBAGENT_MODEL": "haiku", "SECRET_TOKEN": "supersecretvalue123"},
                "theme": "dark",
                "permissions": {"deny": ["Read(/home/fakeuser/.claude/.credentials.json)"]},
                "hooks": {"PreToolUse": [{"matcher": "mcp__free-router__.*", "hooks": [{"type": "command", "command": "node /home/fakeuser/.claude/hooks/claude-guard.mjs PreToolUse"}]}]},
            }))
            out = claude_codex_support.sanitize_claude_settings(src, normalize_home=lambda s: s.replace("/home/fakeuser", "$HOME"))
            self.assertIsNotNone(out)
            data = json.loads(out)
            self.assertEqual(data["model"], "sonnet")
            self.assertEqual(data["env"], {"CLAUDE_CODE_SUBAGENT_MODEL": "haiku"})
            self.assertNotIn("SECRET_TOKEN", json.dumps(data))
            self.assertNotIn("/home/fakeuser", out)
            self.assertIn("claude-guard.mjs", out)

            # Repo defaults ("sonnet", "medium", "haiku") preserved via repo_fallback even if local model="opus"
            src_opus = home / "settings_opus.json"
            src_opus.write_text(json.dumps({
                "model": "opus",
                "effortLevel": "high",
                "env": {"CLAUDE_CODE_SUBAGENT_MODEL": "sonnet", "CUSTOM": "x"},
                "hooks": {"PreToolUse": [{"matcher": "mcp__free-router__.*", "hooks": [{"type": "command", "command": "node /home/fakeuser/.claude/hooks/claude-guard.mjs PreToolUse"}]}]},
            }))
            out_opus = claude_codex_support.sanitize_claude_settings(
                src_opus,
                normalize_home=lambda s: s.replace("/home/fakeuser", "$HOME"),
                repo_fallback=REPO_DIR / "claude-code" / "settings.managed.json",
            )
            self.assertIsNotNone(out_opus)
            data_opus = json.loads(out_opus)
            self.assertEqual(data_opus["model"], "sonnet")
            self.assertEqual(data_opus["effortLevel"], "medium")
            self.assertEqual(data_opus["env"], {"CLAUDE_CODE_SUBAGENT_MODEL": "haiku"})
            self.assertTrue((REPO_DIR / "claude-code" / "settings.managed.json").read_text().endswith("\n"))

            tsrc = home / "config.toml"
            tsrc.write_text('model = "secretmodel"\nmodel_reasoning_effort = "medium"\n\n[features]\ncodex_hooks = true\n\n[profiles.routine]\nmodel = "gpt-5.4-mini"\nmodel_reasoning_effort = "low"\n\n[agents]\nmax_threads = 4\nmax_depth = 2\n\n[mcp_servers.private]\napi_key = "supersecretvalue123"\n')
            tout = claude_codex_support.sanitize_codex_config_toml(tsrc, scrub_json=lambda x, preserve_env_refs=True: x, repo_fallback=None)
            self.assertIsNotNone(tout)
            parsed = tomllib.loads(tout)
            self.assertEqual(parsed["model_reasoning_effort"], "medium")
            self.assertNotIn("private", parsed.get("mcp_servers", {}))
            self.assertNotIn("supersecretvalue123", tout)
            self.assertNotIn("/home/fakeuser", tout)

    def test_parity_and_cross_layer(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "home"
            home.mkdir()
            patches = [
                mock.patch.object(apply_config, "HOME", home),
                mock.patch.dict(os.environ, {"HOME": str(home)}),
                mock.patch("pathlib.Path.home", return_value=home),
            ]
            if hasattr(apply_config, "HOME_STR"):
                patches.append(mock.patch.object(apply_config, "HOME_STR", str(home)))
            for p in patches:
                p.start()
                self.addCleanup(p.stop)
            tr = apply_config.Tracker(dry_run=False, no_backup=True)
            apply_config.apply_claude_code(tr, planned_components={"free-router"})
            apply_config.apply_codex(tr, planned_components={"free-router"})
            problems = []
            claude_codex_support.check_claude_codex_parity(
                REPO_DIR,
                home,
                expand_home_fn=lambda s: s.replace("$HOME", str(home)),
                compare_verbatim_fn=lambda src, dst, exec_bit=False: None,
                problems=problems,
            )
            self.assertEqual(problems, [])
        errors = claude_codex_support.check_claude_codex_cross_layer(
            REPO_DIR,
            lambda p: Path(p).exists(),
            run_fn=subprocess.run,
        )
        self.assertEqual(errors, [])

    def test_export_scan_only(self):
        r = subprocess.run([sys.executable, str(SCRIPTS_DIR / "export-sync.py"), "--scan-only"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        combined = (r.stdout + r.stderr).lower()
        self.assertIn("0 leaks", combined)
        self.assertNotIn("/home/", combined)


if __name__ == "__main__":
    unittest.main()
