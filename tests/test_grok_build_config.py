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


class TestApplyGrokBuild(unittest.TestCase):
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

    def test_components_registered(self):
        self.assertIn("grok-build", apply_config.ALL_COMPONENTS)

    def test_apply_installs(self):
        tr = apply_config.Tracker(dry_run=False, no_backup=True)
        apply_config.apply_grok_build(tr, planned_components=[])
        self.assertTrue((self.home / ".cursor/AGENTS.md").exists())
        self.assertTrue((self.home / ".cursor/rules/global.mdc").exists())
        self.assertTrue((self.home / ".cursor/mcp.json").exists())
        self.assertEqual(stat.S_IMODE((self.home / ".cursor/mcp.json").stat().st_mode), 0o600)
        # idempotence
        tr2 = apply_config.Tracker(dry_run=False, no_backup=True)
        apply_config.apply_grok_build(tr2, planned_components=[])
        self.assertEqual(tr2.created, 0)
        self.assertEqual(tr2.updated, 0)

    def test_mcp_merge_preserves_existing(self):
        d = self.home / ".cursor"
        d.mkdir(parents=True)
        (d / "mcp.json").write_text(json.dumps({
            "mcpServers": {
                "custom": {"command": "x", "args": []},
                "free-router": {"command": "old", "args": ["y"], "secretToken": "keepme1234567890"},
            }
        }))
        tr = apply_config.Tracker(dry_run=False, no_backup=True)
        apply_config.apply_grok_build(tr, planned_components=[])
        data = json.loads((d / "mcp.json").read_text())
        self.assertIn("custom", data["mcpServers"])
        self.assertIn("free-router", data["mcpServers"])
        # secret preserved via merge
        self.assertEqual(data["mcpServers"]["free-router"].get("secretToken"), "keepme1234567890")

    def test_corrupt_json_refused(self):
        d = self.home / ".cursor"
        d.mkdir(parents=True)
        (d / "mcp.json").write_text("{bad")
        tr = apply_config.Tracker(dry_run=False, no_backup=True)
        apply_config.apply_grok_build(tr, planned_components=[])
        self.assertTrue(tr.errors)
        self.assertEqual((d / "mcp.json").read_text(), "{bad")

    def test_symlink_refused(self):
        d = self.home / ".cursor"
        d.mkdir(parents=True)
        target = self.home / "target.json"
        target.write_text("{}")
        link = d / "mcp.json"
        link.symlink_to(target)
        tr = apply_config.Tracker(dry_run=False, no_backup=True)
        apply_config.apply_grok_build(tr, planned_components=[])
        # should not have overwritten target
        self.assertTrue(tr.errors)
        self.assertEqual(target.read_text(), "{}")
        self.assertTrue(link.is_symlink())


class TestExportGrokBuild(unittest.TestCase):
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

    def test_export_sanitized(self):
        d = self.home / ".cursor"
        d.mkdir(parents=True)
        (d / "AGENTS.md").write_text("# hi\n")
        (d / "rules").mkdir()
        (d / "rules/global.mdc").write_text("---\ndescription: x\nalwaysApply: true\n---\n")
        (d / "mcp.json").write_text(json.dumps({"mcpServers": {
            "free-router": {"command": "python3", "args": ["/home/x/.gemini/config/free-router/server.py"], "env": {"API_KEY": "secretvalue1234567890"}},
            "codegraph": {"command": "/home/x/.local/bin/codegraph", "args": ["serve"]}
        }}))
        plan = export_sync.build_export_plan()
        self.assertIn("grok-build/AGENTS.md", plan)
        self.assertIn("grok-build/rules/global.mdc", plan)
        self.assertIn("grok-build/mcp_config.free-router.json", plan)
        mcp_content = plan["grok-build/mcp_config.free-router.json"][0]
        self.assertNotIn("secretvalue1234567890", mcp_content)

    def test_collect_live_secrets_cursor(self):
        d = self.home / ".cursor"
        d.mkdir(parents=True)
        (d / "mcp.json").write_text(json.dumps({"mcpServers": {"x": {"env": {"API_TOKEN": "cursor_secret_token_abcdef123456"}}}}))
        secs = export_sync.collect_live_secrets()
        self.assertIn("cursor_secret_token_abcdef123456", secs)

    def test_idempotence_export(self):
        d = self.home / ".cursor"
        d.mkdir(parents=True)
        (d / "AGENTS.md").write_text("# hi\n")
        plan1 = export_sync.build_export_plan()
        # write to repo
        export_sync.apply_export_plan(plan1)
        plan2 = export_sync.build_export_plan()
        # no changes
        changes = export_sync.compute_dry_run_changes(plan2)
        self.assertEqual(changes, [])
