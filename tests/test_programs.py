"""What this repository installs: the real list on an empty home, and the small programs."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "installer"))

import sync

DAY = 86400


class Case(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name)

    def put(self, name: str, content: str = "x", days_old: float = 0, mode: int = 0o644) -> Path:
        path = self.tmp / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        path.chmod(mode)
        os.utime(path, (time.time() - days_old * DAY,) * 2)
        return path

    def run_it(self, *command: str, **env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(command, env={**os.environ, **env}, capture_output=True, text=True, timeout=60)


class WholeInstall(Case):
    def setUp(self):
        super().setUp()
        for name in (".t3/userdata", ".config/Claude", ".dsh/profiles/desktop"):
            (self.tmp / name).mkdir(parents=True)

    def test_on_an_empty_home(self):
        actions = {change.action for change in sync.Stack(REPO, self.tmp).apply()}
        self.assertEqual(actions, {"applied"})
        self.assertEqual({change.action for change in sync.Stack(REPO, self.tmp).status()}, {"same"})
        done = self.run_it(str(self.tmp / ".local/bin/ai-config"), "status", HOME=str(self.tmp))
        self.assertEqual((done.returncode, done.stdout), (0, "Rien à signaler.\n"), done.stderr)
        done = self.run_it(str(self.tmp / ".local/bin/free-router"), "--help", HOME=str(self.tmp))
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_no_file_is_installed_twice_at_the_same_place(self):
        targets = [item.target for item in sync.Stack(REPO, self.tmp).items()]
        self.assertEqual(len(targets), len(set(targets)))

    def test_timers_exist_with_their_service(self):
        for timer in sync.Stack(REPO, self.tmp).manifest["timers"]:
            self.assertTrue((REPO / "systemd" / timer).exists(), timer)
            self.assertTrue((REPO / "systemd" / timer.replace(".timer", ".service")).exists(), timer)

    def test_commands_named_in_the_instructions_exist(self):
        text = "".join(path.read_text() for path in (REPO / "instructions").glob("*.md"))
        for name in set(re.findall(r"~/\.local/bin/([\w-]+)", text)):
            self.assertTrue((REPO / "bin" / name).exists(), name)

    def test_instructions_stay_short(self):
        for item in sync.Stack(REPO, self.tmp).items():
            if item.before:
                size = len(sync.Stack(REPO, self.tmp)._source(item))
                self.assertLess(size, 8000, item.target.name)


class DiskCleanup(Case):
    def setUp(self):
        super().setUp()
        self.env = {"AGY_BIN": "/bin/true", "TASK_LOG_MAX_BYTES": "100"}
        for name, folder in (("AGY_DATA_DIR", "agy"), ("OPENCODE_DATA_DIR", "oc"), ("STAMP_DIR", "stamp")):
            (self.tmp / folder).mkdir()
            self.env[name] = str(self.tmp / folder)

    def test_dry_run_removes_nothing(self):
        old = self.put("agy/brain/old/scratch/x.txt", days_old=10)
        done = self.run_it(str(REPO / "bin/agy-disk-cleanup"), "--dry-run", **self.env)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("[DRY-RUN]", done.stdout)
        self.assertTrue(old.exists())

    def test_only_old_leftovers_go(self):
        logs = ".system_generated/logs/transcript.jsonl"
        self.put(f"agy/brain/old/{logs}", "{}", days_old=20)
        self.put(f"agy/brain/active/{logs}", "{}")
        gone = [
            self.put("agy/brain/old/scratch/old.txt", days_old=10),
            self.put("agy/brain/old/.system_generated/tasks/big.log", "x" * 200, days_old=5),
            self.put("agy/brain/old/.system_generated/steps/s.txt", days_old=20),
            self.put("oc/opencode.db.bak-1", days_old=5),
        ]
        kept = [
            self.put("agy/brain/old/scratch/recent.txt"),
            self.put("agy/brain/active/scratch/a.txt", days_old=10),
            self.put("agy/brain/old/.system_generated/tasks/small.log", days_old=5),
            self.put("oc/opencode.db"),
            self.put("oc/opencode.db-wal"),
            self.put("oc/opencode.db.bak-newest"),
            self.put("outside"),
        ]
        link = self.tmp / "agy/brain/old/scratch/link.txt"
        link.symlink_to(kept[-1])
        done = self.run_it(str(REPO / "bin/agy-disk-cleanup"), **self.env)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual([path.name for path in gone if path.exists()], [])
        self.assertEqual([path.name for path in (*kept, link) if not path.exists()], [])


class SmallPrograms(Case):
    def test_build_and_bench_wrappers_run_the_command(self):
        for name in ("bg-build", "bench-run"):
            done = self.run_it(str(REPO / "bin" / name), "--", "echo", "ok", BG_BUILD_NO_LOCK="1", BENCH_RUN_NO_LOCK="1")
            self.assertEqual((done.returncode, done.stdout.strip()), (0, "ok"), done.stderr)

    def test_graph_update_does_not_ask_git_again(self):
        (self.tmp / "repo/.codegraph").mkdir(parents=True)
        (self.tmp / "repo/.git").mkdir()
        log = self.tmp / "git.log"
        self.put("bin/git", f'#!/bin/sh\necho "$*" >> {log}\n', mode=0o755)
        self.put("bin/codegraph", "#!/bin/sh\n", mode=0o755)
        done = self.run_it(
            "bash",
            str(REPO / "guards/git/codegraph-auto-sync.sh"),
            PATH=f"{self.tmp}/bin:/usr/bin:/bin",
            HOME=str(self.tmp / "home"),
            CODEGRAPH_SYNC_REPO_ROOT=str(self.tmp / "repo"),
            CODEGRAPH_SYNC_GIT_DIR=str(self.tmp / "repo/.git"),
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertFalse(log.exists())

    def test_a_push_is_checked_only_in_this_repository(self):
        subprocess.run(["git", "init", "-q", str(self.tmp / "repo")], check=True)
        hook = ["bash", "-c", f"cd {self.tmp}/repo && {REPO}/guards/git/pre-push"]
        self.assertEqual(self.run_it(*hook).returncode, 0)
        self.put("repo/ai-config.toml", "")
        self.put("repo/installer/ai_config.py", "import sys; sys.exit('found a secret' if sys.argv[1:] == ['check', '--repo'] else 0)")
        done = self.run_it(*hook)
        self.assertEqual(done.returncode, 1)
        self.assertIn("found a secret", done.stderr)
        self.assertEqual(self.run_it(*hook, AI_CONFIG_SKIP_PRE_PUSH="1").returncode, 0)

    def test_opencode_settings_compact_in_the_background(self):
        settings = json.loads((REPO / "settings/opencode.json").read_text())
        self.assertTrue(settings["compaction"]["background"])


if __name__ == "__main__":
    unittest.main()
