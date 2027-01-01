"""The ai-config command, mostly its daily save, with a throwaway repository, remote and home."""

from __future__ import annotations

import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "installer"))

import ai_config

IDENTITY = {f"GIT_{role}_{what}": "test@example.com" for role in ("AUTHOR", "COMMITTER") for what in ("NAME", "EMAIL")}
MANIFEST = '[[install]]\nfrom = "files"\nto = "~/.tool"\n'


class Save(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.remote, self.repo, self.home = (Path(folder.name, name) for name in ("remote", "repo", "home"))
        self.home.mkdir()
        env = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
        env |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull} | IDENTITY
        patch = mock.patch.dict(os.environ, env, clear=True)
        patch.start()
        self.addCleanup(patch.stop)
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(self.remote)], check=True)
        subprocess.run(["git", "clone", "-q", str(self.remote), str(self.repo)], check=True, capture_output=True)
        (self.repo / "files").mkdir()
        (self.repo / "ai-config.toml").write_text(MANIFEST)
        (self.repo / "files/a.md").write_text("a\n")
        (self.repo / "files/b.md").write_text("b\n")
        self.git("switch", "-q", "-C", "main")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "start")
        self.git("push", "-q", "-u", "origin", "main")
        self.assertEqual(self.run_it("apply")[0], 0)
        self.live = self.home / ".tool/a.md"

    def git(self, *args: str) -> str:
        return ai_config.git(self.repo, *args)

    def run_it(self, *argv: str) -> tuple[int, str]:
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = ai_config.main(list(argv), self.repo, self.home)
        return code, out.getvalue()

    def published(self) -> list[str]:
        return ai_config.git(self.remote, "log", "--format=%s", "main").splitlines()

    def test_a_local_change_is_published(self):
        self.live.write_text("changed here\n")
        code, out = self.run_it("sync")
        self.assertEqual(code, 0, out)
        self.assertTrue(self.published()[0].startswith("sync:"))
        self.assertEqual(ai_config.git(self.remote, "show", "main:files/a.md"), "changed here")
        self.assertEqual(self.git("status", "--porcelain"), "")

    def test_nothing_to_save_makes_no_commit(self):
        self.assertEqual(self.run_it("sync")[0], 0)
        self.assertEqual(self.published(), ["start"])

    def test_work_in_progress_is_left_alone(self):
        self.live.write_text("changed here\n")
        (self.repo / "files/b.md").write_text("unfinished\n")
        self.assertEqual(self.run_it("sync")[0], 0)
        self.assertEqual((self.repo / "files/a.md").read_text(), "a\n")

    def test_unpublished_work_is_not_pushed_for_its_author(self):
        self.live.write_text("changed here\n")
        self.git("commit", "-q", "--allow-empty", "-m", "feature")
        self.run_it("sync")
        self.assertEqual(self.published(), ["start"])
        self.assertEqual((self.repo / "files/a.md").read_text(), "a\n")

    def test_another_branch_is_left_alone(self):
        self.live.write_text("changed here\n")
        self.git("switch", "-q", "-c", "idea")
        self.run_it("sync")
        self.assertEqual((self.repo / "files/a.md").read_text(), "a\n")

    def test_offline_waits(self):
        self.live.write_text("changed here\n")
        self.remote.rename(self.remote.with_name("gone"))
        self.assertEqual(self.run_it("sync")[0], 0)
        self.assertEqual((self.repo / "files/a.md").read_text(), "a\n")

    def test_saved_offline_then_published(self):
        self.live.write_text("changed here\n")
        self.run_it("sync", "--no-push")
        self.assertEqual(self.published(), ["start"])
        self.run_it("sync")
        self.assertEqual(len(self.published()), 2)

    def test_a_conflict_is_reported_and_nothing_is_lost(self):
        (self.repo / "files/a.md").write_text("from the repository\n")
        self.git("commit", "-q", "-am", "change")
        self.git("push", "-q")
        self.live.write_text("from the machine\n")
        code, out = self.run_it("sync")
        self.assertEqual(code, 1)
        self.assertIn("~/.tool/a.md", out)
        self.assertEqual((self.repo / "files/a.md").read_text(), "from the repository\n")
        self.assertEqual(self.live.read_text(), "from the machine\n")

    def test_saving_never_installs(self):
        (self.repo / "files/a.md").write_text("from the repository\n")
        self.git("commit", "-q", "-am", "change")
        self.git("push", "-q")
        self.assertEqual(self.run_it("sync")[0], 0)
        self.assertEqual(self.live.read_text(), "a\n")

    def test_only_the_named_file(self):
        for name in ("a", "b"):
            (self.repo / f"files/{name}.md").write_text("new\n")
        self.run_it("apply", str(self.live))
        self.assertEqual(self.live.read_text(), "new\n")
        self.assertEqual((self.home / ".tool/b.md").read_text(), "b\n")
        self.assertEqual(self.run_it("apply", "/etc/hosts")[0], 2)

    def test_undo(self):
        (self.repo / "files/a.md").write_text("new\n")
        self.run_it("apply")
        self.assertEqual(self.run_it("undo"), (0, "remis comme avant : ~/.tool/a.md\n"))
        self.assertEqual(self.live.read_text(), "a\n")

    def test_check_sees_broken_files(self):
        (self.repo / "files/broken.json").write_text("{")
        (self.repo / "files/broken.sh").write_text("#!/bin/sh\nif\n")
        (self.repo / "files/broken.mjs").write_text("const = 1\n")
        self.git("add", ".")
        code, out = self.run_it("check", "--repo", "--quick")
        self.assertEqual(code, 1)
        for name in ("broken.json", "broken.sh", "broken.mjs"):
            self.assertIn(f"files/{name}", out)


if __name__ == "__main__":
    unittest.main()
