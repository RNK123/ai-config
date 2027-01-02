"""The installer, on a throwaway repository and a throwaway home."""

from __future__ import annotations

import json
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "installer"))

import leaks
import merge
import sync

# Built in pieces, so that this file passes the leak scan itself.
FAKE_KEY = "sk-or-v1-" + "a1B2" * 8


class Case(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.repo, self.home = Path(folder.name, "repo"), Path(folder.name, "home")
        self.repo.mkdir()
        self.home.mkdir()
        runner = mock.patch.object(sync, "_run", side_effect=AssertionError("a test reached the system"))
        runner.start()
        self.addCleanup(runner.stop)

    def put(self, path: Path, content: object, mode: int = 0o644) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content if isinstance(content, str) else json.dumps(content))
        path.chmod(mode)
        return path

    def manifest(self, *entries: str, top: str = "") -> None:
        self.put(self.repo / "ai-config.toml", top + "".join(f"\n[[install]]\n{entry}\n" for entry in entries))

    def stack(self) -> sync.Stack:
        return sync.Stack(self.repo, self.home)

    def apply(self, **options: object) -> dict[str, str]:
        return {change.item.target.name: change.action for change in self.stack().apply(**options)}

    def status(self) -> dict[str, str]:
        return {change.item.target.name: change.action for change in self.stack().status()}

    def adopt(self) -> dict[str, str]:
        return {change.item.target.name: change.action for change in self.stack().adopt()}


class WholeFiles(Case):
    def setUp(self):
        super().setUp()
        self.manifest('from = "guide.md"\nto = "~/.tool/guide.md"')
        self.source = self.put(self.repo / "guide.md", "one\n")
        self.target = self.home / ".tool/guide.md"

    def test_install_then_nothing_left_to_do(self):
        self.assertEqual(self.status(), {"guide.md": "apply"})
        self.assertEqual(self.apply(), {"guide.md": "applied"})
        self.assertEqual(self.target.read_text(), "one\n")
        self.assertEqual(self.status(), {"guide.md": "same"})

    def test_each_side_can_change_in_turn(self):
        self.apply()
        self.source.write_text("two\n")
        self.assertEqual(self.status(), {"guide.md": "apply"})
        self.apply()
        self.target.write_text("three\n")
        self.assertEqual(self.apply(), {"guide.md": "adopt"})
        self.assertEqual(self.target.read_text(), "three\n")
        self.assertEqual(self.adopt(), {"guide.md": "adopted"})
        self.assertEqual(self.source.read_text(), "three\n")
        self.assertEqual(self.status(), {"guide.md": "same"})

    def test_when_both_changed_nothing_is_lost(self):
        self.apply()
        self.source.write_text("repo\n")
        self.target.write_text("machine\n")
        self.assertEqual(self.apply(), {"guide.md": "conflict"})
        self.assertEqual(self.adopt(), {})
        self.assertEqual((self.source.read_text(), self.target.read_text()), ("repo\n", "machine\n"))
        self.assertEqual(self.apply(force=True), {"guide.md": "applied"})
        self.assertEqual(self.target.read_text(), "repo\n")

    def test_unknown_existing_file_is_a_conflict(self):
        self.put(self.target, "mine\n")
        self.assertEqual(self.apply(), {"guide.md": "conflict"})
        self.assertEqual(self.target.read_text(), "mine\n")

    def test_undo_restores_content_mode_and_memory(self):
        self.put(self.target, "mine\n", 0o600)
        self.apply(force=True)
        sync.undo(self.stack())
        self.assertEqual(self.target.read_text(), "mine\n")
        self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), 0o600)
        self.assertEqual(self.status(), {"guide.md": "conflict"})
        with self.assertRaises(ValueError):
            sync.undo(self.stack())

    def test_undo_removes_what_did_not_exist(self):
        self.apply()
        sync.undo(self.stack())
        self.assertFalse(self.target.exists())

    def test_backups_are_private(self):
        self.apply()
        folder = self.home / ".local/state/ai-config/backups"
        self.assertEqual(stat.S_IMODE(folder.stat().st_mode), 0o700)

    def test_a_link_is_left_alone(self):
        other = self.put(self.home / "other.md", "mine\n")
        self.target.parent.mkdir()
        self.target.symlink_to(other)
        self.assertEqual(self.apply(force=True), {"guide.md": "broken"})
        self.assertEqual(other.read_text(), "mine\n")

    def test_a_secret_is_never_adopted(self):
        self.apply()
        self.target.write_text(f"key {FAKE_KEY}\n")
        self.assertEqual(self.adopt(), {"guide.md": "broken"})
        self.assertEqual(self.source.read_text(), "one\n")

    def test_a_personal_path_is_adopted_as_home(self):
        self.apply()
        self.target.write_text(f"see {self.home}/notes\n")
        self.adopt()
        self.assertEqual(self.source.read_text(), "see $HOME/notes\n")

    def test_one_failure_restores_everything(self):
        self.put(self.target, "mine\n")
        with mock.patch.object(sync.Stack, "_agree", side_effect=OSError("disk full")), self.assertRaises(OSError):
            self.apply(force=True)
        self.assertEqual(self.target.read_text(), "mine\n")

    def test_a_broken_program_is_not_adopted(self):
        self.manifest('from = "hook.py"\nto = "~/.tool/hook.py"')
        source = self.put(self.repo / "hook.py", "x = 1\n")
        self.apply()
        self.put(self.home / ".tool/hook.py", "x = (\n")
        self.assertEqual(self.adopt(), {"hook.py": "broken"})
        self.assertEqual(source.read_text(), "x = 1\n")

    def test_the_difference_never_shows_a_secret(self):
        self.put(self.target, f"two\n{FAKE_KEY}\n")
        stack = self.stack()
        text = stack.difference(stack.items()[0])
        self.assertIn("-one", text)
        self.assertIn("+two", text)
        self.assertNotIn(FAKE_KEY, text)


class Folders(Case):
    def test_programs_stay_runnable_and_old_files_go(self):
        self.manifest('from = "bin"\nto = "~/.local/bin"', top='gone = ["~/.tool/*.bak*"]\n')
        self.put(self.repo / "bin/tool", "#!/bin/sh\n", 0o755)
        self.put(self.repo / "bin/old", "#!/bin/sh\n", 0o755)
        self.put(self.repo / "bin/edited", "#!/bin/sh\n", 0o755)
        bak = self.put(self.home / ".tool/x.bak-1", "")
        bak.write_bytes(b"\xff\x00old")
        self.apply()
        self.assertFalse(bak.parent.exists(), "the emptied folder goes too")
        sync.undo(self.stack())
        self.assertEqual(bak.read_bytes(), b"\xff\x00old")
        self.apply()
        bin_dir = self.home / ".local/bin"
        self.assertTrue(bin_dir.joinpath("tool").stat().st_mode & stat.S_IXUSR)
        bin_dir.joinpath("tool").chmod(0o644)
        self.assertEqual(self.status()["tool"], "apply")
        bin_dir.joinpath("edited").write_text("mine\n")
        self.repo.joinpath("bin/old").unlink()
        self.repo.joinpath("bin/edited").unlink()
        self.apply()
        self.assertTrue(bin_dir.joinpath("tool").stat().st_mode & stat.S_IXUSR)
        self.assertFalse(bin_dir.joinpath("old").exists())
        self.assertEqual(bin_dir.joinpath("edited").read_text(), "mine\n")
        sync.undo(self.stack())
        self.assertTrue(bin_dir.joinpath("old").exists())

    def test_several_targets_and_missing_programs(self):
        self.put(self.repo / "skill.md", "hello\n")
        self.manifest(
            'from = "skill.md"\nto = ["~/.a/skill.md", "~/.b/skill.md"]',
            'from = "skill.md"\nto = "~/.absent/skill.md"\nneeds = "~/.absent"',
        )
        self.assertEqual(len(self.stack().apply()), 2)
        self.assertFalse((self.home / ".absent").exists())

    def test_shared_part_then_own_part(self):
        self.put(self.repo / "common.md", "common\n")
        own = self.put(self.repo / "own.md", "own\n")
        self.manifest('from = ["common.md", "own.md"]\nto = "~/.tool/guide.md"')
        self.apply()
        target = self.home / ".tool/guide.md"
        self.assertEqual(target.read_text(), "common\n\nown\n")
        target.write_text("common\n\nown, better\n")
        self.assertEqual(self.adopt(), {"guide.md": "adopted"})
        self.assertEqual(own.read_text(), "own, better\n")
        target.write_text("changed\n\nown, better\n")
        self.assertEqual(self.adopt(), {"guide.md": "broken"})
        self.assertEqual((self.repo / "common.md").read_text(), "common\n")


class SharedSettings(Case):
    def setUp(self):
        super().setUp()
        self.manifest(
            'from = "settings.json"\nto = "~/.tool/settings.json"\nhow = "merge"\n'
            'default = ["model"]\nunion = ["deny"]\ngroups = { hooks = "our-guard" }'
        )
        self.ours = {"model": "small", "deny": ["a"], "hooks": {"Pre": [{"run": "our-guard 1"}]}, "on": {"x": True}}
        self.source = self.put(self.repo / "settings.json", self.ours)
        self.target = self.put(
            self.home / ".tool/settings.json",
            {"model": "big", "deny": ["b"], "hooks": {"Pre": [{"run": "other"}, {"run": "our-guard 0"}]}, "theirs": 1},
            0o600,
        )

    def live(self) -> dict:
        return json.loads(self.target.read_text())

    def test_only_our_settings_change(self):
        self.apply(force=True)
        self.assertEqual(
            self.live(),
            {
                "model": "big",
                "deny": ["b", "a"],
                "hooks": {"Pre": [{"run": "other"}, {"run": "our-guard 1"}]},
                "theirs": 1,
                "on": {"x": True},
            },
        )
        self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), 0o600)
        self.assertEqual(self.status(), {"settings.json": "same"})

    def test_changes_to_other_settings_do_not_count(self):
        self.apply(force=True)
        self.put(self.target, {**self.live(), "model": "huge", "theirs": 2, "deny": ["c", "a"]})
        self.assertEqual(self.status(), {"settings.json": "same"})

    def test_a_change_to_ours_is_adopted(self):
        self.apply(force=True)
        self.put(self.target, {**self.live(), "on": {"x": False}})
        self.assertEqual(self.adopt(), {"settings.json": "adopted"})
        self.assertEqual(json.loads(self.source.read_text()), {**self.ours, "on": {"x": False}})

    def test_unreadable_settings_are_left_alone(self):
        self.target.write_text("{ not json")
        self.assertEqual(self.apply(force=True), {"settings.json": "broken"})
        self.assertEqual(self.target.read_text(), "{ not json")


class Toml(Case):
    def test_comments_survive(self):
        text = '# mine\nmodel = "big" # chosen\n\n[features]\nold = true\n\n[other]\nx = 1\n'
        ours = {"model": "small", "features": {"hooks": True}, "servers": {"a b": {"args": ["x"], "on": True}}}
        out = merge.toml_set(text, ours, merge.Rules(default=("model",)))
        self.assertTrue(out.startswith('# mine\nmodel = "big" # chosen\n'))
        self.assertEqual(
            tomllib.loads(out),
            {
                "model": "big",
                "features": {"old": True, "hooks": True},
                "other": {"x": 1},
                "servers": {"a b": {"args": ["x"], "on": True}},
            },
        )

    def test_a_layout_it_cannot_edit_is_refused(self):
        self.manifest('from = "c.toml"\nto = "~/.tool/c.toml"\nhow = "merge"')
        self.put(self.repo / "c.toml", "list = [1]\n")
        target = self.put(self.home / ".tool/c.toml", "list = [\n  2,\n  3,\n]\n")
        self.assertEqual(self.apply(force=True), {"c.toml": "broken"})
        self.assertEqual(target.read_text(), "list = [\n  2,\n  3,\n]\n")

    def test_bool_and_int_are_distinct_and_hash_in_table_name_survives(self):
        out = merge.toml_set("flag = 0\n", {"flag": False}, merge.Rules())
        self.assertIs(tomllib.loads(out)["flag"], False)
        text = '["a#b"]\nx = 1\n'
        out = merge.toml_set(text, {"a#b": {"y": 2}}, merge.Rules())
        self.assertEqual(tomllib.loads(out), {"a#b": {"x": 1, "y": 2}})


class Secrets(Case):
    def test_keys_stay_on_the_machine(self):
        self.manifest('from = "app.json"\nto = "~/.app/app.json"\nhow = "secrets"')
        template = {"provider": {"acme": {"options": {"apiKey": "__YOUR_ACME_API_KEY__", "path": "$HOME/x"}}}}
        source = self.put(self.repo / "app.json", template)
        live = {"provider": {"acme": {"options": {"apiKey": FAKE_KEY, "path": "old"}}}}
        target = self.put(self.home / ".app/app.json", live)
        self.apply(force=True)
        options = json.loads(target.read_text())["provider"]["acme"]["options"]
        self.assertEqual(options, {"apiKey": FAKE_KEY, "path": f"{self.home}/x"})
        options["timeout"] = 5
        self.put(target, {"provider": {"acme": {"options": options}}})
        self.assertEqual(self.adopt(), {"app.json": "adopted"})
        self.assertNotIn(FAKE_KEY, source.read_text())
        template["provider"]["acme"]["options"]["timeout"] = 5
        self.assertEqual(json.loads(source.read_text()), template)

    def test_seed_never_overwrites(self):
        self.manifest('from = "keys.env.example"\nto = "~/.tool/keys.env"\nhow = "seed"')
        self.put(self.repo / "keys.env.example", "KEY=\n")
        self.apply()
        target = self.home / ".tool/keys.env"
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
        target.write_text("KEY=mine\n")
        self.assertEqual(self.apply(force=True), {"keys.env": "same"})
        self.assertEqual(target.read_text(), "KEY=mine\n")

    def test_masked_value_stays_here(self):
        self.manifest('from = "p.yml"\nto = "~/.tool/p.yml"\nmask = "ACCOUNT_[0-9A-F]{8,}"')
        source = self.put(self.repo / "p.yml", "id: ACCOUNT_<YOURS>\nlevel: 1\n")
        target = self.put(self.home / ".tool/p.yml", "id: ACCOUNT_0123ABCDEF\nlevel: 0\n")
        self.apply(force=True)
        self.assertEqual(target.read_text(), "id: ACCOUNT_0123ABCDEF\nlevel: 1\n")
        target.write_text("id: ACCOUNT_0123ABCDEF\nlevel: 2\n")
        self.assertEqual(self.adopt(), {"p.yml": "adopted"})
        self.assertEqual(source.read_text(), "id: ACCOUNT_<YOURS>\nlevel: 2\n")


class Leaks(Case):
    def scan(self, text: str) -> list[str]:
        return leaks.scan_text("f", text, leaks.live_secrets(self.home), self.home)

    def test_known_shapes(self):
        for key in (FAKE_KEY, "AIza" + "bC3_" * 9, "ghp_" + "aB3" * 12, "gsk_" + "aB3" * 12, "xai-" + "aB3" * 12):
            self.assertTrue(self.scan(f"x = {key}"), key[:5])
        self.assertEqual(self.scan('"apiKey": "__YOUR_ACME_API_KEY__", "tokens": 128000'), [])

    def test_secrets_of_this_machine_whatever_their_shape(self):
        self.put(self.home / ".gemini/config/free-router.env", "ACME_API_KEY=plainwordsonly42\n")
        problems = self.scan("see plainwordsonly42")
        self.assertEqual(len(problems), 1)
        self.assertNotIn("plainwords", problems[0])

    def test_personal_path(self):
        self.assertTrue(self.scan(f"{self.home}/x"))
        self.assertEqual(self.scan(f"{self.home}-other/x"), [])
        self.assertTrue(self.scan("/ho" + "me/bob/notes"))
        self.assertEqual(self.scan("/home/<user>/notes"), [])

    def test_bearer_with_base64_and_uppercase_alnum_secret(self):
        token = "Bearer " + "AbCd1234+/=_" * 3
        self.assertTrue(self.scan(token))
        self.put(self.home / ".gemini/config/free-router.env", "MY_API_KEY=ABCD1234EFGH5678\nSAFE_REF=OPENCODE_GO_API_KEY\n")
        found = leaks.live_secrets(self.home)
        self.assertIn("ABCD1234EFGH5678", found)
        self.assertNotIn("OPENCODE_GO_API_KEY", found)

    def test_every_published_file_is_scanned(self):
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)
        self.put(self.repo / ".gitignore", "ignored\n")
        self.put(self.repo / "ignored", FAKE_KEY)
        self.put(self.repo / "new.txt", FAKE_KEY)
        problems = leaks.scan_repo(self.repo, self.home)
        self.assertEqual({problem.split(":")[0] for problem in problems}, {"new.txt"})


if __name__ == "__main__":
    unittest.main()
