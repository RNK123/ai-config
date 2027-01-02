"""The tool updater, with invented releases and no network."""

from __future__ import annotations

import hashlib
import io
import json
import re
import sys
import tarfile
import tempfile
import tomllib
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "installer"))

import devtools

WORKS = '#!/bin/sh\necho "tool {version}"\n'
TOOL = {"github": "a/tool", "asset": r"tool\.tar\.gz"}


def archive(files: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(content.encode()), 0o755
            tar.addfile(info, io.BytesIO(content.encode()))
    return buffer.getvalue()


class Devtools(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name)
        self.target = self.home / ".local/bin/tool"
        self.web: dict[str, bytes] = {}
        patch = mock.patch.object(devtools, "fetch", side_effect=lambda url: self.web[url])
        patch.start()
        self.addCleanup(patch.stop)

    def publish(self, version: str, script: str = WORKS, days: int = 10, digest: str | None = None, files: dict | None = None):
        data = archive(files or {f"tool-{version}/tool": script.replace("{version}", version)})
        digest = f"sha256:{hashlib.sha256(data).hexdigest()}" if digest is None else digest
        asset = {"name": "tool.tar.gz", "digest": digest, "browser_download_url": "https://files/tool.tar.gz"}
        published = (datetime.now(UTC) - timedelta(days=days)).isoformat()
        release = {"tag_name": f"v{version}", "published_at": published, "assets": [asset]}
        self.web["https://files/tool.tar.gz"] = data
        self.web["https://api.github.com/repos/a/tool/releases/latest"] = json.dumps(release).encode()

    def update(self, **extra: object) -> str:
        return devtools.update("tool", TOOL | extra, self.home, timedelta(days=3))

    def test_install_then_update_and_keep_the_previous_one(self):
        self.publish("1.0.0")
        self.assertEqual(self.update(), "1.0.0")
        self.assertEqual(self.update(), "")
        self.publish("1.1.0")
        self.assertEqual(self.update(), "1.1.0")
        self.assertIn("1.1.0", self.target.read_text())
        self.assertIn("1.0.0", self.target.with_name("tool.prev").read_text())
        self.assertEqual(sorted(path.name for path in self.target.parent.iterdir()), ["tool", "tool.prev"])

    def test_a_new_release_waits_unless_the_tool_is_missing(self):
        self.publish("1.0.0", days=0)
        self.assertEqual(self.update(), "1.0.0")
        self.publish("1.1.0", days=1)
        self.assertEqual(self.update(), "")

    def test_a_refused_version_is_skipped(self):
        self.publish("1.0.0")
        self.update()
        self.publish("1.1.0")
        self.assertEqual(self.update(skip="1.1.0"), "")

    def test_the_old_version_stays_when_the_new_one_is_bad(self):
        self.publish("1.0.0")
        self.update()
        for problem in ({"digest": "sha256:" + "0" * 64}, {"digest": ""}, {"script": "#!/bin/sh\nexit 1\n"}, {"files": {"other": "x"}}):
            self.publish("1.1.0", **problem)
            with self.subTest(problem), self.assertRaises(ValueError):
                self.update()
            self.assertIn("1.0.0", self.target.read_text())

    def test_it_is_tried_on_an_example_first(self):
        self.publish("1.0.0", '#!/bin/sh\n[ "$1" = --version ] || cat "$2"\n')
        check = {"args": ["find", "{dir}/sample.txt"], "expect": "needle"}
        self.assertEqual(self.update(check=[check]), "1.0.0")
        self.publish("1.1.0", "#!/bin/sh\nexit 0\n")
        with self.assertRaises(ValueError):
            self.update(check=[check])

    def test_a_whole_folder_with_links(self):
        files = {"tool-1.0.0/bin/tool": WORKS.replace("{version}", "1.0.0"), "tool-1.0.0/lib/data": "x"}
        self.publish("1.0.0", files=files)
        extra = {"to": ".local/opt/tool", "program": "bin/tool", "links": ["bin/tool"]}
        self.assertEqual(self.update(**extra), "1.0.0")
        self.assertEqual(self.target.resolve(), (self.home / ".local/opt/tool/bin/tool").resolve())
        self.assertEqual(self.update(**extra), "")

    def test_is_version_checks_stderr_too(self):
        script = self.home / "v.sh"
        script.write_text('#!/bin/sh\necho "tool 2.3.4" >&2\n')
        script.chmod(0o755)
        self.assertTrue(devtools.is_version({}, script, "2.3.4"))

    def test_dir_update_restores_old_if_rename_fails(self):
        files = {"tool-1.0.0/bin/tool": WORKS.replace("{version}", "1.0.0")}
        self.publish("1.0.0", files=files)
        extra = {"to": ".local/opt/tool", "program": "bin/tool"}
        self.assertEqual(self.update(**extra), "1.0.0")
        self.publish("2.0.0", files={"tool-2.0.0/bin/tool": WORKS.replace("{version}", "2.0.0")})
        real_rename = Path.rename

        def fail_new_rename(self_path, target):
            if self_path.name.startswith("tool-2.0.0"):
                raise OSError("rename failed")
            return real_rename(self_path, target)

        with mock.patch.object(Path, "rename", fail_new_rename), self.assertRaises(OSError):
            self.update(**extra)
        self.assertTrue((self.home / ".local/opt/tool/bin/tool").exists())
        self.assertIn("1.0.0", (self.home / ".local/opt/tool/bin/tool").read_text())

    def test_one_failure_does_not_stop_the_others(self):
        self.publish("1.0.0")
        config = self.home / "devtools.toml"
        config.write_text(
            "min_age_days = 3\n[tool.tool]\ngithub = 'a/tool'\nasset = 'tool.tar.gz'\n[tool.lost]\ngithub = 'a/lost'\nasset = 'x'\n"
        )
        done, problems = devtools.update_all(config, self.home)
        self.assertEqual(done, ["tool 1.0.0"])
        self.assertEqual(len(problems), 1)

    def test_our_table_is_complete(self):
        table = tomllib.loads((REPO / "devtools.toml").read_text())
        for name, tool in table["tool"].items():
            with self.subTest(name):
                self.assertTrue("manifest" in tool or re.compile(tool["asset"]) and tool["github"].count("/") == 1)


if __name__ == "__main__":
    unittest.main()
