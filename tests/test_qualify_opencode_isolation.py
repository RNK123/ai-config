import pathlib
import sys
import unittest
from unittest import mock

SRC_DIR = pathlib.Path(__file__).resolve().parents[1] / "free-router" / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import qualify


class QualifyOpencodeIsolationTests(unittest.TestCase):
    def test_run_opencode_prompt_uses_isolated_standalone_archived(self):
        model_label = "opencode/test-free"
        prompt = "hello"
        captured = {}

        def fake_run(cmd, **kwargs):
            captured["cmd"] = cmd
            captured["cwd"] = kwargs["cwd"]
            captured["env"] = kwargs["env"]

            self.assertEqual(kwargs["env"]["OPENCODE_HEADLESS_WORKER"], "1")
            home = pathlib.Path.home()
            for key in ("XDG_DATA_HOME", "XDG_STATE_HOME"):
                path = pathlib.Path(kwargs["env"][key])
                self.assertTrue(path.exists())
                self.assertTrue(path.is_dir())
                self.assertFalse(str(path).startswith(str(home / ".local" / "share")))

            class Result:
                returncode = 0
                stdout = "OK\n"
                stderr = ""

            return Result()

        with mock.patch.object(qualify.subprocess, "run", side_effect=fake_run):
            ok, output, latency, err = qualify._run_opencode_prompt(model_label, prompt)

        self.assertEqual(
            captured["cmd"][1:],
            ["run", "--standalone", "--archived", "-m", model_label, prompt],
        )
        self.assertNotEqual(captured["cwd"], "/tmp")
        self.assertTrue(ok)
        self.assertEqual(output, "OK")
        self.assertIsInstance(latency, float)
        self.assertEqual(err, "")

        for key in ("XDG_DATA_HOME", "XDG_STATE_HOME"):
            self.assertFalse(pathlib.Path(captured["env"][key]).exists())


if __name__ == "__main__":
    unittest.main()
