"""The Antigravity dashboard, asked the way Antigravity does."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
MODEL = "groq/openai/gpt-oss-120b"


class Dashboard(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name)
        today = datetime.now(timezone.utc).date().isoformat()
        pause = {"until": time.time() + 600, "reason": "</script><b>busy</b>"}
        counts = {"ok": 3, "err": 1, "in": 10, "out": 5, "seconds": 6}
        state = {"version": 2, "model_cooldowns": {MODEL: pause}, "daily": {today: {MODEL: counts, "gone/old-model": counts}}}
        (self.home / "router-state.json").write_text(json.dumps(state))

    def ask(self, method: str, **params):
        lines = ["not json", json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})]
        lines.append(json.dumps({"jsonrpc": "2.0", "id": 7, "method": method, "params": params}))
        done = subprocess.run(
            [sys.executable, str(REPO / "dashboard/bin/dashboard-server")],
            input="\n".join(lines), env={**os.environ, "FREE_ROUTER_HOME": str(self.home)}, capture_output=True, text=True, timeout=30,
        )
        reply = json.loads(done.stdout)
        self.assertEqual(reply["id"], 7)
        return reply.get("result", reply.get("error"))

    def test_the_numbers(self):
        shown = self.ask("tools/call", name="app_get_snapshot")["structuredContent"]
        self.assertEqual(len(shown["days"]), 14)
        self.assertEqual(shown["days"][-1]["ok"], 6)
        self.assertEqual(shown["pauses"][0]["name"], MODEL)
        names = [model["name"] for model in shown["models"]]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual(names[-1], "gone/old-model")

    def test_ending_the_pauses(self):
        self.assertEqual(self.ask("tools/call", name="app_reset_cooldowns")["structuredContent"]["pauses"], [])

    def test_it_opens_on_its_page(self):
        opener = self.ask("tools/list")["tools"][0]
        uri = opener["_meta"]["ui"]["resourceUri"]
        self.assertEqual(self.ask("resources/list")["resources"][0]["uri"], uri)
        text = self.ask("resources/read", uri=uri)["contents"][0]["text"]
        script = re.search(r"<script>(.*?)</script>", text, re.DOTALL).group(1)
        self.assertIn('"pauses": [{', script)
        self.assertTrue(script.rstrip().endswith("undefined);"), "a reason must not close the script")
        if shutil.which("node"):
            done = subprocess.run(["node", "--check", "-"], input=script, capture_output=True, text=True, timeout=30)
            self.assertEqual(done.returncode, 0, done.stderr)

    def test_unknown_requests_get_an_error(self):
        self.assertEqual(self.ask("nope")["code"], -32601)
        self.assertTrue(self.ask("tools/call", name="nope")["isError"])

    def test_snapshot_includes_quota_errors_and_updated_at(self):
        old_ts = int(time.time()) - 8 * 3600
        (self.home / "quota-state.json").write_text(
            json.dumps({"version": 2, "updated_at": old_ts, "errors": {"opencode-go": "HTTP 502"}})
        )
        shown = self.ask("tools/call", name="app_get_snapshot")["structuredContent"]
        self.assertEqual(shown["quota_errors"], {"opencode-go": "HTTP 502"})
        self.assertEqual(shown["quota_updated_at"], old_ts)
        opener = self.ask("tools/list")["tools"][0]
        uri = opener["_meta"]["ui"]["resourceUri"]
        html = self.ask("resources/read", uri=uri)["contents"][0]["text"]
        self.assertIn("quota-note", html)
        self.assertIn("HTTP 502", html)

    def test_snapshot_includes_probe_alerts_escaped_in_page(self):
        probe_ts = int(time.time()) - 120
        alert = "</script><img src=x>model removed"
        (self.home / "probe-report.json").write_text(json.dumps({"at": probe_ts, "alerts": [alert]}))
        shown = self.ask("tools/call", name="app_get_snapshot")["structuredContent"]
        self.assertEqual(shown["probe_alerts"], [alert])
        self.assertEqual(shown["probe_at"], probe_ts)
        opener = self.ask("tools/list")["tools"][0]
        uri = opener["_meta"]["ui"]["resourceUri"]
        html = self.ask("resources/read", uri=uri)["contents"][0]["text"]
        script = re.search(r"<script>(.*?)</script>", html, re.DOTALL).group(1)
        self.assertIn("\\u003c/script>", script)
        self.assertNotIn("</script><img", script)
        self.assertTrue(script.rstrip().endswith("undefined);"), "a probe alert must not close the script")
        if shutil.which("node"):
            done = subprocess.run(["node", "--check", "-"], input=script, capture_output=True, text=True, timeout=30)
            self.assertEqual(done.returncode, 0, done.stderr)


if __name__ == "__main__":
    unittest.main()
