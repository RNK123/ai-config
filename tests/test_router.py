"""The router against a fake provider. Nothing here reads or writes the real home files."""

import contextlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

HOME_DIR = Path(tempfile.mkdtemp(prefix="router-test-"))
ROUTER = Path(__file__).resolve().parents[1] / "router"
os.environ.update(
    FREE_ROUTER_HOME=str(HOME_DIR / "router"),
    FREE_ROUTER_OPENCODE=str(HOME_DIR / "opencode.json"),
    FREE_ROUTER_ENV=str(HOME_DIR / "keys.env"),
    PYTHONDONTWRITEBYTECODE="1",
)
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROUTER))

import agent  # noqa: E402
import cli  # noqa: E402
import engine  # noqa: E402
import server  # noqa: E402
import state  # noqa: E402
import text  # noqa: E402
import tools  # noqa: E402
import usage  # noqa: E402

KEY = "key-one-" + "0123456789abcdef"
POLICY = """
[roles]
ask = ["one/a", "two/b"]
analyze = ["one/a", "two/b"]
draft = ["one/a", "two/b"]
review = ["one/a", "two/b"]
agent = ["one/a", "two/b"]
[limits]
first_token_s = 1
answer_start_s = 2
total_s = 15
max_input_bytes = 100000
[providers.one]
rpm = 50
[providers.small]
tokens_per_minute = 7500
"""


class Fake(BaseHTTPRequestHandler):
    replies: dict = {}
    seen: list = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        Fake.seen.append(body)
        Fake.replies[body["model"]](self)

    def log_message(self, *args):
        pass


def says(*parts, finish="stop"):
    def reply(http):
        http.send_response(200)
        http.end_headers()
        events = [{"choices": [{"delta": {"content": part}}]} for part in parts]
        if finish:
            events.append({"choices": [{"delta": {}, "finish_reason": finish}]})
        for event in events:
            http.wfile.write(f"data: {json.dumps(event)}\n\n".encode())

    return reply


def fails(code, message, **headers):
    def reply(http):
        http.send_response(code)
        for name, value in headers.items():
            http.send_header(name.replace("_", "-"), value)
        http.end_headers()
        http.wfile.write(json.dumps({"error": {"message": message}}).encode())

    return reply


def silent(http):
    time.sleep(1.5)


def setUpModule():
    fake = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=fake.serve_forever, daemon=True).start()
    unittest.addModuleCleanup(shutil.rmtree, HOME_DIR, True)
    unittest.addModuleCleanup(fake.server_close)
    unittest.addModuleCleanup(fake.shutdown)
    options = {"baseURL": f"http://127.0.0.1:{fake.server_port}/v1", "apiKey": KEY}
    providers = {"one": {"options": options}, "two": {"options": options}}
    (HOME_DIR / "opencode.json").write_text(json.dumps({"provider": providers}))
    (HOME_DIR / "keys.env").write_text("OPENCODE_GO_API_KEY=go-key-for-tests-only\n")
    (HOME_DIR / "router.toml").write_text(POLICY)


class RouterTest(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(state.ROOT, ignore_errors=True)
        Fake.seen.clear()
        Fake.replies = {"a": says("from ", "a"), "b": says("from b")}
        patched = mock.patch.object(engine, "POLICY_FILE", HOME_DIR / "router.toml")
        patched.start()
        self.addCleanup(patched.stop)
        for cached in (engine.policy, engine.env_keys, engine.connections):
            cached.cache_clear()
            self.addCleanup(cached.cache_clear)
        self.dir = Path(tempfile.mkdtemp(prefix="router-work-"))
        self.addCleanup(shutil.rmtree, self.dir, True)

    def ask(self, prompt="hello", **options):
        return engine.ask("ask", [{"role": "user", "content": prompt}], **options)


class Engine(RouterTest):
    def test_the_first_model_answers_and_is_counted(self):
        self.assertEqual(self.ask(), ("from a", "one/a", False))
        self.assertEqual(state.usage()["one/a"]["ok"], 1)

    def test_a_failing_model_hands_over_to_the_next(self):
        bad = {
            "server error": fails(500, "boom"),
            "silence": silent,
            "cut in the middle": says("half", finish=None),
            "empty": says(""),
            "provider message": says("Your subscription has expired"),
            "leaked tool call": says("<invoke name='x'>"),
            "repetition": says("the same line again\n" * 60),
        }
        for name, reply in bad.items():
            with self.subTest(name):
                state.reset()
                Fake.replies["a"] = reply
                self.assertEqual(self.ask().label, "two/b")
                self.assertIn("one/a", state.load()["model_cooldowns"])
                self.assertEqual(state.load()["provider_cooldowns"], {})

    def test_a_rate_limit_rests_the_whole_provider_as_long_as_asked(self):
        Fake.replies["a"] = fails(429, "slow down", Retry_After="120")
        self.assertEqual(self.ask().label, "two/b")
        self.assertAlmostEqual(state.load()["provider_cooldowns"]["one"]["until"], time.time() + 120, delta=5)
        self.ask()
        self.assertEqual([body["model"] for body in Fake.seen], ["a", "b", "b"])

    def test_an_input_too_long_for_a_model_does_not_rest_it(self):
        Fake.replies["a"] = fails(400, "maximum context length reached")
        self.assertEqual(self.ask().label, "two/b")
        self.assertEqual(state.load()["model_cooldowns"], {})

    def test_every_failure_is_named_when_nobody_answers(self):
        Fake.replies = {"a": fails(500, "boom"), "b": fails(503, "busy")}
        with self.assertRaisesRegex(engine.NoAnswer, "one/a.*boom.*two/b.*busy"):
            self.ask()

    def test_keys_never_leave_the_machine(self):
        self.ask(f"my key is {KEY} and ghp_{'a' * 36}")
        sent = json.dumps(Fake.seen)
        self.assertNotIn(KEY, sent)
        self.assertNotIn("ghp_", sent)
        self.assertIn("REDACTED", sent)

    def test_order_follows_limits_exclusions_and_recent_results(self):
        self.assertEqual(self.ask(exclude=("ONE/A",)).label, "two/b")
        with state.locked() as current:
            current["recent"]["one/a"] = {"results": "01000", "at": time.time()}
        self.assertEqual(engine.candidates("ask", set())[0], ["two/b", "one/a"])
        with state.locked() as current:
            current["calls"]["one"] = [time.time()] * 50
        self.assertEqual(engine.candidates("ask", set())[0], ["two/b"])

    def test_a_cut_answer_is_marked_and_big_inputs_skip_small_providers(self):
        Fake.replies["a"] = says("beginning", finish="length")
        self.assertTrue(self.ask().truncated)
        self.assertEqual(engine.answer_budget("small/x", 30_000, 4096), 0)
        self.assertEqual(engine.answer_budget("small/x", 3_200, 4096), 4096)
        # Seen for real: 8,400 tokens of thinking before a file of 100 lines, so 8,192 gave an empty answer.
        self.assertGreaterEqual(engine.answer_budget("large/x", 3_200, 8192), 16384)


class State(RouterTest):
    def test_a_damaged_file_or_a_crash_costs_nothing(self):
        state.ROOT.mkdir(parents=True)
        state.STATE_FILE.write_text("{broken")
        self.assertEqual(self.ask().label, "one/a")
        before = state.STATE_FILE.read_text()
        with self.assertRaises(ZeroDivisionError), state.locked() as current:
            current["daily"] = {}
            1 / 0
        self.assertEqual(state.STATE_FILE.read_text(), before)

    def test_a_daily_limit_lasts_until_midnight_utc(self):
        noon = 1798804800 + 43200 - (1798804800 % 86400)
        self.assertEqual(state.cooldown_for(429, "requests per day", 5, noon), (43200, True))


class Text(RouterTest):
    def test_secret_files_are_recognised(self):
        (self.dir / ".env").write_text("x")
        (self.dir / "innocent.txt").symlink_to(self.dir / ".env")
        secret = ["~/.ssh/id_ed25519", "~/.ssh/old/key", "x/.env", "x/.env.local", "x/auth.json", self.dir / "innocent.txt"]
        public = ["~/.ssh/id.pub", "x/.env.example", "x/main.py"]
        self.assertEqual([p for p in secret if not text.is_secret_path(Path(p))], [])
        self.assertEqual([p for p in public if text.is_secret_path(Path(p))], [])
        with self.assertRaises(text.Refused):
            text.read_files([str(self.dir / ".env")], 1000)

    def test_files_are_cut_at_the_budget(self):
        (self.dir / "big").write_text("x" * 500)
        out = text.read_files([str(self.dir / "big"), str(self.dir / "missing")], 100)
        self.assertEqual(out.count("x" * 100), 1)
        self.assertNotIn("x" * 101, out)
        self.assertIn("TRUNCATED", out)

    def test_thinking_is_removed(self):
        self.assertEqual(text.clean("<think>hm</think>\nyes"), "yes")
        self.assertEqual(text.clean("<think>never closed"), "")


class Tools(RouterTest):
    def test_a_draft_replaces_the_file_and_keeps_its_permissions(self):
        target = self.dir / "run.py"
        target.write_text("old")
        target.chmod(0o755)
        Fake.replies["a"] = says("```python\nprint(1)\n```")
        self.assertIn("Wrote 1 lines", tools.draft(str(target), "print one"))
        self.assertEqual(target.read_text(), "print(1)\n")
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o755)
        Fake.replies["a"] = says("def broken(:")
        self.assertIn("WARNING", tools.draft(str(target), "anything"))

    def test_a_cut_or_forbidden_draft_writes_nothing(self):
        target = self.dir / "run.py"
        target.write_text("old")
        Fake.replies["a"] = says("print(", finish="length")
        with self.assertRaises(engine.NoAnswer):
            tools.draft(str(target), "print one")
        self.assertEqual(os.listdir(self.dir), ["run.py"])
        self.assertEqual(target.read_text(), "old")
        with self.assertRaises(text.Refused):
            tools.draft(str(self.dir / ".env"), "anything")

    def test_a_review_without_verdict_counts_as_changes_requested(self):
        self.assertEqual(text.verdict(tools.ask("code", mode="critic")), "CHANGES_REQUESTED")
        Fake.replies["a"] = says("fine [VERDICT: PASS]")
        self.assertEqual(text.verdict(tools.ask("code", mode="critic")), "PASS")

    def test_analysis_needs_a_readable_file(self):
        with self.assertRaises(ValueError):
            tools.analyze([str(self.dir / "missing")], "summarise")

    def test_the_command_reviews_new_files_but_not_secret_ones(self):
        subprocess.run(["git", "init", "-q", self.dir], check=True, capture_output=True)
        (self.dir / "new.py").write_text("print('visible')")
        (self.dir / ".env").write_text("PASSWORD=invisible")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["review", "--diff", "-C", str(self.dir)]), 0)
            self.assertEqual(cli.main(["status"]), 0)
        self.assertIn("visible')", json.dumps(Fake.seen))
        self.assertNotIn("invisible", json.dumps(Fake.seen))


class Usage(RouterTest):
    def test_the_status_names_providers_without_a_key(self):
        with mock.patch.object(engine, "connections", dict), contextlib.redirect_stdout(io.StringIO()) as shown:
            self.assertEqual(cli.main(["status"]), 0)
        self.assertIn("Sans clé : ", shown.getvalue())

    def test_quotas_are_saved_in_the_shape_the_plugins_read(self):
        window = {"status": "ok", "percent": 40, "resets_at": "2027-01-04T00:00:00Z"}

        def answer(url, key):
            if url.endswith("/usage"):
                return {"usage": {"rolling": window, "weekly": {**window, "percent": 100}, "monthly": window}}
            if url.endswith("/key"):
                return {"data": {"limit_remaining": 0.1}}
            return {"data": [{"id": "b"}]}

        keys = {name: ("http://x", KEY) for name in ("one", "two", "openrouter", "opencode-go")}
        with mock.patch.object(usage, "_get", answer), mock.patch.object(engine, "connections", lambda: keys):
            warnings = usage.refresh()
        self.assertEqual(len(warnings), 1)
        self.assertIn("one/a", warnings[0])
        saved = state.read_json(state.QUOTA_FILE)
        self.assertTrue(saved["openrouter"]["paid_blocked"])
        self.assertEqual(saved["opencode_go"]["mode"], "rate_limited")
        self.assertEqual(saved["opencode_go"]["monthly"]["percent"], 40)
        self.assertEqual(saved["opencode_go"]["monthly"]["reset_ts"], 1799020800)


class Agent(RouterTest):
    def fake_opencode(self, script):
        folder = self.dir / "bin"
        folder.mkdir()
        (folder / "opencode").write_text(f"#!/bin/sh\n{script}\n")
        (folder / "opencode").chmod(0o755)
        patched = mock.patch.dict(os.environ, PATH=f"{folder}:{os.environ['PATH']}")
        patched.start()
        self.addCleanup(patched.stop)
        workspace = self.dir / "project"
        workspace.mkdir()
        return workspace

    def wait(self, job_id, *wanted):
        until = time.monotonic() + 15
        while (job := agent.status(job_id))["status"] not in wanted and time.monotonic() < until:
            time.sleep(0.05)
        return job

    def test_a_second_model_only_follows_a_clean_failure(self):
        calls = []

        def first_fails(label, prompt, cwd, timeout_s):
            calls.append(label)
            if label == "one/a":
                raise RuntimeError("boom")
            return "done", 1, 1

        with mock.patch.object(agent, "_opencode", first_fails):
            self.assertEqual(agent.run(str(self.dir), "task", 60), ("done", "two/b"))

        def fails_after_writing(label, prompt, cwd, timeout_s):
            calls.append(label)
            (cwd / "half.py").write_text("half")
            raise RuntimeError("boom")

        state.reset()
        calls.clear()
        with mock.patch.object(agent, "_opencode", fails_after_writing):
            with self.assertRaisesRegex(engine.NoAnswer, "git diff"):
                agent.run(str(self.dir), "task", 60)
        self.assertEqual(calls, ["one/a"])

    def test_the_home_directory_is_not_a_workspace(self):
        with self.assertRaises(engine.NoAnswer):
            agent.run("~", "task", 60)

    def test_a_background_task_reports_its_result(self):
        event = json.dumps({"type": "text", "part": {"text": "all done"}})
        workspace = self.fake_opencode(f"cat > prompt.txt; echo '{event}'")
        job = self.wait(agent.start(str(workspace), "do it", 60)["job_id"], *agent.FINAL)
        self.assertEqual((job["status"], job["result"]), ("succeeded", "all done"), job)
        self.assertIn("do it", (workspace / "prompt.txt").read_text())

    def test_cancelling_leaves_no_process_behind(self):
        workspace = self.fake_opencode("sleep 60 & echo $! > child.tmp; mv child.tmp child.pid; wait")
        job_id = agent.start(str(workspace), "do it", 60)["job_id"]
        until = time.monotonic() + 15
        while not (workspace / "child.pid").exists() and time.monotonic() < until:
            time.sleep(0.05)
        child = int((workspace / "child.pid").read_text())
        self.assertNotEqual(agent._start_time(child), 0)
        self.assertEqual(agent.cancel(job_id)["status"], "cancelled")
        self.assertEqual(agent._start_time(child), 0)

    def test_a_dead_worker_is_noticed(self):
        job_id = "0" * 32
        agent._save({"job_id": job_id, "status": "running", "pid": os.getpid(), "pid_start": 1, "created_at": 0})
        self.assertEqual(agent.status(job_id)["status"], "failed")
        with self.assertRaises(ValueError):
            agent.status("../../etc/passwd")


class Server(RouterTest):
    def test_the_protocol(self):
        asked = [(1, "initialize"), (2, "tools/list"), (3, "nonsense")]
        lines = [json.dumps({"jsonrpc": "2.0", "id": i, "method": m}) for i, m in asked]
        lines.insert(1, json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        done = subprocess.run([sys.executable, ROUTER / "server.py"], input="\n".join(lines), capture_output=True, text=True, timeout=20)
        replies = {reply["id"]: reply for reply in map(json.loads, done.stdout.splitlines())}
        self.assertEqual(sorted(replies), [1, 2, 3], done.stderr)
        self.assertEqual(replies[1]["result"]["serverInfo"]["name"], "free-router")
        names = [tool["name"] for tool in replies[2]["result"]["tools"]]
        self.assertEqual(names, ["free_ask", "free_analyze_files", "free_write_draft", "free_agent_task", "free_agent_status"])
        self.assertEqual(replies[3]["error"]["code"], -32601)

    def test_arguments_are_checked_and_unknown_ones_ignored(self):
        self.assertTrue(server.call_tool("free_ask", {})["isError"])
        self.assertTrue(server.call_tool("nope", {})["isError"])
        good = server.call_tool("free_ask", {"prompt": "hi", "allow_paid": True})
        self.assertEqual(good, {"content": [{"type": "text", "text": "from a\n\n[free-router: one/a]"}]})


if __name__ == "__main__":
    unittest.main()
