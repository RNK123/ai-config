import importlib.machinery
import importlib.util
import io
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "free-router" / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import server  # noqa: E402


def _load_cli_module():
    cli_path = ROOT / "free-router" / "bin" / "free-router"
    loader = importlib.machinery.SourceFileLoader("free_router_cli_test", str(cli_path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = mod
    loader.exec_module(mod)
    return mod


class TestMcpHardening(unittest.TestCase):
    def test_background_agent_spawn_race_preserves_terminal_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            jobs_dir = Path(tmp) / "jobs"
            ws_dir = Path(tmp) / "ws"
            ws_dir.mkdir()

            def fake_popen(cmd, **kwargs):
                job_id = cmd[-1]
                job = server._read_agent_job(job_id)
                assert job is not None
                job["status"] = "succeeded"
                job["result"] = "fast-done"
                job["finished_at"] = time.time()
                server._write_agent_job(job)
                proc = mock.MagicMock()
                proc.pid = 999999
                return proc

            with mock.patch.dict(os.environ, {"FREE_ROUTER_AGENT_JOBS_DIR": str(jobs_dir)}):
                with mock.patch.object(server.subprocess, "Popen", side_effect=fake_popen):
                    res = server.start_background_agent_job(
                        {"workspace_dir": str(ws_dir), "task": "quick task"}
                    )
                self.assertFalse(res["isError"])
                text = res["content"][0]["text"]
                job_id = next(
                    line.split("job_id=", 1)[1].strip()
                    for line in text.splitlines()
                    if "job_id=" in line
                )
                saved = server._read_agent_job(job_id)
                assert saved is not None
                self.assertEqual(saved["status"], "succeeded")
                self.assertEqual(saved["result"], "fast-done")
                self.assertIsNone(saved["pid"])

    def test_secret_path_guard_blocks_and_allows_expected_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = Path.home()

            # Blocked paths
            self.assertTrue(server._is_protected_secret_path(root / ".env"))
            self.assertTrue(server._is_protected_secret_path(root / ".env.local"))
            self.assertTrue(server._is_protected_secret_path(root / ".env.production"))
            self.assertTrue(server._is_protected_secret_path(home / ".ssh" / "config"))
            self.assertTrue(server._is_protected_secret_path(home / ".ssh" / "id_ed25519"))
            self.assertTrue(server._is_protected_secret_path(home / ".ssh" / "authorized_keys"))
            self.assertTrue(server._is_protected_secret_path(home / ".ssh" / "known_hosts"))
            self.assertTrue(server._is_protected_secret_path(Path("/etc/shadow")))
            self.assertTrue(server._is_protected_secret_path(Path("/etc/gshadow")))

            # Symlink pointing to .env must be blocked
            env_file = root / ".env"
            env_file.write_text("SECRET=1\n", encoding="utf-8")
            link_path = root / "innocent.txt"
            link_path.symlink_to(env_file)
            self.assertTrue(server._is_protected_secret_path(link_path))

            # Allowed paths
            self.assertFalse(server._is_protected_secret_path(root / ".env.example"))
            self.assertFalse(server._is_protected_secret_path(root / ".env.template"))
            self.assertFalse(server._is_protected_secret_path(root / ".env.sample"))
            self.assertFalse(server._is_protected_secret_path(home / ".ssh" / "id_ed25519.pub"))
            self.assertFalse(server._is_protected_secret_path(root / "normal.py"))

    def test_write_draft_rejects_symlink_and_directory_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "real.txt"
            target.write_text("original\n", encoding="utf-8")

            valid_link = root / "valid_link.txt"
            valid_link.symlink_to(target)

            broken_link = root / "broken_link.txt"
            broken_link.symlink_to(root / "does_not_exist.txt")

            subdir = root / "adir"
            subdir.mkdir()

            with mock.patch.object(server, "call_llm") as mock_llm:
                for bad_path in (valid_link, broken_link, subdir):
                    res = server.handle_tool_call(
                        "free_write_draft",
                        {"output_path": str(bad_path), "instruction": "write hello"},
                    )
                    self.assertTrue(res["isError"], f"expected error for {bad_path}")
                mock_llm.assert_not_called()

    def test_sync_mcp_agent_timeout_clamped_to_165(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = server.load_config()
            cfg["DEEPSEEK_MCP_AGENT_MAX_TIMEOUT"] = "200"
            with mock.patch.object(server, "load_config", return_value=cfg):
                with mock.patch.object(
                    server, "call_opencode", return_value=("ok", "test-model")
                ) as mock_oc:
                    res = server.handle_tool_call(
                        "free_agent_task",
                        {"workspace_dir": tmp, "task": "do work", "timeout_seconds": 200},
                        mcp_transport=True,
                    )
            self.assertFalse(res["isError"])
            self.assertEqual(mock_oc.call_args.kwargs["timeout_override"], server.MCP_AGENT_MAX_TIMEOUT_S)
            self.assertEqual(server.MCP_AGENT_MAX_TIMEOUT_S, 165)

    def test_agent_status_schema_cancel_process_group_and_single_liveness_refresh(self):
        # 1. Schema check
        status_tool = next(t for t in server.TOOLS if t["name"] == "free_agent_status")
        schema = status_tool["inputSchema"]
        self.assertEqual(schema["required"], ["job_id"])
        self.assertIn("action", schema["properties"])
        self.assertEqual(schema["properties"]["action"]["enum"], ["status", "cancel"])

        # 2. Real detached process-group cancel + liveness deduplication
        with tempfile.TemporaryDirectory() as tmp:
            jobs_dir = Path(tmp) / "jobs"
            job_id = "a" * 32
            proc = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(30)", "--agent-job", job_id],
                start_new_session=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                with mock.patch.dict(os.environ, {"FREE_ROUTER_AGENT_JOBS_DIR": str(jobs_dir)}):
                    status_path, log_path = server._agent_job_paths(job_id)
                    job = {
                        "job_id": job_id,
                        "status": "running",
                        "workspace_dir": tmp,
                        "task": "sleep",
                        "timeout_seconds": 60,
                        "created_at": time.time(),
                        "started_at": time.time(),
                        "finished_at": None,
                        "pid": proc.pid,
                        "log_path": str(log_path),
                        "status_path": str(status_path),
                        "result": "",
                        "error": "",
                        "model": "",
                    }
                    server._write_agent_job(job)

                    # Deduplicate liveness refresh on status poll
                    with mock.patch.object(
                        server,
                        "_refresh_agent_job_liveness",
                        wraps=server._refresh_agent_job_liveness,
                    ) as spy_refresh:
                        poll_res = server.handle_tool_call("free_agent_status", {"job_id": job_id})
                        self.assertFalse(poll_res["isError"])
                        self.assertEqual(spy_refresh.call_count, 1)

                    # Cancel detached process group
                    cancel_res = server.handle_tool_call(
                        "free_agent_status", {"job_id": job_id, "action": "cancel"}
                    )
                    self.assertFalse(cancel_res["isError"])
                    self.assertIn("status=cancelled", cancel_res["content"][0]["text"])
                    saved = server._read_agent_job(job_id)
                    assert saved is not None
                    self.assertEqual(saved["status"], "cancelled")
                    rc = proc.wait(timeout=3)
                    self.assertNotEqual(rc, 0)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=3)

    def test_cli_read_git_diff_non_git_stderr_and_invalid_utf8(self):
        cli = _load_cli_module()

        # Non-git cwd should return "" and write explicit git error hint to stderr
        with tempfile.TemporaryDirectory() as tmp:
            err_buf = io.StringIO()
            with mock.patch.object(sys, "stderr", err_buf):
                out = cli.read_git_diff(cwd=tmp)
            self.assertEqual(out, "")
            self.assertIn("git diff error:", err_buf.getvalue())

        # Invalid UTF-8 bytes in git diff output must not raise UnicodeDecodeError
        with tempfile.TemporaryDirectory() as tmp:
            clean_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
            subprocess.run(["git", "init", "-q", tmp], env=clean_env, check=True)
            subprocess.run(["git", "-C", tmp, "config", "user.email", "t@example.com"], env=clean_env, check=True)
            subprocess.run(["git", "-C", tmp, "config", "user.name", "Test"], env=clean_env, check=True)
            subprocess.run(["git", "-C", tmp, "config", "core.hooksPath", "/dev/null"], env=clean_env, check=True)
            f = Path(tmp) / "data.txt"
            f.write_bytes(b"line1\n")
            subprocess.run(["git", "-C", tmp, "add", "data.txt"], env=clean_env, check=True)
            subprocess.run(["git", "-C", tmp, "commit", "-q", "-m", "init"], env=clean_env, check=True)
            f.write_bytes(b"line1\n\xff\xfe\xfd bad-utf8\n")

            out = cli.read_git_diff(cwd=tmp)
            self.assertIn("bad-utf8", out)

    def test_call_openai_http_reserves_fallback_headroom(self):
        cfg = server.load_config()
        cfg.update(
            {
                "DEEPSEEK_SMART_ROUTING": "0",
                "DEEPSEEK_TIMEOUT": "120",
                "DEEPSEEK_TOTAL_TIMEOUT": "140",
                "DEEPSEEK_MIN_REMAINING_TIMEOUT": "20",
            }
        )
        primaries = [
            ("https://p1.example/v1", "k1", "m1", "p1/m1"),
            ("https://p2.example/v1", "k2", "m2", "p2/m2"),
        ]
        captured_timeouts: list[int] = []

        def fake_post(base, api_key, model, messages, max_tokens, timeout_s, *args, **kwargs):
            captured_timeouts.append(timeout_s)
            return "ok"

        with (
            tempfile.TemporaryDirectory() as td,
            mock.patch.object(server.smart_router, "STATE_DIR", Path(td)),
            mock.patch.object(server, "_resolve_http_pools", return_value=(primaries, [])),
            mock.patch.object(server, "_call_openai_once", side_effect=fake_post),
        ):
            reply, label = server.call_openai_http(
                [{"role": "user", "content": "hi"}], 256, cfg
            )
        self.assertEqual(reply, "ok")
        self.assertEqual(label, "p1/m1")
        self.assertEqual(len(captured_timeouts), 1)
        # total_timeout=140, min_remaining=20 -> clamped to <= 118 (140 - 20 - 2)
        self.assertLessEqual(captured_timeouts[0], 118)

    def test_handle_tool_call_validates_required_args(self):
        cases = [
            ("free_ask", {}, "prompt"),
            ("free_write_draft", {"output_path": "/tmp/x"}, "instruction"),
            ("free_agent_task", {"workspace_dir": "/tmp"}, "task"),
            ("free_agent_status", {}, "job_id"),
        ]
        for tool_name, args, missing_key in cases:
            res = server.handle_tool_call(tool_name, args)
            self.assertTrue(res["isError"], f"expected isError for {tool_name}")
            text = res["content"][0]["text"]
            self.assertIn("missing required argument", text)
            self.assertIn(missing_key, text)


if __name__ == "__main__":
    unittest.main()
