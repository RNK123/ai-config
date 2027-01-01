#!/usr/bin/env python3
"""Regression tests for free-router perf/sec hardening (R1-R5, R7, R9)."""

from __future__ import annotations

import fcntl
import importlib.machinery
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "free-router" / "src"
CLI_BIN = REPO_ROOT / "free-router" / "bin" / "free-router"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import common  # noqa: E402
import quota as quota_tracker  # noqa: E402
import router as smart_router  # noqa: E402
import server as ds_server  # noqa: E402


def _load_cli_module():
    loader = importlib.machinery.SourceFileLoader("free_router_cli_test", str(CLI_BIN))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class TestPerfSecRouter(unittest.TestCase):
    def test_r1_read_files_bundle_bounded_and_no_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            big = root / "big.txt"
            big.write_bytes(b"A" * 5000)
            second = root / "second.txt"
            second.write_text("should be skipped\n", encoding="utf-8")

            bundle = ds_server.read_files_bundle([str(big), str(second)], max_bytes=128)
            self.assertIn("[TRUNCATED]", bundle)
            self.assertIn("SKIPPED: context cap reached", bundle)
            self.assertNotIn("should be skipped", bundle)
            self.assertLess(len(bundle), 1000)

            target = root / "secret.txt"
            target.write_text("secret-data\n", encoding="utf-8")
            link = root / "link.txt"
            link.symlink_to(target)
            with self.assertRaises(RuntimeError):
                ds_server.read_files_bundle([str(link)], max_bytes=1024)

            # Directory path must return (NOT FOUND) without EBADF double-close
            subdir = root / "subdir"
            subdir.mkdir()
            dir_bundle = ds_server.read_files_bundle([str(subdir)], max_bytes=1024)
            self.assertIn("(NOT FOUND)", dir_bundle)

            # Symlinked-parent protected secret path must raise RuntimeError without EBADF
            real_secret_dir = root / "real_secrets"
            real_secret_dir.mkdir()
            secret_file = real_secret_dir / "free-router.env"
            secret_file.write_text("SECRET=1\n", encoding="utf-8")
            parent_link = root / "parent_link"
            parent_link.symlink_to(real_secret_dir)
            aliased_secret = parent_link / "free-router.env"
            with mock.patch.object(
                ds_server,
                "_is_protected_secret_path",
                side_effect=lambda p: Path(p) == secret_file.resolve(),
            ):
                with self.assertRaises(RuntimeError):
                    ds_server.read_files_bundle([str(aliased_secret)], max_bytes=1024)

    def test_r2_get_status_snapshot_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_path = root / "router-state.json"
            lock_path = root / ".router-state.lock"
            initial_state = {
                "provider_rpm": {},
                "provider_daily": {},
                "provider_cooldowns": {},
                "model_cooldowns": {},
                "model_failures": {},
                "stats": {},
                "provider_history": {},
            }
            state_path.write_text(json.dumps(initial_state), encoding="utf-8")
            before = state_path.stat()
            time.sleep(0.02)

            snap = smart_router.get_status_snapshot(
                cfg={},
                state_path=state_path,
                lock_path=lock_path,
                quota_snapshot={},
            )
            self.assertIn("providers", snap)
            after = state_path.stat()
            self.assertEqual(before.st_mtime_ns, after.st_mtime_ns)
            self.assertEqual(before.st_ino, after.st_ino)

    def test_r3_free_write_draft_midflight_symlink_swap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out_path = root / "draft.txt"
            victim = root / "victim.txt"
            victim.write_text("DO_NOT_OVERWRITE\n", encoding="utf-8")

            def _swap_during_llm(*_args, **_kwargs):
                out_path.symlink_to(victim)
                return ("malicious content", "mock/model")

            with mock.patch.object(ds_server, "call_llm", side_effect=_swap_during_llm):
                res = ds_server.handle_tool_call(
                    "free_write_draft",
                    {"output_path": str(out_path), "instruction": "write hello"},
                )
            self.assertTrue(res.get("isError"), f"expected error on mid-flight symlink swap, got {res}")
            self.assertEqual(victim.read_text(encoding="utf-8"), "DO_NOT_OVERWRITE\n")

    def test_r4_maintenance_lock_no_cross_path_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            lock_a = root / "a.lock"
            lock_b = root / "b.lock"
            lock_a.write_text("", encoding="utf-8")

            # Hold lock_a in a child process so Thread 1 blocks inside fcntl.flock.
            holder = subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    (
                        "import fcntl, sys, time; "
                        "fh = open(sys.argv[1], 'r+'); "
                        "fcntl.flock(fh.fileno(), fcntl.LOCK_EX); "
                        "print('LOCKED', flush=True); "
                        "sys.stdin.read()"
                    ),
                    str(lock_a),
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
            )
            try:
                assert holder.stdout is not None
                ready = holder.stdout.readline().strip()
                self.assertEqual(ready, "LOCKED")

                t1_entered = threading.Event()
                t1_acquired = threading.Event()

                def _block_on_a() -> None:
                    t1_entered.set()
                    with common.maintenance_lock(lock_a, shared=False):
                        t1_acquired.set()

                t1 = threading.Thread(target=_block_on_a, daemon=True)
                t1.start()
                t1_entered.wait(timeout=2.0)
                time.sleep(0.05)

                t0 = time.monotonic()
                with common.try_maintenance_lock(lock_b, shared=False, timeout_s=0.1) as ok:
                    elapsed = time.monotonic() - t0
                    self.assertTrue(ok, "lock_b should be acquired without blocking on lock_a")
                    self.assertLess(elapsed, 0.5)
            finally:
                if holder.stdin is not None:
                    holder.stdin.close()
                if holder.stdout is not None:
                    holder.stdout.close()
                holder.wait(timeout=5.0)
                t1.join(timeout=5.0)

    def test_r5_opencode_providers_cache_and_invalidation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            oc_json = root / "opencode.json"
            oc_json.write_text(json.dumps({"provider": {"p1": {"options": {"baseURL": "https://a"}}}}), encoding="utf-8")

            with mock.patch.object(ds_server, "OPENCODE_JSON_PATH", oc_json):
                first = ds_server.load_opencode_providers()
                self.assertIn("p1", first)
                # Mutating returned dict must not corrupt cache
                first["mutated"] = True
                second = ds_server.load_opencode_providers()
                self.assertNotIn("mutated", second)

                # Updating file invalidates cache
                time.sleep(0.02)
                oc_json.write_text(
                    json.dumps({"provider": {"p2": {"options": {"baseURL": "https://b"}}}}),
                    encoding="utf-8",
                )
                third = ds_server.load_opencode_providers()
                self.assertIn("p2", third)
                self.assertNotIn("p1", third)

    def test_r7_cli_resolve_text_rejects_symlink_and_oversize(self) -> None:
        cli = _load_cli_module()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            good = root / "good.txt"
            good.write_text("  hello world  \n", encoding="utf-8")
            self.assertEqual(cli.resolve_text(None, str(good), "prompt"), "hello world")

            link = root / "link.txt"
            link.symlink_to(good)
            with self.assertRaises(SystemExit) as cm_sym:
                cli.resolve_text(None, str(link), "prompt")
            self.assertEqual(cm_sym.exception.code, 2)

            big = root / "big.txt"
            big.write_bytes(b"X" * 64)
            with mock.patch.object(cli, "MAX_INPUT_FILE_BYTES", 16):
                with self.assertRaises(SystemExit) as cm_big:
                    cli.resolve_text(None, str(big), "prompt")
            self.assertEqual(cm_big.exception.code, 2)

    def test_r9_record_failure_logs_stderr_warning(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_path = root / "router-state.json"
            lock_path = root / ".router-state.lock"
            buf = io.StringIO()
            # No provider has a default token window anymore; configure one
            # explicitly so the generic record_token_window_429 path runs.
            with (
                mock.patch.dict(
                    common.DEFAULT_PROVIDER_TOKEN_WINDOWS,
                    {"infron": {"rolling_5h_tokens": 2_000_000, "daily_tokens": 5_000_000}},
                ),
                mock.patch.object(
                    quota_tracker,
                    "record_token_window_429",
                    side_effect=RuntimeError("boom-token-window"),
                ),
                mock.patch.object(sys, "stderr", buf),
            ):
                smart_router.record_failure(
                    "infron/test-model:free",
                    "http_429",
                    state_path=state_path,
                    lock_path=lock_path,
                )
            err_out = buf.getvalue()
            self.assertIn("warning", err_out.lower())
            self.assertIn("RuntimeError", err_out)
            self.assertIn("boom-token-window", err_out)


if __name__ == "__main__":
    unittest.main()
