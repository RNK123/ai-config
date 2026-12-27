#!/usr/bin/env python3
"""Regression tests for Phase 2 infra perf & security hardening (I1-I12)."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_module(name: str, rel_path: str):
    path = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load module spec: {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


export_sync = _load_module("export_sync_perf_sec", "scripts/export-sync.py")
apply_config = _load_module("apply_config_perf_sec", "scripts/apply-config.py")
verify_stack = _load_module("verify_stack_perf_sec", "scripts/verify-stack.py")
update_devtools = _load_module("update_devtools_perf_sec", "scripts/update-devtools.py")


class _FakeResponse:
    def __init__(self, payload: bytes) -> None:
        self._buf = io.BytesIO(payload)

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class TestApplyConfigHardening(unittest.TestCase):
    def test_i1_malformed_mcp_config_records_error_and_preserves_file(self) -> None:
        cases = [
            ("{not valid json", "malformed JSON"),
            ('["list", "not", "dict"]', "expected JSON object"),
            ('{"mcpServers": ["bad"]}', "mcpServers"),
        ]
        for raw, expected_substr in cases:
            with self.subTest(expected=expected_substr), tempfile.TemporaryDirectory() as tmp:
                fake_home = Path(tmp) / "home"
                fake_repo = Path(tmp) / "repo"
                src_dir = fake_repo / "antigravity"
                dst_dir = fake_home / ".gemini" / "config"
                src_dir.mkdir(parents=True)
                dst_dir.mkdir(parents=True)
                (src_dir / "mcp_config.free-router.json").write_text(
                    json.dumps({"mcpServers": {"free-router": {"command": "node"}}}),
                    encoding="utf-8",
                )
                dst_mcp = dst_dir / "mcp_config.json"
                dst_mcp.write_text(raw, encoding="utf-8")

                tr = apply_config.Tracker(dry_run=False, no_backup=True)
                with mock.patch.object(apply_config, "HOME", fake_home), mock.patch.object(
                    apply_config, "REPO_DIR", fake_repo
                ):
                    apply_config.apply_antigravity(tr)

                self.assertTrue(tr.errors, f"expected error recorded for {raw!r}")
                self.assertTrue(
                    any(expected_substr in err for err in tr.errors),
                    f"expected {expected_substr!r} in {tr.errors}",
                )
                self.assertEqual(dst_mcp.read_text(encoding="utf-8"), raw)

    def test_i4_files_identical_size_short_circuit_and_chunks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a = root / "a.bin"
            b = root / "b.bin"
            a.write_bytes(b"short")
            b.write_bytes(b"much longer content")
            with mock.patch("builtins.open", side_effect=AssertionError("should not open")):
                self.assertFalse(apply_config.files_identical(a, b))

            chunk = b"x" * 65536
            a.write_bytes(chunk + b"abc123")
            b.write_bytes(chunk + b"abc123")
            self.assertTrue(apply_config.files_identical(a, b))

            b.write_bytes(chunk + b"abc124")
            self.assertFalse(apply_config.files_identical(a, b))

    def test_i4_apply_free_router_and_opencode_reuse_discovered_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_repo = Path(tmp) / "repo"
            fake_home.mkdir()
            (fake_repo / "free-router").mkdir(parents=True)
            (fake_repo / "opencode").mkdir(parents=True)

            tr = apply_config.Tracker(dry_run=True, no_backup=True)
            with mock.patch.object(apply_config, "HOME", fake_home), mock.patch.object(
                apply_config, "REPO_DIR", fake_repo
            ), mock.patch.object(
                apply_config,
                "discover_local_api_keys",
                side_effect=AssertionError("should reuse discovered_keys"),
            ):
                apply_config.apply_free_router(tr, discovered_keys={})
                apply_config.apply_opencode(tr, discovered_keys={})

    def test_i7_regular_non_symlink_and_tracker_write_reject_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target.txt"
            target.write_text("secret", encoding="utf-8")
            link = root / "link.txt"
            link.symlink_to(target)

            self.assertTrue(apply_config._is_regular_non_symlink(target))
            self.assertFalse(apply_config._is_regular_non_symlink(link))
            self.assertFalse(apply_config._is_regular_non_symlink(root))
            self.assertFalse(apply_config._is_regular_non_symlink(root / "missing.txt"))

            tr = apply_config.Tracker(dry_run=False, no_backup=True)
            tr.write(link, "overwrite")
            self.assertTrue(tr.errors)
            self.assertEqual(target.read_text(encoding="utf-8"), "secret")


class TestExportSyncHardening(unittest.TestCase):
    def test_i3_combined_regex_reports_multiple_distinct_labels(self) -> None:
        gl_tok = "glpat" + "-" + "abcdefghijklmnopqrstuvwx"
        aws_tok = "AKIA" + "IOSFODNN7EXAMPLE"
        sample = f"token1={gl_tok} token2={aws_tok}"
        findings = export_sync.scan_text("sample.txt", sample, set())
        self.assertTrue(any("GitLab token" in f for f in findings), findings)
        self.assertTrue(any("AWS access key" in f for f in findings), findings)

    def test_i3_live_secrets_with_compiled_re_reports_all_matches(self) -> None:
        secrets = {"ALPHA_SECRET_VALUE_123456", "BETA_SECRET_VALUE_7890123"}
        live_re = export_sync._compile_live_secrets_re(secrets)
        findings = export_sync.scan_text(
            "cfg.env",
            "A=ALPHA_SECRET_VALUE_123456\nB=BETA_SECRET_VALUE_7890123\n",
            secrets,
            _live_re=live_re,
        )
        matched = [f for f in findings if "LIVE LOCAL SECRET MATCHED" in f]
        self.assertEqual(len(matched), 2, findings)

    def test_i3_scan_repo_prunes_skip_dirs_and_batches_git_check_ignore(self) -> None:
        aws_tok = "AKIA" + "IOSFODNN7EXAMPLE"
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / ".git").mkdir()
            (repo / ".git" / "ignored_secret.txt").write_text(
                aws_tok, encoding="utf-8"
            )
            (repo / "__pycache__").mkdir()
            (repo / "__pycache__" / "junk.txt").write_text(
                aws_tok, encoding="utf-8"
            )
            (repo / "clean.txt").write_text("hello world\n", encoding="utf-8")
            (repo / "sym1").symlink_to(repo / "clean.txt")
            (repo / "sym2").symlink_to(repo / "clean.txt")

            calls: list[list[str]] = []

            def fake_run(cmd, **kwargs):
                calls.append(list(cmd))
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=b"sym1\0sym2\0", stderr=b""
                )

            with mock.patch.object(export_sync, "REPO_DIR", repo), mock.patch.object(
                export_sync.subprocess, "run", side_effect=fake_run
            ):
                findings = export_sync.scan_repo_for_leaks(set())

            self.assertEqual(findings, [])
            check_ignore_calls = [c for c in calls if "check-ignore" in c]
            self.assertEqual(len(check_ignore_calls), 1, check_ignore_calls)
            self.assertIn("--stdin", check_ignore_calls[0])
            self.assertIn("-z", check_ignore_calls[0])

    def test_i8_strip_url_credentials_redacts_userinfo_and_query_secrets(self) -> None:
        userinfo = "alice" + ":" + "s3cr3t" + "@"
        url = (
            f"https://{userinfo}example.com/api?"
            "format=json&key=k1&api_key=k2&apikey=k3&token=t1&access_token=t2"
            "&auth=a1&secret=s1&password=p1&passwd=p2&sig=g1&signature=g2&page=2#frag"
        )
        cleaned = export_sync.strip_url_credentials(url)
        self.assertNotIn(userinfo, cleaned)
        self.assertIn("https://example.com/api?", cleaned)
        self.assertIn("format=json", cleaned)
        self.assertIn("page=2", cleaned)
        self.assertTrue(cleaned.endswith("#frag"))
        for param in (
            "key",
            "api_key",
            "apikey",
            "token",
            "access_token",
            "auth",
            "secret",
            "password",
            "passwd",
            "sig",
            "signature",
        ):
            self.assertIn(f"{param}=REDACTED", cleaned)


class TestVerifyStackHardening(unittest.TestCase):
    def test_i5_check_unit_tests_preserves_error_order(self) -> None:
        def fake_run(cmd, **kwargs):
            if "unittest" in cmd:
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="py fail")
            return subprocess.CompletedProcess(cmd, 2, stdout="", stderr="node fail")

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            tests_dir = repo / "tests"
            tests_dir.mkdir()
            (tests_dir / "test_dummy.mjs").write_text("// dummy\n", encoding="utf-8")
            with mock.patch.object(verify_stack, "REPO_DIR", repo), mock.patch.object(
                verify_stack, "_run", side_effect=fake_run
            ):
                res = verify_stack.check_unit_tests(skip=False)

        self.assertEqual(res.status, "FAIL")
        self.assertEqual(len(res.errors), 2)
        self.assertIn("python unittest rc=1", res.errors[0])
        self.assertIn("node --test rc=2", res.errors[1])


class TestUpdateDevtoolsHardening(unittest.TestCase):
    def test_i2_http_json_and_text_enforce_max_bytes(self) -> None:
        oversized = b"{" + b"a" * 120 + b"}"
        with mock.patch.object(
            update_devtools.urllib.request,
            "urlopen",
            return_value=_FakeResponse(oversized),
        ):
            with self.assertRaises(RuntimeError):
                update_devtools._http_json("https://example.com/data.json", max_bytes=100)

        with mock.patch.object(
            update_devtools.urllib.request,
            "urlopen",
            return_value=_FakeResponse(b"x" * 110),
        ):
            with self.assertRaises(RuntimeError):
                update_devtools._http_text("https://example.com/notes.txt", max_bytes=100)

        with mock.patch.object(
            update_devtools.urllib.request,
            "urlopen",
            return_value=_FakeResponse(b'{"ok": true}'),
        ):
            self.assertEqual(
                update_devtools._http_json("https://example.com/ok.json", max_bytes=100),
                {"ok": True},
            )

        with mock.patch.object(
            update_devtools.urllib.request,
            "urlopen",
            return_value=_FakeResponse(b"hello"),
        ):
            self.assertEqual(
                update_devtools._http_text("https://example.com/ok.txt", max_bytes=100),
                "hello",
            )

    def test_i6_update_tool_skips_capture_cli_flags_and_uses_prefetched_latest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = Path(tmp) / "dummy-tool"
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_bin.chmod(stat.S_IRWXU)

            latest = {
                "version": "1.0.0",
                "sha256": "abc123",
                "url": "https://example.com/dummy-1.0.0.tar.gz",
                "release_notes": "",
            }
            spec = {"kind": "tar"}

            # up_to_date path
            state_up_to_date = {
                "tools": {
                    "dummy-tool": {
                        "version": "1.0.0",
                        "sha256": "abc123",
                        "url": latest["url"],
                        "flags": ["--help"],
                    }
                }
            }
            with mock.patch.object(
                update_devtools, "target_binary_path", return_value=fake_bin
            ), mock.patch.object(
                update_devtools,
                "fetch_latest",
                side_effect=AssertionError("should use prefetched_latest"),
            ), mock.patch.object(
                update_devtools,
                "capture_cli_flags",
                side_effect=AssertionError("should skip capture_cli_flags"),
            ):
                res = update_devtools.update_tool(
                    "dummy-tool",
                    spec,
                    state_up_to_date,
                    {"dummy-tool": {"url": latest["url"], "sha256": "abc123"}},
                    prefetched_latest=latest,
                )
            self.assertEqual(res["status"], "up_to_date")


class TestShellAndSystemdHardening(unittest.TestCase):
    def test_i9_codegraph_auto_sync_skips_rev_parse_when_env_provided(self) -> None:
        hook = REPO_ROOT / "git-hooks" / "codegraph-auto-sync.sh"
        res = subprocess.run(["bash", "-n", str(hook)], capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            (repo / ".codegraph").mkdir(parents=True)
            (repo / ".git").mkdir()
            stub_bin = root / "bin"
            stub_bin.mkdir()
            git_log = root / "git.log"
            git_stub = stub_bin / "git"
            git_stub.write_text(
                f"#!/usr/bin/env bash\necho \"$*\" >> {git_log}\nexit 0\n",
                encoding="utf-8",
            )
            git_stub.chmod(0o755)
            cg_stub = stub_bin / "codegraph"
            cg_stub.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            cg_stub.chmod(0o755)

            env = {
                **os.environ,
                "PATH": f"{stub_bin}:/usr/bin:/bin",
                "HOME": str(root / "empty_home"),
                "CODEGRAPH_SYNC_REPO_ROOT": str(repo),
                "CODEGRAPH_SYNC_GIT_DIR": str(repo / ".git"),
            }
            run_res = subprocess.run(["bash", str(hook)], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(run_res.returncode, 0, run_res.stderr)
            self.assertFalse(git_log.exists(), "git rev-parse should not have been called")

    def test_i10_systemd_units_hardened(self) -> None:
        for unit_name in ("ai-config-sync.service", "ai-config-devtools-update.service"):
            text = (REPO_ROOT / "systemd" / unit_name).read_text(encoding="utf-8")
            for directive in ("NoNewPrivileges=true", "PrivateTmp=true", "UMask=0077"):
                self.assertIn(directive, text, f"{unit_name} missing {directive}")

    def test_i11_i12_wrappers_syntax_atomic_holder_and_safe_fallback_lock_dir(self) -> None:
        for name in ("bg-build", "bench-run"):
            path = REPO_ROOT / "bin" / name
            res = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, res.stderr)
            text = path.read_text(encoding="utf-8")
            self.assertIn('.tmp.$$', text, f"{name} missing atomic temp holder file")
            self.assertIn('mv -f "$_holder_tmp" "$_holder_file"', text, f"{name} missing atomic mv")
            self.assertIn("mkdir -m 0700", text, f"{name} missing 0700 fallback lock dir")


if __name__ == "__main__":
    unittest.main()
