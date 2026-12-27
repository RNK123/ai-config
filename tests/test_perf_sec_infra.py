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


class Phase2InfraRegressionTests(unittest.TestCase):
    def test_export_sync_lc_all_non_rebaseable_and_preflight_order(self) -> None:
        es = _load_module("export_sync_p2", REPO_ROOT / "scripts/export-sync.py")
        seen_env: dict[str, str] = {}

        def fake_run(cmd, **kwargs):
            seen_env.update(kwargs.get("env") or {})
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with mock.patch.object(es.subprocess, "run", side_effect=fake_run):
            es.git("status", "--porcelain", check=False)
        self.assertEqual(seen_env.get("LC_ALL"), "C")

        for msg in (
            "fatal: Could not resolve host: github.com",
            "fatal: unable to access 'https://example.com/': Failed to connect",
            "fatal: SSL certificate problem: unable to get local issuer certificate",
            "fatal: Authentication failed for 'https://example.com/'",
            "Permission denied (publickey).",
        ):
            self.assertTrue(
                es._is_non_rebaseable_push_failure(subprocess.CompletedProcess(["git"], 128, "", msg)),
                f"expected non-rebaseable for: {msg}",
            )
        self.assertFalse(
            es._is_non_rebaseable_push_failure(
                subprocess.CompletedProcess(["git"], 1, "", "! [rejected] main -> main (non-fast-forward)")
            )
        )

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            (repo / ".git").mkdir(parents=True)
            with mock.patch.object(es, "REPO_DIR", repo):
                with mock.patch.object(
                    es,
                    "git",
                    return_value=subprocess.CompletedProcess(["git"], 128, "", "fatal: not a git repository"),
                ):
                    reason, is_error = es._git_preflight_status()
                    self.assertTrue(is_error)
                    self.assertIn("git status failed", reason or "")

                with mock.patch.object(
                    es,
                    "git",
                    return_value=subprocess.CompletedProcess(["git"], 0, " M foo.py\n", ""),
                ):
                    reason, is_error = es._git_preflight_status()
                    self.assertFalse(is_error)
                    self.assertIn("uncommitted changes", reason or "")

            # Verify --skip-if-dirty runs preflight BEFORE collect_live_secrets and returns 4 on hard error.
            called = {"secrets": 0}
            with (
                mock.patch.object(es, "REPO_DIR", repo),
                mock.patch.object(es, "lock_file_path", return_value=Path(td) / "sync.lock"),
                mock.patch.object(es, "_git_preflight_status", return_value=("git status failed (broken)", True)),
                mock.patch.object(
                    es,
                    "collect_live_secrets",
                    side_effect=lambda: called.__setitem__("secrets", called["secrets"] + 1) or {},
                ),
                mock.patch.object(sys, "argv", ["export-sync.py", "--skip-if-dirty"]),
                mock.patch("sys.stderr", io.StringIO()),
            ):
                rc = es.main()
            self.assertEqual(rc, 4)
            self.assertEqual(called["secrets"], 0)

    def test_apply_config_env_chain_preserved_regardless_of_mtime(self) -> None:
        ac = _load_module("apply_config_p2", REPO_ROOT / "scripts/apply-config.py")
        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "home"
            repo = Path(td) / "repo"
            env_dst = home / ".gemini/config/free-router.env"
            tmpl = repo / "free-router/free-router.env.template"
            env_dst.parent.mkdir(parents=True)
            tmpl.parent.mkdir(parents=True)
            chain_key = next(iter(ac._DYNAMIC_ENV_CHAIN_KEYS))
            env_dst.write_text(f"{chain_key}=live/model-a,live/model-b\nSECRET_KEY=real-secret\n", encoding="utf-8")
            tmpl.write_text(f"{chain_key}=template/default\nSECRET_KEY=YOUR_API_KEY\nNEW_KEY=default_val\n", encoding="utf-8")
            # Force template mtime newer than live file.
            os.utime(env_dst, (1000, 1000))
            os.utime(tmpl, (2000, 2000))
            tr = ac.Tracker(dry_run=False, no_backup=True)
            with mock.patch.object(ac, "HOME", home), mock.patch.object(ac, "REPO_DIR", repo):
                ac.apply_free_router(tr, force_templates=False, discovered_keys={})
            result = env_dst.read_text(encoding="utf-8")
            self.assertIn(f"{chain_key}=live/model-a,live/model-b", result)
            self.assertIn("SECRET_KEY=real-secret", result)
            self.assertIn("NEW_KEY=default_val", result)

    def test_apply_systemd_skips_enable_on_template_unit_and_runs_daemon_reload(self) -> None:
        ac = _load_module("apply_config_sd", REPO_ROOT / "scripts/apply-config.py")
        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "home"
            repo = Path(td) / "repo"
            (repo / "systemd").mkdir(parents=True)
            (repo / "systemd/ai-config-notify-failure@.service").write_text("[Unit]\nDescription=notify %i\n", encoding="utf-8")
            calls: list[list[str]] = []
            tr = ac.Tracker(dry_run=False, no_backup=True)
            with (
                mock.patch.object(ac, "HOME", home),
                mock.patch.object(ac, "REPO_DIR", repo),
                mock.patch.object(ac.subprocess, "run", side_effect=lambda cmd, **kw: calls.append(list(cmd))),
            ):
                ac.apply_systemd(tr, enable=True)
            self.assertTrue((home / ".config/systemd/user/ai-config-notify-failure@.service").is_file())
            self.assertIn(["systemctl", "--user", "daemon-reload"], calls)
            for cmd in calls:
                self.assertNotIn("enable", cmd)

    def test_update_devtools_https_max_bytes_retry_and_mold_idempotent_rollback(self) -> None:
        import urllib.error

        ud = _load_module("update_devtools_p2", REPO_ROOT / "scripts/update-devtools.py")
        for bad in ("http://example.com/a", "file:///etc/passwd", ""):
            with self.assertRaises(RuntimeError):
                ud._require_https_url(bad, "test")
        self.assertEqual(ud._require_https_url("https://example.com/a", "test"), "https://example.com/a")

        class _BigResp:
            def __init__(self, chunks):
                self._chunks = list(chunks)

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, _n):
                return self._chunks.pop(0) if self._chunks else b""

        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "out.bin"
            with mock.patch.object(ud, "_urlopen_with_retry", return_value=_BigResp([b"x" * 10, b"y" * 10])):
                with self.assertRaises(RuntimeError):
                    ud._download_file("https://example.com/big.bin", dest, max_bytes=12)
            self.assertFalse(dest.exists())

            attempts = {"n": 0}
            slept: list[float] = []

            def fake_urlopen(_req, timeout=25):
                attempts["n"] += 1
                if attempts["n"] == 1:
                    raise urllib.error.HTTPError(
                        "https://api.github.com/repos/x/y",
                        429,
                        "Too Many Requests",
                        {"Retry-After": "999"},
                        None,
                    )
                return _BigResp([b"{}"])

            with (
                mock.patch.object(ud.urllib.request, "urlopen", side_effect=fake_urlopen),
                mock.patch.object(ud.time, "sleep", side_effect=lambda s: slept.append(s)),
            ):
                self.assertEqual(ud._http_json("https://api.github.com/repos/x/y"), {})
            self.assertEqual(attempts["n"], 2)
            self.assertEqual(slept, [ud._MAX_RATE_LIMIT_WAIT_S])

            # Symmetric mold rollback stays idempotent on repeated calls.
            home = Path(td) / "home"
            opt_mold = home / ".local/opt/mold"
            opt_prev = home / ".local/opt/mold.prev"
            (opt_mold / "bin").mkdir(parents=True)
            (opt_prev / "bin").mkdir(parents=True)
            (opt_mold / "bin/mold").write_text("v2", encoding="utf-8")
            (opt_mold / "bin/ld.mold").write_text("v2", encoding="utf-8")
            (opt_prev / "bin/mold").write_text("v1", encoding="utf-8")
            (opt_prev / "bin/ld.mold").write_text("v1", encoding="utf-8")
            (home / ".local/bin").mkdir(parents=True)
            with (
                mock.patch.object(ud, "HOME", home),
                mock.patch.object(ud, "save_state"),
                mock.patch.object(ud, "write_adaptations_md"),
            ):
                ud.rollback_tool("mold", state={"tools": {"mold": {}}})
                self.assertEqual((opt_mold / "bin/mold").read_text(encoding="utf-8"), "v1")
                self.assertTrue(opt_prev.is_dir())
                ud.rollback_tool("mold", state={"tools": {"mold": {}}})
                self.assertEqual((opt_mold / "bin/mold").read_text(encoding="utf-8"), "v2")

    def test_verify_stack_template_parity_and_failed_service_detection(self) -> None:
        vs = _load_module("verify_stack_p2", REPO_ROOT / "scripts/verify-stack.py")
        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "home"
            repo = Path(td) / "repo"
            (repo / "free-router").mkdir(parents=True)
            (repo / "free-router/free-router.env.template").write_text("KEY_A=1\nKEY_B=2\n", encoding="utf-8")
            (home / ".gemini/config").mkdir(parents=True)
            (home / ".gemini/config/free-router.env").write_text("KEY_A=super-secret-value\n", encoding="utf-8")
            with mock.patch.object(vs, "HOME", home), mock.patch.object(vs, "REPO_DIR", repo):
                res = vs.check_parity()
            self.assertEqual(res.status, "FAIL")
            joined = " ".join(res.errors)
            self.assertIn("KEY_B", joined)
            self.assertNotIn("super-secret-value", joined)

            timer_dir = home / ".config/systemd/user"
            timer_dir.mkdir(parents=True)
            (timer_dir / "ai-config-sync.timer").write_text("[Timer]\n", encoding="utf-8")

            def fake_run(cmd, **kwargs):
                self.assertEqual((kwargs.get("env") or {}).get("LC_ALL"), "C")
                if "is-system-running" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, "running\n", "")
                if "is-enabled" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, "enabled\n", "")
                if "show" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, "ActiveState=failed\nResult=exit-code\n", "")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            with (
                mock.patch.object(vs, "HOME", home),
                mock.patch.object(vs.shutil, "which", return_value="/usr/bin/systemctl"),
                mock.patch.object(vs.subprocess, "run", side_effect=fake_run),
            ):
                sec = vs.check_security_and_timers()
            self.assertEqual(sec.status, "FAIL")
            self.assertIn("ai-config-sync.service", " ".join(sec.errors))

    def test_verify_stack_parity_cordis_and_mcp_config(self) -> None:
        vs = _load_module("verify_stack_p2_cordis_mcp", REPO_ROOT / "scripts/verify-stack.py")
        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "home"
            repo = Path(td) / "repo"
            (repo / "dsh").mkdir(parents=True)
            (repo / "dsh/cordis.patch.yml.template").write_text("models: {}\n", encoding="utf-8")
            (repo / "antigravity").mkdir(parents=True)
            (repo / "antigravity/mcp_config.free-router.json").write_text(
                json.dumps({"mcpServers": {"free-router": {"command": "free-router"}}}),
                encoding="utf-8",
            )
            cordis_live = home / ".dsh/profiles/desktop/cordis.patch.yml"
            cordis_live.parent.mkdir(parents=True)
            cordis_live.write_text("   \n", encoding="utf-8")
            mcp_live = home / ".gemini/config/mcp_config.json"
            mcp_live.parent.mkdir(parents=True)
            mcp_live.write_text(json.dumps({"mcpServers": {}}), encoding="utf-8")
            with mock.patch.object(vs, "HOME", home), mock.patch.object(vs, "REPO_DIR", repo):
                res = vs.check_parity()
            self.assertEqual(res.status, "FAIL")
            joined = " ".join(res.errors)
            self.assertIn(f"empty live config: {cordis_live}", joined)
            self.assertIn("template key drift: mcp_config.json missing server(s): free-router", joined)

    def test_hooks_systemd_and_wrappers_phase2(self) -> None:
        self.assertTrue((REPO_ROOT / "systemd/ai-config-notify-failure@.service").is_file())
        sync_unit = (REPO_ROOT / "systemd/ai-config-sync.service").read_text(encoding="utf-8")
        upd_unit = (REPO_ROOT / "systemd/ai-config-devtools-update.service").read_text(encoding="utf-8")
        self.assertIn("OnFailure=ai-config-notify-failure@%n.service", sync_unit)
        self.assertIn("MemoryMax=768M", sync_unit)
        self.assertIn("OnFailure=ai-config-notify-failure@%n.service", upd_unit)
        self.assertIn("MemoryMax=512M", upd_unit)
        export_src = (REPO_ROOT / "scripts/export-sync.py").read_text(encoding="utf-8")
        self.assertIn('"ai-config-notify-failure@.service"', export_src)

    def test_verify_stack_parity_real_cordis_and_mcp_paths(self) -> None:
        vs = _load_module("verify_stack_real_paths", REPO_ROOT / "scripts/verify-stack.py")
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp)
            cordis_live = fake_home / ".dsh/profiles/desktop/cordis.patch.yml"
            cordis_live.parent.mkdir(parents=True, exist_ok=True)
            cordis_live.write_text("   \n", encoding="utf-8")
            mcp_live = fake_home / ".gemini/config/mcp_config.json"
            mcp_live.parent.mkdir(parents=True, exist_ok=True)
            mcp_live.write_text(json.dumps({"mcpServers": {}}), encoding="utf-8")
            with mock.patch.object(vs, "HOME", fake_home):
                res = vs.check_parity()
            self.assertEqual(res.status, "FAIL")
            joined = res.final_detail
            self.assertIn("cordis.patch.yml", joined)
            self.assertIn("mcp_config.json", joined)

        import re
        export_src = (REPO_ROOT / "scripts/export-sync.py").read_text(encoding="utf-8")
        systemd_tuples = re.findall(r"for unit_name in \(([^)]*)\):", export_src, re.S)
        ai_cfg_tuple = next((t for t in systemd_tuples if '"ai-config-sync.service"' in t), "")
        self.assertIn('"ai-config-notify-failure@.service"', ai_cfg_tuple)

        pre_push = (REPO_ROOT / "git-hooks/pre-push").read_text(encoding="utf-8")
        self.assertNotIn('export-sync.py" --scan-only', pre_push)
        self.assertIn('candidate="$dir/hooks/$hook_name"', pre_push)

        cg_sync = (REPO_ROOT / "git-hooks/codegraph-auto-sync.sh").read_text(encoding="utf-8")
        self.assertIn("5242880", cg_sync)
        self.assertIn("daemon.log", cg_sync)

        for name in ("bg-build", "bench-run"):
            res = subprocess.run(
                [str(REPO_ROOT / "bin" / name), "--", "echo", "ok"],
                env={**os.environ, "BG_BUILD_NO_LOCK": "1", "BENCH_RUN_NO_LOCK": "1"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(res.stdout.strip(), "ok")
            text = (REPO_ROOT / "bin" / name).read_text(encoding="utf-8")
            self.assertIn('-n "$RUNTIME_DIR"', text)
            self.assertIn('/tmp/agy-perf-$(id -u).lock', text)


if __name__ == "__main__":
    unittest.main()
