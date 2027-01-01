import importlib.util
import io
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"


def _load_module(name):
    path = SCRIPTS_DIR / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


export_sync = _load_module("export-sync")
apply_config = _load_module("apply-config")


def _fake_git_result(returncode=0, stdout=""):
    obj = mock.Mock()
    obj.returncode = returncode
    obj.stdout = stdout
    obj.stderr = ""
    return obj


class ExportSyncTests(unittest.TestCase):
    def test_pycache_and_pyc_ignored_in_dry_run_and_apply(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            pycache = repo / "free-router/src/__pycache__"
            pycache.mkdir(parents=True)
            (pycache / "mod.cpython-314.pyc").write_bytes(b"\x00pyc\x00")
            (repo / "free-router/src").mkdir(parents=True, exist_ok=True)
            (repo / "free-router/src/old.py").write_text("stale\n")
            plan = {}
            with mock.patch.object(export_sync, "REPO_DIR", repo):
                changes = export_sync.compute_dry_run_changes(plan)
                self.assertIn("D  free-router/src/old.py", changes)
                self.assertNotIn("D  free-router/src/__pycache__/mod.cpython-314.pyc", changes)
                export_sync.apply_export_plan(plan)
            self.assertFalse((repo / "free-router/src/old.py").exists())
            self.assertTrue((pycache / "mod.cpython-314.pyc").exists())

    def test_pre_write_leak_blocks_disk_writes(self):
        token = "glpat" + "-" + "A" * 24
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            existing = repo / "x.txt"
            existing.write_text("original\n")
            lock = repo / "sync.lock"

            # (a) planned content contains a fake secret -> no disk write
            plan = {"x.txt": (f"value = {token}\n", False)}
            with mock.patch.object(sys, "argv", ["export-sync.py"]), \
                    mock.patch.object(export_sync, "REPO_DIR", repo), \
                    mock.patch.object(export_sync, "lock_file_path", return_value=lock), \
                    mock.patch.object(export_sync, "collect_live_secrets", return_value=set()), \
                    mock.patch.object(
                        export_sync, "build_export_plan", return_value=plan
                    ):
                rc = export_sync.main()
            self.assertEqual(rc, 2)
            self.assertEqual(existing.read_text(), "original\n")

            # (b) existing repo file contains a fake secret -> planned update not written
            existing.write_text(f"LEAK = {token}\n")
            safe_plan = {"x.txt": ("safe updated content\n", False)}
            with mock.patch.object(sys, "argv", ["export-sync.py"]), \
                    mock.patch.object(export_sync, "REPO_DIR", repo), \
                    mock.patch.object(export_sync, "lock_file_path", return_value=lock), \
                    mock.patch.object(export_sync, "collect_live_secrets", return_value=set()), \
                    mock.patch.object(
                        export_sync, "build_export_plan", return_value=safe_plan
                    ):
                rc = export_sync.main()
            self.assertEqual(rc, 2)
            self.assertEqual(existing.read_text(), f"LEAK = {token}\n")

    def test_export_sync_self_allowlist_narrowed(self):
        # (a) HOME_STR is never exempted
        findings = export_sync.scan_text(
            "scripts/export-sync.py", f"x = {export_sync.HOME_STR!r}", set()
        )
        self.assertTrue(any("personal path" in f for f in findings))

        # (b) a real GitLab token outside the HARD_SECRET_REGEXES block is flagged
        token = "glpat" + "-" + "A" * 24
        findings = export_sync.scan_text(
            "scripts/export-sync.py", f'LEAK = "{token}"', set()
        )
        self.assertTrue(any("GitLab token" in f for f in findings))

        # (c) the actual script text produces no findings
        real_text = (SCRIPTS_DIR / "export-sync.py").read_text(encoding="utf-8")
        self.assertEqual(export_sync.scan_text("scripts/export-sync.py", real_text, set()), [])

    def test_new_secret_regexes(self):
        cases = {
            "GitLab token": "glpat" + "-" + "A" * 24,
            "npm token": "npm" + "_" + "B" * 24,
            "PyPI token": "pypi" + "-" + "C" * 24,
            "Slack xoxe token": "xoxe" + "-" + "D" * 20,
            "Basic-auth URL": "https://" + "alice" + ":" + "secretpass" + "@example.com/repo",
        }
        for label, value in cases.items():
            findings = export_sync.scan_text("payload.txt", f"v = {value}", set())
            self.assertTrue(
                any(label in f for f in findings),
                msg=f"{label} was not flagged for {value[:12]}...",
            )

    def test_scan_skip_dirs_uses_relative_path(self):
        token = "glpat" + "-" + "A" * 24
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "node_modules" / "repo"
            (repo / "node_modules").mkdir(parents=True)
            leak = repo / "leak.txt"
            leak.write_text(f"k = {token}\n")
            inner = repo / "node_modules" / "x.txt"
            inner.write_text(f"k = {token}\n")
            with mock.patch.object(export_sync, "REPO_DIR", repo):
                findings = export_sync.scan_repo_for_leaks(set())
            joined = "\n".join(findings)
            self.assertIn("leak.txt", joined)
            self.assertIn("GitLab token", joined)
            self.assertNotIn("node_modules", joined)

    def test_scan_flags_unignored_symlink_and_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            target = repo / "real.txt"
            target.write_text("ok\n")
            (repo / "link.txt").symlink_to(target)
            (repo / "blob.bin").write_bytes(b"\xff\xfe\x00\x01")
            with mock.patch.object(export_sync, "REPO_DIR", repo):
                findings = export_sync.scan_repo_for_leaks(set())
            joined = "\n".join(findings)
            self.assertIn("link.txt: unexpected symlink", joined)
            self.assertIn("blob.bin: unreadable/non-UTF-8/binary file", joined)

    def test_rebase_in_progress_helper(self):
        with tempfile.TemporaryDirectory() as tmp:
            git_dir = Path(tmp) / ".git"
            git_dir.mkdir()
            with mock.patch.object(export_sync, "REPO_DIR", Path(tmp)), mock.patch.object(
                export_sync,
                "git",
                side_effect=lambda *args, **kw: _fake_git_result(0, str(git_dir / args[-1])),
            ):
                self.assertFalse(export_sync._rebase_in_progress())
                (git_dir / "rebase-merge").mkdir()
                self.assertTrue(export_sync._rebase_in_progress())

    def test_post_rebase_leak_aborts_push(self):
        token = "glpat" + "-" + "A" * 24
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            f = repo / "a.txt"
            f.write_text("clean\n")
            lock = repo / "sync.lock"
            calls = []

            def fake_git(*args, check=True):
                calls.append(args)
                if args == ("add", "-A"):
                    return _fake_git_result(0, "")
                if args == ("diff", "--cached", "--name-only"):
                    return _fake_git_result(0, "a.txt\n")
                if args[:2] == ("commit", "-m"):
                    return _fake_git_result(0, "")
                if args == ("remote",):
                    return _fake_git_result(0, "origin\n")
                if args == ("push", "origin", "HEAD"):
                    return _fake_git_result(1, "rejected")
                if args == ("rev-parse", "--abbrev-ref", "HEAD"):
                    return _fake_git_result(0, "main\n")
                if args[:3] == ("pull", "--rebase", "origin"):
                    f.write_text(f"leaked = {token}\n")
                    return _fake_git_result(0, "")
                return _fake_git_result(0, "")

            with mock.patch.object(sys, "argv", ["export-sync.py"]), \
                    mock.patch.object(export_sync, "REPO_DIR", repo), \
                    mock.patch.object(export_sync, "lock_file_path", return_value=lock), \
                    mock.patch.object(export_sync, "collect_live_secrets", return_value=set()), \
                    mock.patch.object(export_sync, "build_export_plan", return_value={}), \
                    mock.patch.object(export_sync, "git", side_effect=fake_git):
                rc = export_sync.main()
            self.assertEqual(rc, 2)
            self.assertEqual(sum(1 for c in calls if c == ("push", "origin", "HEAD")), 1)


class ApplyConfigTests(unittest.TestCase):
    def test_apply_config_help_without_autoconfig(self):
        with tempfile.TemporaryDirectory() as tmp:
            dst = Path(tmp) / "scripts" / "apply-config.py"
            dst.parent.mkdir(parents=True)
            dst.write_text((SCRIPTS_DIR / "apply-config.py").read_text(encoding="utf-8"), encoding="utf-8")
            res = subprocess.run([sys.executable, str(dst), "--help"], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            self.assertIn("--only", res.stdout)

    def test_safe_extract_zip_rejects_traversal_and_symlink(self):
        def make_zip(entries):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                for name, data, is_sym in entries:
                    zi = zipfile.ZipInfo(name)
                    if is_sym:
                        zi.external_attr = (stat.S_IFLNK | 0o777) << 16
                    zf.writestr(zi, data)
            buf.seek(0)
            return buf

        for bad in (
            [("../evil.txt", b"x", False)],
            [("/etc/evil.txt", b"x", False)],
            [("link", b"/etc/passwd", True)],
        ):
            with tempfile.TemporaryDirectory() as tmp, zipfile.ZipFile(make_zip(bad)) as zf:
                with self.assertRaises(ValueError):
                    apply_config._safe_extract_zip(zf, Path(tmp))

        with tempfile.TemporaryDirectory() as tmp, zipfile.ZipFile(make_zip([("sub/ok.txt", b"hello", False)])) as zf:
            apply_config._safe_extract_zip(zf, Path(tmp))
            self.assertEqual((Path(tmp) / "sub/ok.txt").read_bytes(), b"hello")

    def test_safe_extract_tar_rejects_traversal_and_links(self):
        def make_tar(kind):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                if kind == "rel":
                    info = tarfile.TarInfo("../evil.txt")
                    info.size = 1
                    tf.addfile(info, io.BytesIO(b"x"))
                elif kind == "abs":
                    info = tarfile.TarInfo("/tmp/evil.txt")
                    info.size = 1
                    tf.addfile(info, io.BytesIO(b"x"))
                elif kind == "sym":
                    info = tarfile.TarInfo("sub/s")
                    info.type = tarfile.SYMTYPE
                    info.linkname = "../../etc/passwd"
                    tf.addfile(info)
                elif kind == "hard":
                    info = tarfile.TarInfo("h")
                    info.type = tarfile.LNKTYPE
                    info.linkname = "../x"
                    tf.addfile(info)
                else:
                    info = tarfile.TarInfo("ok/bin")
                    info.size = 2
                    tf.addfile(info, io.BytesIO(b"ok"))
            buf.seek(0)
            return buf

        for kind in ("rel", "abs", "sym", "hard"):
            with tempfile.TemporaryDirectory() as tmp, tarfile.open(fileobj=make_tar(kind), mode="r:gz") as tf:
                with self.assertRaises(ValueError):
                    apply_config._safe_extract_tar(tf, Path(tmp))

        with tempfile.TemporaryDirectory() as tmp, tarfile.open(fileobj=make_tar("ok"), mode="r:gz") as tf:
            apply_config._safe_extract_tar(tf, Path(tmp))
            self.assertEqual((Path(tmp) / "ok/bin").read_bytes(), b"ok")

    def test_verify_sha256(self):
        import hashlib

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "pkg.tar.gz"
            p.write_bytes(b"payload")
            digest = hashlib.sha256(b"payload").hexdigest()
            self.assertEqual(apply_config._verify_sha256(p, digest), digest)
            with self.assertRaises(RuntimeError):
                apply_config._verify_sha256(p, "0" * 64)

    def test_atomic_replace_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            old_dir = base / "mold"
            (old_dir / "bin").mkdir(parents=True)
            (old_dir / "bin/mold").write_text("v1")
            new_dir = base / "mold-new"
            (new_dir / "bin").mkdir(parents=True)
            (new_dir / "bin/mold").write_text("v2")
            apply_config._atomic_replace_dir(new_dir, old_dir)
            self.assertEqual((old_dir / "bin/mold").read_text(), "v2")
            leftovers = [p.name for p in base.iterdir() if p.name.startswith(".mold.")]
            self.assertEqual(leftovers, [])

    def test_tracker_mode_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            f = base / "cfg.txt"
            f.write_text("abc\n")
            os.chmod(f, 0o600)

            dry = apply_config.Tracker(dry_run=True, no_backup=True)
            dry.write(f, "abc\n")
            self.assertEqual(dry.updated, 1)
            self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600)

            real = apply_config.Tracker(dry_run=False, no_backup=True)
            real.write(f, "abc\n")
            self.assertEqual(real.updated, 1)
            self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o644)

            src = base / "src.py"
            dst = base / "dst.py"
            src.write_text("print(1)\n")
            dst.write_text("print(1)\n")
            os.chmod(src, 0o644)
            os.chmod(dst, 0o600)
            cp = apply_config.Tracker(dry_run=False, no_backup=True)
            cp.copy(src, dst)
            self.assertEqual(cp.updated, 1)
            self.assertEqual(stat.S_IMODE(dst.stat().st_mode), 0o644)

    def test_rtk_component_registered(self):
        self.assertIn("rtk", apply_config.ALL_COMPONENTS)
        self.assertEqual(apply_config.parse_components("rtk"), ["rtk"])

    def test_rl_key_redaction_and_non_secret_token_caps(self):
        self.assertFalse(export_sync.is_secret_key("DEEPSEEK_INFRON_5H_TOKENS"))
        self.assertFalse(export_sync.is_secret_key("DEEPSEEK_INFRON_DAILY_TOKENS"))
        self.assertTrue(export_sync.is_secret_key("INFRON_API_KEY"))
        fake_rl = "rl_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
        findings = export_sync.scan_text("test.env", f"apiKey={fake_rl}\n", set())
        self.assertTrue(any("rl_ API key" in f for f in findings))
        self.assertFalse(any("Inferaft" in f for f in findings))

    def test_dashboard_mirrored_and_verify_bin_wired(self):
        mirrored_dsts = [entry[0] for entry in export_sync.MIRRORED_DIRS]
        self.assertIn("antigravity/plugins/free-router-dashboard", mirrored_dsts)
        repo_root = Path(__file__).resolve().parent.parent
        self.assertTrue((repo_root / "antigravity/plugins/free-router-dashboard/bin/dashboard-server").is_file())
        self.assertTrue((repo_root / "bin/ai-config-verify").is_file())
        self.assertTrue((repo_root / "scripts/verify-stack.py").is_file())

    def test_verify_stack_compare_text_exec_bit_parity(self):
        vs_src = (SCRIPTS_DIR / "verify-stack.py").read_text(encoding="utf-8")
        self.assertIn("if exec_bit is not None and os.access(dst, os.X_OK) != os.access(src, os.X_OK):", vs_src)
        self.assertNotIn("exec_bit == os.access(src, os.X_OK)", vs_src)

    def test_apply_config_refuses_unverified_codegraph_and_archive(self):
        tr = apply_config.Tracker(dry_run=False, no_backup=True, allow_unverified=False)
        with mock.patch.object(apply_config, "find_codegraph_bin", return_value=None):
            apply_config.apply_codegraph(tr)
        self.assertTrue(any("Refusing unverified remote CodeGraph installer" in e for e in tr.errors))

        # Archive without published SHA-256 must be refused unless allow_unverified=True
        tr2 = apply_config.Tracker(dry_run=False, no_backup=True, allow_unverified=False)
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp)
            class _FakeResp:
                def __init__(self, data: bytes):
                    self._buf = data
                def read(self, n=-1):
                    out, self._buf = self._buf, b""
                    return out
                def __enter__(self):
                    return self
                def __exit__(self, *a):
                    return False

            with mock.patch.object(apply_config, "HOME", fake_home), \
                 mock.patch.object(apply_config, "_find_tool", return_value=None), \
                 mock.patch.object(apply_config, "_fetch_release_sha256", return_value=None), \
                 mock.patch("urllib.request.urlopen", return_value=_FakeResp(b"fake-archive")):
                apply_config._install_release_tool("fake-tool", "https://example.invalid/a.tar.gz", "tar.gz", tr2)
        self.assertTrue(any("no published SHA-256 checksum" in e for e in tr2.errors))

    def test_export_sync_post_write_scan_and_preexisting_rebase_guard(self):
        es_src = (SCRIPTS_DIR / "export-sync.py").read_text(encoding="utf-8")
        # Post-write leak scan runs between apply_export_plan and git add -A
        apply_idx = es_src.index("apply_export_plan(plan)")
        post_idx = es_src.index("post_findings = scan_repo_for_leaks(live_secrets)")
        add_idx = es_src.index('git("add", "-A")')
        self.assertLess(apply_idx, post_idx)
        self.assertLess(post_idx, add_idx)
        # Pre-existing rebase is preserved (never blindly aborted)
        self.assertIn("was_rebasing = _rebase_in_progress()", es_src)
        self.assertIn("if not was_rebasing and _rebase_in_progress():", es_src)

    def test_export_keeps_go_head_when_live_env_puts_zen_free_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / "free-router.env"
            fake_key = "test-go-key-" + ("x" * 24)
            env_path.write_text(
                "\n".join(
                    [
                        f"OPENCODE_GO_API_KEY={fake_key}",
                        "OPENCODE_MODEL=opencode/big-pickle",
                        "OPENCODE_PRIMARY_MODELS=opencode/big-pickle,opencode/nemotron-3.5-super-vl-free,opencode-go/beam-contributor,tokenlab/DeepSeek-V4-Flash",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            sanitized = export_sync.sanitize_free_router_env(env_path)
            self.assertIn("OPENCODE_MODEL=opencode-go/beam-contributor", sanitized)
            self.assertIn(
                "OPENCODE_PRIMARY_MODELS=opencode-go/beam-contributor,tokenlab/DeepSeek-V4-Flash",
                sanitized,
            )
            primary_line = sanitized.split("OPENCODE_PRIMARY_MODELS=", 1)[1].splitlines()[0]
            self.assertNotIn("opencode/nemotron-3.5-super-vl-free", primary_line)
            self.assertNotIn("opencode/big-pickle", primary_line)
            self.assertNotIn("OPENCODE_MODEL=opencode/big-pickle", sanitized)
            self.assertNotIn(fake_key, sanitized)

    def test_dashboard_app_html_nan_guards_and_server_traceback(self):
        repo_root = Path(__file__).resolve().parent.parent
        srv_src = (repo_root / "antigravity/plugins/free-router-dashboard/bin/dashboard-server").read_text(encoding="utf-8")
        self.assertIn("traceback.print_exc(file=sys.stderr)", srv_src)
        app_src = (repo_root / "antigravity/plugins/free-router-dashboard/ui/app.html").read_text(encoding="utf-8")
        self.assertIn("Number.isFinite(rawPct) ? rawPct : 0", app_src)
        self.assertIn("Number.isFinite(Number(lq.limit_remaining)) ? Number(lq.limit_remaining) : 0", app_src)
        self.assertIn("Number.isFinite(rawLim) ? rawLim : 0", app_src)
        self.assertIn("Number.isFinite(rawRem) ? rawRem : 0", app_src)
        self.assertIn("Number.isFinite(rawUsed) ? rawUsed : 0", app_src)


class InfraHardeningBehaviorTests(unittest.TestCase):
    def test_apply_systemd_read_failure_records_error_and_preserves_live_unit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo_systemd = root / "repo" / "systemd"
            repo_systemd.mkdir(parents=True)
            unit = repo_systemd / "ai-config-sync.service"
            unit.write_text("[Unit]\nDescription=ok\n", encoding="utf-8")
            live_dir = root / "home" / ".config" / "systemd" / "user"
            live_dir.mkdir(parents=True)
            live_unit = live_dir / "ai-config-sync.service"
            live_unit.write_text("[Unit]\nDescription=existing\n", encoding="utf-8")
            tr = apply_config.Tracker(dry_run=False, no_backup=True)
            with (
                mock.patch.object(apply_config, "REPO_DIR", root / "repo"),
                mock.patch.object(apply_config, "HOME", root / "home"),
                mock.patch.object(apply_config, "read_text_safe", return_value=None),
            ):
                apply_config.apply_systemd(tr, enable=False)
            self.assertTrue(tr.errors)
            self.assertEqual(live_unit.read_text(encoding="utf-8"), "[Unit]\nDescription=existing\n")

    def test_apply_opencode_error_branches_record_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo_oc = root / "repo" / "opencode"
            repo_oc.mkdir(parents=True)
            (repo_oc / "opencode.json.template").write_text('{"model": "opencode-go/beam-contributor"}\n', encoding="utf-8")
            live_oc = root / "home" / ".config" / "opencode"
            live_oc.mkdir(parents=True)
            dst_json = live_oc / "opencode.json"

            # 1) unreadable destination
            dst_json.write_bytes(b"\xff\xfe")
            tr_read = apply_config.Tracker(dry_run=False, no_backup=True)
            with mock.patch.object(apply_config, "REPO_DIR", root / "repo"), mock.patch.object(apply_config, "HOME", root / "home"):
                apply_config.apply_opencode(tr_read)
            self.assertTrue(tr_read.errors)

            # 2) malformed JSON
            dst_json.write_text("{not valid json", encoding="utf-8")
            tr_json = apply_config.Tracker(dry_run=False, no_backup=True)
            with mock.patch.object(apply_config, "REPO_DIR", root / "repo"), mock.patch.object(apply_config, "HOME", root / "home"):
                apply_config.apply_opencode(tr_json)
            self.assertTrue(tr_json.errors)

            # 3) non-dict top-level JSON
            dst_json.write_text("[1, 2, 3]", encoding="utf-8")
            tr_list = apply_config.Tracker(dry_run=False, no_backup=True)
            with mock.patch.object(apply_config, "REPO_DIR", root / "repo"), mock.patch.object(apply_config, "HOME", root / "home"):
                apply_config.apply_opencode(tr_list)
            self.assertTrue(tr_list.errors)

    def test_backup_once_atomic_and_refuses_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "cfg.txt"
            target.write_text("v1", encoding="utf-8")
            apply_config.backup_once(target, enabled=True)
            bak = root / "cfg.txt.bak"
            self.assertTrue(bak.is_file())
            self.assertEqual(bak.read_text(encoding="utf-8"), "v1")

            target.write_text("v2", encoding="utf-8")
            apply_config.backup_once(target, enabled=True)
            self.assertEqual(bak.read_text(encoding="utf-8"), "v1")

            link = root / "link.txt"
            link.symlink_to(target)
            apply_config.backup_once(link, enabled=True)
            self.assertFalse((root / "link.txt.bak").exists())

    def test_atomic_replace_dir_restores_broken_symlink_on_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "a.txt").write_text("hi", encoding="utf-8")
            dst = root / "dst"
            dst.symlink_to(root / "nonexistent-target")
            orig_replace = os.replace
            calls = {"n": 0}

            def flaky_replace(a, b):
                calls["n"] += 1
                if calls["n"] == 2:
                    raise OSError("boom")
                return orig_replace(a, b)

            with mock.patch.object(os, "replace", side_effect=flaky_replace):
                with self.assertRaises(OSError):
                    apply_config._atomic_replace_dir(src, dst)
            self.assertTrue(dst.is_symlink())
            self.assertEqual(os.readlink(dst), str(root / "nonexistent-target"))

    def test_tracker_write_refuses_unreadable_and_symlink_destinations(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad = root / "binary.txt"
            bad.write_bytes(b"\x80\x81\x82")
            tr1 = apply_config.Tracker(dry_run=False, no_backup=True)
            tr1.write(bad, "replacement")
            self.assertTrue(tr1.errors)
            self.assertEqual(bad.read_bytes(), b"\x80\x81\x82")

            real = root / "real.txt"
            real.write_text("orig", encoding="utf-8")
            sym = root / "sym.txt"
            sym.symlink_to(real)
            tr2 = apply_config.Tracker(dry_run=False, no_backup=True)
            tr2.write(sym, "new")
            self.assertTrue(tr2.errors)
            self.assertEqual(real.read_text(encoding="utf-8"), "orig")

    def test_export_sync_new_secret_patterns_and_home_detection(self):
        samples = {
            "Stripe key": "sk_" + "live_" + "A" * 24,
            "SendGrid key": "SG." + "a" * 22 + "." + "b" * 22,
            "Slack webhook": "https://hooks." + "slack.com/services/T123456/B123456/abcdef123456",
            "Discord webhook": "https://discord" + ".com/api/webhooks/123456789012345678/abcdef_123456",
            "Telegram bot token": "123456789:" + "A" * 35,
        }
        for label, value in samples.items():
            hits = export_sync.scan_text("sample.txt", value, set())
            self.assertTrue(any(label in h for h in hits), (label, hits))

        fake_home = Path("/home/alice")
        with (
            mock.patch.object(export_sync, "HOME", fake_home),
            mock.patch.object(export_sync, "HOME_STR", "/home/alice"),
        ):
            self.assertTrue(export_sync.scan_text("a.json", '{"p": "\\/home\\/alice\\/x"}', set()))
            self.assertTrue(export_sync.scan_text("b.txt", "see /home/alice/notes", set()))
            self.assertEqual(export_sync.scan_text("c.txt", "see /home/alice2/notes", set()), [])

    def test_export_sync_dry_run_flags_non_exec_file_left_0755(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "notes.txt"
            target.write_text("hello\n", encoding="utf-8")
            target.chmod(0o755)
            with (
                mock.patch.object(export_sync, "REPO_DIR", root),
                mock.patch.object(export_sync, "MIRRORED_DIRS", ()),
            ):
                changes = export_sync.compute_dry_run_changes({"notes.txt": ("hello\n", False)})
            self.assertEqual(changes, ["M  notes.txt"])

    def test_bin_wrappers_smoke(self):
        repo_root = Path(__file__).resolve().parent.parent
        for name in ("bg-build", "bench-run"):
            script = repo_root / "bin" / name
            self.assertTrue(script.is_file(), f"missing {script}")
            self.assertTrue(os.access(script, os.X_OK), f"not executable: {script}")
            syntax = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, check=False)
            self.assertEqual(syntax.returncode, 0, syntax.stderr)
            empty = subprocess.run([str(script)], capture_output=True, text=True, check=False)
            self.assertNotEqual(empty.returncode, 0, f"{name} should fail on empty args")

    def test_is_non_rebaseable_push_failure_false_for_ai_config_sync_rejection(self):
        """Today's exact ai-config-sync stderr with '[pre-push] Running...' + '[rejected] ... (fetch first)'
        must return False (i.e. rebaseable, not a non-rebaseable failure)."""
        stderr = (
            "[pre-push] Running ai-config verification & leak scan...\n"
            "To gitlab.com:eren/swarm-fix-infra-789b403f.git\n"
            " ! [rejected]            HEAD -> main (non-fast-forward)\n"
            "error: failed to push some refs to 'gitlab.com:eren/swarm-fix-infra-789b403f.git'\n"
            "hint: Updates were rejected because the tip of your current branch is behind\n"
            "hint: its remote counterpart. Integrate the remote changes (e.g. 'git pull ... rebase')\n"
            "hint: and then push again. (fetch first)\n"
        )
        res = subprocess.CompletedProcess(
            args=["git", "push", "origin", "HEAD"],
            returncode=1,
            stdout="",
            stderr=stderr,
        )
        self.assertFalse(export_sync._is_non_rebaseable_push_failure(res))

    def test_is_non_rebaseable_push_failure_true_for_hook_and_pii_and_fail(self):
        """'pre-push hook declined', 'abort: potential secret/pii leak', and '[FAIL] ' must return True."""
        cases = [
            "error: pre-push hook declined to update refs/heads/main",
            "abort: potential secret/pii leak detected in push",
            "ai-config-verify failed",
        ]
        for msg in cases:
            res = subprocess.CompletedProcess(
                args=["git", "push", "origin", "HEAD"],
                returncode=1,
                stdout="",
                stderr=msg,
            )
            self.assertTrue(
                export_sync._is_non_rebaseable_push_failure(res),
                f"expected True for: {msg!r}",
            )

    def test_unpushed_commit_count_expected_vs_unexpected_error(self):
        """_unpushed_commit_count distinguishes expected no-upstream stderr (no warning)
        from unexpected git errors (prints [WARN] and returns 0)."""
        import io as _io
        import types

        # Expected no-upstream error -> no [WARN] printed
        stderr_buf = _io.StringIO()
        def fake_git_expected(*args, check=False):
            obj = types.SimpleNamespace()
            if args[:2] == ("rev-parse", "--abbrev-ref"):
                if args[-1] == "@{u}":
                    obj.returncode = 128
                    obj.stderr = "fatal: no upstream configured for branch 'main'"
                    obj.stdout = ""
                    return obj
                obj.returncode = 0
                obj.stdout = "main\n"
                obj.stderr = ""
                return obj
            if args[:2] == ("rev-parse", "--verify"):
                obj.returncode = 0
                obj.stdout = ""
                obj.stderr = ""
                return obj
            obj.returncode = 0
            obj.stdout = "0\n"
            obj.stderr = ""
            return obj

        with tempfile.TemporaryDirectory() as td:
            fake_repo = Path(td)
            (fake_repo / ".git").mkdir()
            with (
                mock.patch.object(export_sync, "git", side_effect=fake_git_expected),
                mock.patch.object(export_sync, "REPO_DIR", fake_repo),
                mock.patch("sys.stderr", stderr_buf),
            ):
                result = export_sync._unpushed_commit_count()
        self.assertNotIn("[WARN]", stderr_buf.getvalue())

        # Unexpected git error -> prints [WARN] and returns 0
        stderr_buf2 = _io.StringIO()
        def fake_git_unexpected(*args, check=False):
            obj = types.SimpleNamespace()
            if args[:2] == ("rev-parse", "--abbrev-ref"):
                if args[-1] == "@{u}":
                    obj.returncode = 1
                    obj.stderr = "fatal: unexpected internal git error"
                    obj.stdout = ""
                    return obj
            obj.returncode = 0
            obj.stdout = "main\n"
            obj.stderr = ""
            return obj

        with tempfile.TemporaryDirectory() as td:
            fake_repo = Path(td)
            (fake_repo / ".git").mkdir()
            with (
                mock.patch.object(export_sync, "git", side_effect=fake_git_unexpected),
                mock.patch.object(export_sync, "REPO_DIR", fake_repo),
                mock.patch("sys.stderr", stderr_buf2),
            ):
                result = export_sync._unpushed_commit_count()
        self.assertEqual(result, 0)
        self.assertIn("[WARN]", stderr_buf2.getvalue())

    def test_write_file_fsyncs_newly_created_parent_dirs(self):
        """write_file fsyncs newly created parent directories when creating nested dirs."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Mock _fsync_dir to track calls
            fsynced: list[Path] = []
            orig_fsync_dir = apply_config._fsync_dir
            def tracked_fsync_dir(d):
                fsynced.append(Path(d))
                orig_fsync_dir(Path(d))
            nested_path = root / "a" / "b" / "c" / "deep_file.txt"
            with mock.patch.object(apply_config, "_fsync_dir", side_effect=tracked_fsync_dir):
                apply_config.write_file(nested_path, "hello\n")
            self.assertTrue(nested_path.exists())
            self.assertEqual(nested_path.read_text(), "hello\n")
            # At least the newly created dirs a/b, a/b/c, and the pre-existing parent a/b/c should be fsynced
            fsynced_names = [p.name for p in fsynced]
            self.assertIn("c", fsynced_names)
            self.assertTrue(len(fsynced) >= 2)


if __name__ == "__main__":
    unittest.main()
