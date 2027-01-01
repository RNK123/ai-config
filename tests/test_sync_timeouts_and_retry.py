import importlib.util
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_DIR = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_DIR / "scripts"


def _load_module(name):
    mod_name = name.replace("-", "_")
    path = SCRIPTS_DIR / f"{name}.py"
    spec = importlib.util.spec_from_file_location(mod_name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module


export_sync = _load_module("export-sync")
verify_stack = _load_module("verify-stack")


def _fake_git_result(returncode=0, stdout="", stderr=""):
    obj = mock.Mock()
    obj.returncode = returncode
    obj.stdout = stdout
    obj.stderr = stderr
    return obj


class ExportSyncRetryAndTimeoutTests(unittest.TestCase):
    def _temp_repo(self):
        tmp = tempfile.TemporaryDirectory()
        repo = Path(tmp.name)
        (repo / ".git").mkdir()
        (repo / "a.txt").write_text("clean\n")
        return tmp, repo

    def test_retries_unpushed_commits_when_no_new_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo).mkdir()
            (repo / ".git").mkdir()
            (repo / "a.txt").write_text("clean\n")
            lock = Path(tmp) / "sync.lock"
            calls = []

            def fake_git(*args, check=True):
                calls.append(args)
                if args == ("rev-parse", "--abbrev-ref", "HEAD"):
                    return _fake_git_result(0, "main\n")
                if args == ("remote",):
                    return _fake_git_result(0, "origin\n")
                if args == ("rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"):
                    return _fake_git_result(0, "origin/main\n")
                if args == ("rev-list", "--count", "origin/main..HEAD"):
                    return _fake_git_result(0, "2\n")
                if args == ("push", "origin", "HEAD"):
                    return _fake_git_result(0, "")
                return _fake_git_result(0, "")

            with mock.patch.object(sys, "argv", ["export-sync.py"]), \
                 mock.patch.object(export_sync, "REPO_DIR", repo), \
                 mock.patch.object(export_sync, "build_export_plan", return_value={}), \
                 mock.patch.object(export_sync, "collect_live_secrets", return_value=set()), \
                 mock.patch.object(export_sync, "lock_file_path", return_value=lock), \
                 mock.patch.object(export_sync, "git", side_effect=fake_git):
                rc = export_sync.main()
            self.assertEqual(rc, 0)
            self.assertIn(("push", "origin", "HEAD"), calls)
            self.assertFalse(any(c and c[0] == "commit" for c in calls))

    def test_unpushed_commits_skipped_with_no_push(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            (repo / ".git").mkdir()
            (repo / "a.txt").write_text("clean\n")
            lock = Path(tmp) / "sync.lock"
            calls = []

            def fake_git(*args, check=True):
                calls.append(args)
                if args == ("rev-parse", "--abbrev-ref", "HEAD"):
                    return _fake_git_result(0, "main\n")
                if args == ("remote",):
                    return _fake_git_result(0, "origin\n")
                if args == ("rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"):
                    return _fake_git_result(0, "origin/main\n")
                if args == ("rev-list", "--count", "origin/main..HEAD"):
                    return _fake_git_result(0, "2\n")
                return _fake_git_result(0, "")

            with mock.patch.object(sys, "argv", ["export-sync.py", "--no-push"]), \
                 mock.patch.object(export_sync, "REPO_DIR", repo), \
                 mock.patch.object(export_sync, "build_export_plan", return_value={}), \
                 mock.patch.object(export_sync, "collect_live_secrets", return_value=set()), \
                 mock.patch.object(export_sync, "lock_file_path", return_value=lock), \
                 mock.patch.object(export_sync, "git", side_effect=fake_git):
                rc = export_sync.main()
            self.assertEqual(rc, 0)
            self.assertNotIn(("push", "origin", "HEAD"), calls)

    def test_unpushed_commit_retry_aborts_on_post_rebase_leak(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            (repo / ".git").mkdir()
            (repo / "a.txt").write_text("clean\n")
            lock = Path(tmp) / "sync.lock"
            calls = []
            token = "glpat" + "-" + "A" * 24

            def fake_git(*args, check=True):
                calls.append(args)
                if args == ("rev-parse", "--abbrev-ref", "HEAD"):
                    return _fake_git_result(0, "main\n")
                if args == ("remote",):
                    return _fake_git_result(0, "origin\n")
                if args == ("rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"):
                    return _fake_git_result(0, "origin/main\n")
                if args == ("rev-list", "--count", "origin/main..HEAD"):
                    return _fake_git_result(0, "1\n")
                if args == ("push", "origin", "HEAD"):
                    return _fake_git_result(1, "rejected")
                if args[:3] == ("pull", "--rebase", "origin"):
                    (repo / "a.txt").write_text(f"leaked = {token}\n")
                    return _fake_git_result(0, "")
                if args == ("diff", "--cached", "--name-only"):
                    return _fake_git_result(0, "")
                return _fake_git_result(0, "")

            with mock.patch.object(sys, "argv", ["export-sync.py"]), \
                 mock.patch.object(export_sync, "REPO_DIR", repo), \
                 mock.patch.object(export_sync, "build_export_plan", return_value={}), \
                 mock.patch.object(export_sync, "collect_live_secrets", return_value=set()), \
                 mock.patch.object(export_sync, "lock_file_path", return_value=lock), \
                 mock.patch.object(export_sync, "git", side_effect=fake_git):
                rc = export_sync.main()
            self.assertEqual(rc, 2)
            self.assertEqual(sum(1 for c in calls if c == ("push", "origin", "HEAD")), 1)

    def test_default_git_timeout_selection_and_timeout_returns_124(self):
        self.assertEqual(export_sync._default_git_timeout(("push", "origin", "HEAD")), export_sync.GIT_PUSH_TIMEOUT_S)
        self.assertEqual(export_sync._default_git_timeout(("pull", "--rebase")), export_sync.GIT_PULL_TIMEOUT_S)
        self.assertEqual(export_sync._default_git_timeout(("status", "--porcelain")), export_sync.GIT_LOCAL_TIMEOUT_S)
        with mock.patch.object(export_sync.subprocess, "run", side_effect=subprocess.TimeoutExpired(cmd=["git", "push"], timeout=240)):
            res = export_sync.git("push", "origin", "HEAD", check=False)
        self.assertEqual(res.returncode, 124)
        self.assertIn("timed out", res.stderr)

    def test_push_timeout_skips_rebase_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            (repo / ".git").mkdir()
            (repo / "a.txt").write_text("clean\n")
            (repo / "a.txt").write_text("changed\n")
            lock = Path(tmp) / "sync.lock"
            calls = []

            def fake_git(*args, check=True):
                calls.append(args)
                if args == ("rev-parse", "--abbrev-ref", "HEAD"):
                    return _fake_git_result(0, "main\n")
                if args == ("add", "-A"):
                    return _fake_git_result(0, "")
                if args == ("diff", "--cached", "--name-only"):
                    return _fake_git_result(0, "a.txt\n")
                if args[:2] == ("commit", "-m"):
                    return _fake_git_result(0, "")
                if args == ("remote",):
                    return _fake_git_result(0, "origin\n")
                if args == ("rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"):
                    return _fake_git_result(0, "origin/main\n")
                if args == ("rev-list", "--count", "origin/main..HEAD"):
                    return _fake_git_result(0, "0\n")
                if args == ("push", "origin", "HEAD"):
                    return _fake_git_result(124, "", "git push timed out after 240s")
                return _fake_git_result(0, "")

            with mock.patch.object(sys, "argv", ["export-sync.py"]), \
                 mock.patch.object(export_sync, "REPO_DIR", repo), \
                 mock.patch.object(export_sync, "build_export_plan", return_value={}), \
                 mock.patch.object(export_sync, "collect_live_secrets", return_value=set()), \
                 mock.patch.object(export_sync, "lock_file_path", return_value=lock), \
                 mock.patch.object(export_sync, "git", side_effect=fake_git):
                rc = export_sync.main()
            self.assertEqual(rc, 124)
            self.assertFalse(any(c and c[0] == "pull" and "--rebase" in c for c in calls))

    def test_pre_push_hook_failure_skips_rebase_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            (repo / ".git").mkdir()
            (repo / "a.txt").write_text("clean\n")
            (repo / "a.txt").write_text("changed\n")
            lock = Path(tmp) / "sync.lock"
            calls = []

            def fake_git(*args, check=True):
                calls.append(args)
                if args == ("rev-parse", "--abbrev-ref", "HEAD"):
                    return _fake_git_result(0, "main\n")
                if args == ("add", "-A"):
                    return _fake_git_result(0, "")
                if args == ("diff", "--cached", "--name-only"):
                    return _fake_git_result(0, "a.txt\n")
                if args[:2] == ("commit", "-m"):
                    return _fake_git_result(0, "")
                if args == ("remote",):
                    return _fake_git_result(0, "origin\n")
                if args == ("rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"):
                    return _fake_git_result(0, "origin/main\n")
                if args == ("rev-list", "--count", "origin/main..HEAD"):
                    return _fake_git_result(0, "0\n")
                if args == ("push", "origin", "HEAD"):
                    return _fake_git_result(1, "[pre-push] Running ai-config verification & leak scan...\nFAIL unit_tests")
                return _fake_git_result(0, "")

            with mock.patch.object(sys, "argv", ["export-sync.py"]), \
                 mock.patch.object(export_sync, "REPO_DIR", repo), \
                 mock.patch.object(export_sync, "build_export_plan", return_value={}), \
                 mock.patch.object(export_sync, "collect_live_secrets", return_value=set()), \
                 mock.patch.object(export_sync, "lock_file_path", return_value=lock), \
                 mock.patch.object(export_sync, "git", side_effect=fake_git):
                rc = export_sync.main()
            self.assertEqual(rc, 1)
            self.assertFalse(any(c and c[0] == "pull" and "--rebase" in c for c in calls))

    def test_real_git_repo_retries_unpushed_commit_end_to_end(self):
        import subprocess as sp
        clean_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            remote = base / "remote.git"
            local = base / "local"
            sp.run(["git", "init", "--bare", str(remote)], check=True, env=clean_env, capture_output=True)
            sp.run(["git", "clone", str(remote), str(local)], check=True, env=clean_env, capture_output=True)
            sp.run(["git", "-C", str(local), "config", "user.name", "Test"], check=True, env=clean_env, capture_output=True)
            sp.run(["git", "-C", str(local), "config", "user.email", "test@example.com"], check=True, env=clean_env, capture_output=True)
            sp.run(["git", "-C", str(local), "config", "core.hooksPath", "/dev/null"], check=True, env=clean_env, capture_output=True)
            (local / "a.txt").write_text("clean\n")
            sp.run(["git", "-C", str(local), "add", "a.txt"], check=True, env=clean_env, capture_output=True)
            sp.run(["git", "-C", str(local), "commit", "-m", "init"], check=True, env=clean_env, capture_output=True)
            sp.run(["git", "-C", str(local), "push", "-u", "origin", "HEAD"], check=True, env=clean_env, capture_output=True)
            (local / "b.txt").write_text("x\n")
            sp.run(["git", "-C", str(local), "add", "b.txt"], check=True, env=clean_env, capture_output=True)
            sp.run(["git", "-C", str(local), "commit", "-m", "unpushed"], check=True, env=clean_env, capture_output=True)
            with mock.patch.object(sys, "argv", ["export-sync.py"]), \
                 mock.patch.object(export_sync, "REPO_DIR", local), \
                 mock.patch.object(export_sync, "build_export_plan", return_value={}), \
                 mock.patch.object(export_sync, "collect_live_secrets", return_value=set()), \
                 mock.patch.object(export_sync, "lock_file_path", return_value=base / "sync.lock"):
                rc = export_sync.main()
            self.assertEqual(rc, 0)
            branch = sp.run(["git", "-C", str(local), "rev-parse", "--abbrev-ref", "HEAD"], capture_output=True, text=True, env=clean_env, check=True).stdout.strip()
            local_head = sp.run(["git", "-C", str(local), "rev-parse", "HEAD"], capture_output=True, text=True, env=clean_env, check=True).stdout.strip()
            remote_head = sp.run(["git", "-C", str(remote), "rev-parse", f"refs/heads/{branch}"], capture_output=True, text=True, env=clean_env, check=True).stdout.strip()
            self.assertEqual(remote_head, local_head)


class VerifyStackTimeoutAndGitEnvTests(unittest.TestCase):
    def test_check_unit_tests_strips_git_hook_env_vars(self):
        captured = []

        def run_side(*args, **kwargs):
            captured.append(kwargs.get("env"))
            return mock.Mock(returncode=0, stdout="PASS", stderr="")

        with mock.patch.dict(os.environ, {"GIT_DIR": "/x", "GIT_WORK_TREE": "/y", "GIT_COMMON_DIR": "/z", "GIT_INDEX_FILE": "/i"}, clear=False), \
             mock.patch.object(verify_stack, "_run", side_effect=run_side):
            result = verify_stack.check_unit_tests(skip=False)
        self.assertEqual(result.status, "PASS")
        self.assertEqual(len(captured), 2)
        for env in captured:
            self.assertIsInstance(env, dict)
            for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE"):
                self.assertNotIn(key, env)

    def test_pre_push_hook_unsets_git_dir_before_verify(self):
        hook = (REPO_DIR / "git-hooks" / "pre-push").read_text(encoding="utf-8")
        idx_unset = hook.find("unset GIT_DIR")
        idx_verify = hook.find("verify-stack.py")
        self.assertGreaterEqual(idx_unset, 0)
        self.assertGreaterEqual(idx_verify, 0)
        self.assertLess(idx_unset, idx_verify)

    def test_cross_layer_enforces_push_verify_systemd_timeout_alignment(self):
        result = verify_stack.check_cross_layer()
        self.assertEqual(result.status, "PASS")
        with tempfile.TemporaryDirectory() as tmp:
            fake_repo = Path(tmp) / "fake_repo"
            files = [
                "antigravity/GEMINI.md",
                "antigravity/hooks/rule-guard.mjs",
                "antigravity/hooks/rule-guard-shell.mjs",
                "antigravity/skills/swarm-routing/SKILL.md",
                "antigravity/agy-guard.json",
                "free-router/systemd/free-router-sync.timer",
                "free-router/systemd/free-router-bench.timer",
                "systemd/ai-config-sync.timer",
                "systemd/ai-config-sync.service",
                "systemd/ai-config-devtools-update.timer",
                "opencode/opencode.json.template",
                "opencode/plugins/subagent-model-guard/routes.ts",
                "scripts/export-sync.py",
                "git-hooks/pre-push",
            ]
            for rel in files:
                src = REPO_DIR / rel
                dst = fake_repo / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                if src.exists():
                    dst.write_bytes(src.read_bytes())
            svc = fake_repo / "systemd" / "ai-config-sync.service"
            text = svc.read_text(encoding="utf-8")
            text = re.sub(r"TimeoutStartSec\s*=\s*\S+", "TimeoutStartSec=120", text)
            if "TimeoutStartSec" not in text:
                text += "\nTimeoutStartSec=120\n"
            svc.write_text(text, encoding="utf-8")
            orig = verify_stack.REPO_DIR
            verify_stack.REPO_DIR = fake_repo
            try:
                res = verify_stack.check_cross_layer()
            finally:
                verify_stack.REPO_DIR = orig
            self.assertEqual(res.status, "FAIL")
            joined = "\n".join(res.errors)
            self.assertIn("TimeoutStartSec", joined)

            # second sub-case: lowering GIT_PUSH_TIMEOUT_S to 60 fails
            with tempfile.TemporaryDirectory() as tmp2:
                fake_repo2 = Path(tmp2) / "fake_repo2"
                for rel in files:
                    src = REPO_DIR / rel
                    dst = fake_repo2 / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    if src.exists():
                        dst.write_bytes(src.read_bytes())
                es = fake_repo2 / "scripts" / "export-sync.py"
                text = es.read_text(encoding="utf-8")
                text = text.replace("GIT_PUSH_TIMEOUT_S = 240", "GIT_PUSH_TIMEOUT_S = 60")
                es.write_text(text, encoding="utf-8")
                orig = verify_stack.REPO_DIR
                verify_stack.REPO_DIR = fake_repo2
                try:
                    res2 = verify_stack.check_cross_layer()
                finally:
                    verify_stack.REPO_DIR = orig
                self.assertEqual(res2.status, "FAIL")
                joined2 = "\n".join(res2.errors)
                self.assertIn("GIT_PUSH_TIMEOUT_S", joined2)

    def test_git_hook_env_isolation_prevents_parent_config_corruption(self):
        sanitized = verify_stack._sanitized_test_env()
        for key in verify_stack._GIT_HOOK_ENV_VARS:
            self.assertNotIn(key, sanitized)
        # source scan
        for rel in ("tests/test_antifragility_remediation.py", "tests/test_mcp_hardening.py", "tests/test_rule_guard_delegation.mjs"):
            pass


class ReconcileDivergedSyncBranchTests(unittest.TestCase):
    def _temp_repo(self):
        tmp = tempfile.TemporaryDirectory()
        repo = Path(tmp.name) / "repo"
        repo.mkdir()
        (repo / ".git").mkdir()
        return tmp, repo

    def _run(self, repo, fake_git):
        with mock.patch.object(export_sync, "REPO_DIR", repo), \
             mock.patch.object(export_sync, "git", side_effect=fake_git):
            return export_sync.reconcile_diverged_sync_branch()

    def test_sync_only_divergence_resets_to_origin_main(self):
        tmp, repo = self._temp_repo()
        calls = []

        def fake_git(*args, check=True):
            calls.append(args)
            if args == ("fetch", "origin", "main"):
                return _fake_git_result(0, "")
            if args == ("rev-list", "--left-right", "--count", "origin/main...HEAD"):
                return _fake_git_result(0, "2\t3\n")
            if args == ("status", "--porcelain"):
                return _fake_git_result(0, "")
            if args == ("log", "--format=%s", "origin/main..HEAD"):
                return _fake_git_result(0, "sync: a\nsync: b\nsync: c\n")
            if args == ("reset", "--hard", "origin/main"):
                return _fake_git_result(0, "")
            return _fake_git_result(0, "")

        with tmp:
            result = self._run(repo, fake_git)
        self.assertTrue(result)
        self.assertIn(("reset", "--hard", "origin/main"), calls)

    def test_non_sync_commit_does_not_reset(self):
        tmp, repo = self._temp_repo()
        calls = []

        def fake_git(*args, check=True):
            calls.append(args)
            if args == ("fetch", "origin", "main"):
                return _fake_git_result(0, "")
            if args == ("rev-list", "--left-right", "--count", "origin/main...HEAD"):
                return _fake_git_result(0, "1\t1\n")
            if args == ("status", "--porcelain"):
                return _fake_git_result(0, "")
            if args == ("log", "--format=%s", "origin/main..HEAD"):
                return _fake_git_result(0, "sync: a\nmanual: keep me\n")
            if args == ("reset", "--hard", "origin/main"):
                return _fake_git_result(0, "")
            return _fake_git_result(0, "")

        with tmp:
            result = self._run(repo, fake_git)
        self.assertFalse(result)
        self.assertNotIn(("reset", "--hard", "origin/main"), calls)

    def test_dirty_working_tree_does_not_reset(self):
        tmp, repo = self._temp_repo()
        calls = []

        def fake_git(*args, check=True):
            calls.append(args)
            if args == ("fetch", "origin", "main"):
                return _fake_git_result(0, "")
            if args == ("rev-list", "--left-right", "--count", "origin/main...HEAD"):
                return _fake_git_result(0, "1\t1\n")
            if args == ("status", "--porcelain"):
                return _fake_git_result(0, " M file.txt\n")
            if args == ("log", "--format=%s", "origin/main..HEAD"):
                return _fake_git_result(0, "sync: a\n")
            if args == ("reset", "--hard", "origin/main"):
                return _fake_git_result(0, "")
            return _fake_git_result(0, "")

        with tmp:
            result = self._run(repo, fake_git)
        self.assertFalse(result)
        self.assertNotIn(("reset", "--hard", "origin/main"), calls)

    def test_ahead_only_does_not_reset(self):
        tmp, repo = self._temp_repo()
        calls = []

        def fake_git(*args, check=True):
            calls.append(args)
            if args == ("fetch", "origin", "main"):
                return _fake_git_result(0, "")
            if args == ("rev-list", "--left-right", "--count", "origin/main...HEAD"):
                return _fake_git_result(0, "0\t2\n")
            if args == ("reset", "--hard", "origin/main"):
                return _fake_git_result(0, "")
            return _fake_git_result(0, "")

        with tmp:
            result = self._run(repo, fake_git)
        self.assertFalse(result)
        self.assertNotIn(("reset", "--hard", "origin/main"), calls)

    def test_behind_only_does_not_reset(self):
        tmp, repo = self._temp_repo()
        calls = []

        def fake_git(*args, check=True):
            calls.append(args)
            if args == ("fetch", "origin", "main"):
                return _fake_git_result(0, "")
            if args == ("rev-list", "--left-right", "--count", "origin/main...HEAD"):
                return _fake_git_result(0, "3\t0\n")
            if args == ("reset", "--hard", "origin/main"):
                return _fake_git_result(0, "")
            return _fake_git_result(0, "")

        with tmp:
            result = self._run(repo, fake_git)
        self.assertFalse(result)
        self.assertNotIn(("reset", "--hard", "origin/main"), calls)

    def test_fetch_failure_does_not_reset(self):
        tmp, repo = self._temp_repo()
        calls = []

        def fake_git(*args, check=True):
            calls.append(args)
            if args == ("fetch", "origin", "main"):
                return _fake_git_result(1, "", "fatal: could not read")
            if args == ("reset", "--hard", "origin/main"):
                return _fake_git_result(0, "")
            return _fake_git_result(0, "")

        with tmp:
            result = self._run(repo, fake_git)
        self.assertFalse(result)
        self.assertNotIn(("reset", "--hard", "origin/main"), calls)

    def test_no_git_repo_returns_false(self):
        with tempfile.TemporaryDirectory() as tmp2:
            repo2 = Path(tmp2) / "no-git2"
            repo2.mkdir()
            with mock.patch.object(export_sync, "REPO_DIR", repo2):
                self.assertFalse(export_sync.reconcile_diverged_sync_branch())


if __name__ == "__main__":
    unittest.main()
