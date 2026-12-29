import importlib.util, json, os, subprocess, sys, tempfile, time, unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "bin" / "agy-disk-cleanup"
EXPORT_SYNC = ROOT / "scripts" / "export-sync.py"
TEMPLATE = ROOT / "opencode" / "opencode.json.template"
SERVICE = ROOT / "systemd" / "agy-disk-cleanup.service"

def run_cleanup(env, dry=False):
    cmd = [str(BIN)] + (["--dry-run"] if dry else [])
    return subprocess.run(cmd, env=env, capture_output=True, text=True)

def make_env(tmp):
    agy = Path(tmp) / "agy"
    oc = Path(tmp) / "oc"
    stamp = Path(tmp) / "stamp"
    agy.mkdir(); oc.mkdir(); stamp.mkdir()
    env = dict(os.environ)
    env.update({"AGY_DATA_DIR": str(agy), "OPENCODE_DATA_DIR": str(oc),
                "STAMP_DIR": str(stamp), "AGY_BIN": "/bin/true",
                "SCRATCH_RETENTION_DAYS": "7", "TASK_LOG_RETENTION_DAYS": "3",
                "TASK_LOG_MAX_BYTES": "100", "STEPS_RETENTION_DAYS": "14",
                "OPENCODE_BAK_RETENTION_DAYS": "3", "ACTIVE_SESSION_GRACE_HOURS": "24",
                "BACKUP_RETENTION_DAYS": "7"})
    return env, agy, oc

class TestAgyDiskCleanup(unittest.TestCase):
    def test_dry_run_leaves_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            env, agy, oc = make_env(tmp)
            (agy/"brain"/"old"/"scratch").mkdir(parents=True)
            f = agy/"brain"/"old"/"scratch"/"x.txt"
            f.write_text("hi")
            old = time.time()-10*86400
            os.utime(f, (old, old))
            r = run_cleanup(env, dry=True)
            self.assertEqual(r.returncode, 0)
            self.assertTrue(f.exists())
            self.assertIn("[DRY-RUN]", r.stdout)

    def test_real_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            env, agy, oc = make_env(tmp)
            brain = agy/"brain"
            old = brain/"old"; active = brain/"active"
            for s in (old, active):
                (s/"scratch").mkdir(parents=True)
                (s/".system_generated"/"tasks").mkdir(parents=True)
                (s/".system_generated"/"steps").mkdir(parents=True)
            # old scratch file old
            f_old = old/"scratch"/"old.txt"; f_old.write_text("x"*5)
            os.utime(f_old, (time.time()-10*86400, time.time()-10*86400))
            # recent scratch
            f_rec = old/"scratch"/"recent.txt"; f_rec.write_text("x")
            # old session transcript backdated 20 days
            (old/".system_generated"/"logs").mkdir(parents=True)
            t_old = old/".system_generated"/"logs"/"transcript.jsonl"; t_old.write_text("{}")
            os.utime(t_old, (time.time()-20*86400, time.time()-20*86400))
            # active session scratch (transcript touched recently)
            (active/".system_generated"/"logs").mkdir(parents=True)
            t = active/".system_generated"/"logs"/"transcript.jsonl"; t.write_text("{}")
            af = active/"scratch"/"a.txt"; af.write_text("x")
            os.utime(af, (time.time()-10*86400, time.time()-10*86400))
            # task logs
            big = old/".system_generated"/"tasks"/"big.log"; big.write_text("x"*200)
            os.utime(big, (time.time()-5*86400, time.time()-5*86400))
            small = old/".system_generated"/"tasks"/"small.log"; small.write_text("x")
            os.utime(small, (time.time()-5*86400, time.time()-5*86400))
            # steps old
            step = old/".system_generated"/"steps"/"s.txt"; step.write_text("x")
            os.utime(step, (time.time()-20*86400, time.time()-20*86400))
            # symlink preserve
            link = old/"scratch"/"link.txt"
            target = Path(tmp)/"outside"; target.write_text("secret")
            link.symlink_to(target)
            # opencode baks
            db = oc/"opencode.db"; db.write_text("db")
            wal = oc/"opencode.db-wal"; wal.write_text("wal")
            baks = []
            for i in range(3):
                b = oc/f"opencode.db.bak-{i}"; b.write_text("bak"); baks.append(b)
                os.utime(b, (time.time()-(i+5)*86400, time.time()-(i+5)*86400))
            # newest bak should be kept
            newest = oc/"opencode.db.bak-newest"; newest.write_text("new")
            os.utime(newest, (time.time(), time.time()))
            r = run_cleanup(env)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertFalse(f_old.exists())
            self.assertTrue(f_rec.exists())
            self.assertTrue(af.exists())
            self.assertFalse(big.exists())
            self.assertTrue(small.exists())
            self.assertFalse(step.exists())
            self.assertTrue(link.exists() and link.is_symlink())
            self.assertTrue(target.exists())
            self.assertTrue(db.exists() and wal.exists())
            # only newest bak kept among old? spec: keep single newest bak, delete older >3d
            self.assertTrue(newest.exists())
            # at least old baks removed
            self.assertFalse(baks[0].exists() or baks[1].exists() or baks[2].exists())

class TestTemplate(unittest.TestCase):
    def test_template(self):
        data = json.loads(TEMPLATE.read_text())
        self.assertTrue(data["compaction"]["background"])
        models = data["provider"]["apinex"]["models"]
        active = [m for m in models.values() if isinstance(m, dict) and m.get("status") != "deprecated"]
        self.assertGreater(len(active), 0, "apinex should keep active non-deprecated models")
        for mid, m in models.items():
            if isinstance(m, dict) and m.get("status") == "deprecated":
                self.assertEqual(set(m.keys()), {"status"}, f"deprecated tombstone {mid} should not retain stale keys")

class TestExportSync(unittest.TestCase):
    def test_preflight(self):
        spec = importlib.util.spec_from_file_location("es", EXPORT_SYNC)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        def fake_git(*args, **kwargs):
            if args and args[0] == "rev-parse":
                return subprocess.CompletedProcess(["git"], 0, stdout="main\n", stderr="")
            return subprocess.CompletedProcess(["git"], 0, stdout="", stderr="")
        with patch.object(mod, "git", side_effect=fake_git), \
             patch.object(mod, "_git_path_exists", return_value=False):
            with patch.object(mod, "_unpushed_non_sync_commit_count", return_value=2):
                reason, is_err = mod._git_preflight_status(allow_dirty=False, allow_ahead=False)
                self.assertIsNotNone(reason)
                self.assertIn("unpushed non-sync", reason)
                self.assertFalse(is_err)
            with patch.object(mod, "_unpushed_non_sync_commit_count", return_value=0):
                reason, is_err = mod._git_preflight_status(allow_dirty=False, allow_ahead=False)
                self.assertIsNone(reason)
                self.assertFalse(is_err)
            with patch.object(mod, "_unpushed_non_sync_commit_count", return_value=2):
                reason, is_err = mod._git_preflight_status(allow_dirty=False, allow_ahead=True)
                self.assertIsNone(reason)
                self.assertFalse(is_err)

class TestService(unittest.TestCase):
    def test_service(self):
        text = SERVICE.read_text()
        self.assertIn("OnFailure=ai-config-notify-failure@%n.service", text)
        self.assertIn("MemoryMax=", text)

if __name__ == "__main__":
    unittest.main()
