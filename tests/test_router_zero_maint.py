import sys
import unittest
import tempfile
import json
import os
import time
from pathlib import Path
from unittest.mock import patch, MagicMock, ANY

# Setup path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'free-router' / 'src'))

# Imports (assuming modules exist in free-router/src)
try:
    import server
    import bench
    import optimize
except ImportError:
    pass

class TestPhase2Fixes(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp_dir.name)

    def tearDown(self):
        self.tmp_dir.cleanup()

    # 1. server._tail_text_file
    def test_server_tail_text_file_truncation(self):
        # Create a large temp file > 4KB
        fpath = self.tmp_path / "large_temp.txt"
        with open(fpath, "w", encoding="utf-8") as f:
            for i in range(500):
                f.write(f"Line {i} content data here\n")
        
        # Test tail
        from server import _tail_text_file
        # Test with max_bytes=1024, max_lines=5.
        # Signature: _tail_text_file(path, max_lines=..., *, max_bytes=65536)
        # Returns str (newline-joined)
        res = _tail_text_file(fpath, max_lines=5, max_bytes=1024)
        
        lines = res.splitlines()
        self.assertTrue(len(lines) <= 5)
        for line in lines:
            self.assertIn("Line", line)

    # 2. bench.load_free_targets
    @patch.object(bench, 'OPENCODE_JSON', Path("nonexistent.json"))
    def test_bench_load_free_targets_nonexistent(self):
        self.assertEqual(bench.load_free_targets(), ({}, {}))

    @patch.object(bench, 'OPENCODE_JSON', Path("bad.json"))
    def test_bench_load_free_targets_invalid(self):
        bad_json = Path("bad.json")
        bad_json.write_text("not json")
        try:
            self.assertEqual(bench.load_free_targets(), ({}, {}))
        finally:
            if bad_json.exists():
                bad_json.unlink()

    # 3. optimize.maintenance_lock
    def test_optimize_maintenance_lock_unlinks_legacy(self):
        # Setup: lock_dir / .maintenance.lock (dir), lock_dir / maintenance.lock (legacy)
        lock_dir = self.tmp_path / "lockdir"
        lock_dir.mkdir()
        legacy_lock = lock_dir / "maintenance.lock"
        legacy_lock.touch()
        
        new_lock = lock_dir / ".maintenance.lock"
        
        with patch.object(optimize, 'MAINT_LOCK_PATH', new_lock):
            with optimize.maintenance_lock():
                self.assertFalse(legacy_lock.exists())

    # 4. test_optimize_provider_402_promotes_to_hard_dead
    def test_optimize_provider_402_promotes_to_hard_dead(self):
        from optimize import compute_rolling_profiles
        history = {
            "runs": [
                {
                    "timestamp": "2026-12-27T00:00:00Z",
                    "models": {
                        "apinex/model-a": {"errors": ["http_402: Top up at least $7"], "ok_tasks": 0, "overall": 0.0},
                        "apinex/model-b": {"errors": ["http_402"], "ok_tasks": 0, "overall": 0.0},
                        "opencode-go/model-c": {"errors": [], "ok_tasks": 4, "overall": 1.0, "coding": 1.0, "clean_rate": 1.0},
                    },
                }
            ]
        }
        profiles = compute_rolling_profiles(history)
        self.assertEqual(profiles["apinex/model-a"]["status"], "hard_dead")
        self.assertEqual(profiles["apinex/model-b"]["status"], "hard_dead")
        self.assertEqual(profiles["opencode-go/model-c"]["status"], "healthy")

    # 5. test_optimize_zen_dynamic_metadata_precedence
    def test_optimize_zen_dynamic_metadata_precedence(self):
        import opencode_catalog
        from optimize import _build_model_metadata
        with patch.object(
            opencode_catalog,
            "get_zen_free_metadata",
            return_value={"opencode/muse-ember-1.1-free": {"ctx": 512000, "vision": False}},
        ):
            meta = _build_model_metadata(
                {"provider": {}},
                {},
                ["opencode/muse-ember-1.1-free"],
                allowed_zen={"opencode/muse-ember-1.1-free"},
            )
        self.assertEqual(meta["opencode/muse-ember-1.1-free"]["ctx"], 512000)
        self.assertEqual(meta["opencode/muse-ember-1.1-free"]["vision"], False)

    # 6. benchmarks._safe_float non-finite rejection
    def test_benchmarks_safe_float_rejects_nonfinite(self):
        import benchmarks
        for bad in ('inf', '-inf', 'nan', float('inf'), float('-inf'), float('nan'), None, 'bad'):
            self.assertEqual(benchmarks._safe_float(bad, 0.25), 0.25, repr(bad))
        for good, expected in (('1.5', 1.5), (42, 42.0), ('-0.25', -0.25), (0, 0.0)):
            self.assertEqual(benchmarks._safe_float(good, 0.25), expected)

    # 7. symbiosis._state_file_lock shared -> exclusive upgrade
    def test_symbiosis_state_file_lock_upgrades_shared_to_exclusive(self):
        import fcntl
        import symbiosis
        target = self.tmp_path / 'state.json'
        lock_path = target.parent / '.state.json.lock'

        def probe(lock_op):
            fd = os.open(str(lock_path), os.O_RDONLY)
            try:
                fcntl.flock(fd, lock_op)
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)

        with patch.object(symbiosis, 'common', None):
            with symbiosis._state_file_lock(target, shared=True):
                probe(fcntl.LOCK_SH | fcntl.LOCK_NB)
                with symbiosis._state_file_lock(target, shared=False):
                    with self.assertRaises(BlockingIOError):
                        probe(fcntl.LOCK_EX | fcntl.LOCK_NB)
            # Outermost exit released the upgraded exclusive lock.
            probe(fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_heal_opencode_agents_prefers_non_zen_renewing_free_when_go_active(self):
        import optimize
        opencode_data = {
            "model": "opencode-go/deepseek-v4.1-flash",
            "agents": {"vision": {"model": "infron/deepseek/deepseek-v4.1-flash:free"}},
            "provider": {},
        }
        meta = {
            "infron/deepseek/deepseek-v4.1-flash:free": {"provider": "infron", "id": "deepseek/deepseek-v4.1-flash:free", "ctx": 1000000, "vision": True, "uncensored": False, "paid": False},
            "opencode/muse-ember-1.1-free": {"provider": "opencode", "id": "muse-ember-1.1-free", "ctx": 1000000, "vision": True, "uncensored": False, "paid": False},
            # BUCKET_SECONDARY_FREE must NOT be picked when BUCKET_RENEWING_FREE exists
            "gemini/gemini-3.1-flash-lite-preview": {"provider": "gemini", "id": "gemini-3.1-flash-lite-preview", "ctx": 1000000, "vision": True, "uncensored": False, "paid": False},
            # Non-Zen BUCKET_RENEWING_FREE vision model must beat both secondary-free and Zen
            "requesty/nvidia/nemotron-3-nano-omni-30b-a3b-reasoning": {"provider": "requesty", "id": "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning", "ctx": 1000000, "vision": True, "uncensored": False, "paid": False},
        }
        profiles = {
            "infron/deepseek/deepseek-v4.1-flash:free": {"overall": 0.2, "coding": 0.2, "agent": 0.2, "analyze": 0.2, "avg_latency_s": 5.0, "consecutive_failures": 2, "latest_ok": False, "status": "unhealthy", "runtime_degraded": True},
            "opencode/muse-ember-1.1-free": {"overall": 0.95, "coding": 0.95, "agent": 0.9, "analyze": 0.9, "avg_latency_s": 4.0, "consecutive_failures": 0, "latest_ok": True, "status": "healthy"},
            "gemini/gemini-3.1-flash-lite-preview": {"overall": 0.99, "coding": 0.99, "agent": 0.99, "analyze": 0.99, "avg_latency_s": 2.0, "consecutive_failures": 0, "latest_ok": True, "status": "healthy"},
            "requesty/nvidia/nemotron-3-nano-omni-30b-a3b-reasoning": {"overall": 0.85, "coding": 0.85, "agent": 0.8, "analyze": 0.8, "avg_latency_s": 6.0, "consecutive_failures": 0, "latest_ok": True, "status": "healthy"},
        }
        changes = optimize._heal_opencode_agents(
            opencode_data,
            meta,
            profiles,
            zen_models=["opencode/muse-ember-1.1-free"],
            dry_run=False,
            go_models=["opencode-go/deepseek-v4.1-flash", "opencode-go/muse-ember-1.1", "opencode-go/subq-savant-1.5"],
        )
        self.assertTrue(any("agents.vision" in c for c in changes), changes)
        self.assertEqual(
            opencode_data["agents"]["vision"]["model"],
            "requesty/nvidia/nemotron-3-nano-omni-30b-a3b-reasoning",
        )


if __name__ == '__main__':
    unittest.main()

