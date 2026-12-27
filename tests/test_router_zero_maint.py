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

if __name__ == '__main__':
    unittest.main()
