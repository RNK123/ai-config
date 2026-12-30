#!/usr/bin/env python3
"""Tests for bin/t3-quota (T3 subscription quota reporter)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "bin" / "t3-quota"


def _write_cache(cache_dir: Path, name: str, payload: dict) -> None:
    (cache_dir / f"{name}.json").write_text(json.dumps(payload), encoding="utf-8")


def _fixture_cache_dir(root: Path) -> Path:
    cache_dir = root / "caches"
    cache_dir.mkdir(parents=True, exist_ok=True)
    _write_cache(
        cache_dir,
        "antigravity",
        {
            "status": "ready",
            "auth": {"status": "authenticated"},
            "usageLimits": {
                "checkedAt": "2026-12-30T20:00:00.000Z",
                "windows": [
                    {
                        "id": "session",
                        "label": "Session",
                        "kind": "session",
                        "usedPercent": 99.98,
                        "resetsAt": "2026-12-30T22:00:00.000Z",
                    },
                    {
                        "id": "weekly",
                        "label": "Weekly",
                        "kind": "weekly",
                        "usedPercent": 1.7,
                        "resetsAt": "2027-01-03T14:28:20.000Z",
                    },
                ],
            },
        },
    )
    _write_cache(
        cache_dir,
        "claudeAgent",
        {
            "status": "error",
            "auth": {"status": "unauthenticated"},
            "usageLimits": None,
        },
    )
    _write_cache(
        cache_dir,
        "codex",
        {
            "status": "ready",
            "auth": {"status": "authenticated"},
            "usageLimits": {
                "checkedAt": "2026-12-30T20:00:00.000Z",
                "windows": [
                    {
                        "id": "monthly",
                        "label": "Monthly",
                        "kind": "monthly",
                        "usedPercent": 0,
                        "resetsAt": "2027-01-29T20:02:18.000Z",
                    }
                ],
            },
        },
    )
    _write_cache(
        cache_dir,
        "opencode",
        {
            "status": "ready",
            "auth": {"status": "authenticated"},
            "usageLimits": {
                "checkedAt": "2026-12-30T20:00:00.000Z",
                "windows": [
                    {
                        "id": "go-session",
                        "label": "Go session",
                        "kind": "session",
                        "usedPercent": 0,
                        "resetsAt": "2026-12-31T01:13:18.000Z",
                    },
                    {
                        "id": "go-weekly",
                        "label": "Go weekly",
                        "kind": "weekly",
                        "usedPercent": 42,
                        "resetsAt": "2027-01-04T00:00:00.000Z",
                    },
                    {
                        "id": "go-monthly",
                        "label": "Go monthly",
                        "kind": "monthly",
                        "usedPercent": 38,
                        "resetsAt": "2027-01-22T08:29:02.000Z",
                    },
                ],
            },
        },
    )
    # antigravity_2 and freerouter intentionally missing to test missing handling
    return cache_dir


def _run(*args: str, env: dict[str, str] | None = None, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    e = os.environ.copy()
    if env:
        e.update(env)
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        text=True,
        capture_output=True,
        env=e,
        cwd=str(cwd or REPO_ROOT),
        check=False,
    )


class TestT3Quota(unittest.TestCase):
    def test_human_output_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cache_dir = _fixture_cache_dir(Path(td))
            env = {"T3_QUOTA_CACHE_DIR": str(cache_dir)}

            human = _run(env=env)
            self.assertEqual(human.returncode, 0, human.stderr)
            out = human.stdout
            # remaining % shown
            self.assertIn("% restant", out)
            # unauthenticated handled
            self.assertIn("non connecté", out)
            # warning marker for nearly exhausted window (99.98 used => ~0% remaining)
            self.assertIn("⚠️", out)
            # missing providers handled gracefully
            self.assertIn("données absentes", out)
            # codex 0 used => 100% remaining
            self.assertIn("Codex", out)
            self.assertIn("100% restant", out)
            # hint present
            self.assertIn("Choix conseillé", out)

            js = _run("--json", env=env)
            self.assertEqual(js.returncode, 0, js.stderr)
            payload = json.loads(js.stdout)
            self.assertIn("providers", payload)
            providers = {p["provider"]: p for p in payload["providers"]}
            self.assertEqual(providers["claudeAgent"]["auth_status"], "unauthenticated")
            self.assertEqual(providers["antigravity_2"]["status"], "missing")

            ag = providers["antigravity"]
            self.assertEqual(ag["status"], "ready")
            self.assertEqual(len(ag["windows"]), 2)
            w0 = ag["windows"][0]
            w1 = ag["windows"][1]
            self.assertAlmostEqual(float(w0["remaining_percent"]), 0.02, places=2)
            self.assertAlmostEqual(float(w1["remaining_percent"]), 98.3, places=1)

            codex = providers["codex"]
            self.assertAlmostEqual(float(codex["windows"][0]["remaining_percent"]), 100.0, places=1)

            oc = providers["opencode"]
            rems = [w["remaining_percent"] for w in oc["windows"]]
            self.assertEqual(rems, [100.0, 58.0, 62.0])

    def test_missing_dir_handled_gracefully(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "nope"
            env = {"T3_QUOTA_CACHE_DIR": str(missing)}
            human = _run(env=env)
            self.assertEqual(human.returncode, 0, human.stderr)
            self.assertIn("données absentes", human.stdout)
            self.assertIn("Choix conseillé", human.stdout)

            js = _run("--json", env=env)
            self.assertEqual(js.returncode, 0, js.stderr)
            payload = json.loads(js.stdout)
            self.assertEqual(len(payload["providers"]), 6)
            self.assertTrue(all(p["status"] == "missing" for p in payload["providers"]))

    def test_stale_checked_at_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cache_dir = Path(td) / "caches"
            cache_dir.mkdir()
            _write_cache(
                cache_dir,
                "codex",
                {
                    "status": "ready",
                    "auth": {"status": "authenticated"},
                    "usageLimits": {
                        "checkedAt": "2020-01-01T00:00:00.000Z",
                        "windows": [
                            {"id": "m", "label": "Monthly", "kind": "monthly", "usedPercent": 10, "resetsAt": "2030-01-01T00:00:00.000Z"}
                        ],
                    },
                },
            )
            out = _run(env={"T3_QUOTA_CACHE_DIR": str(cache_dir)})
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn("relevé il y a", out.stdout)


if __name__ == "__main__":
    unittest.main()
