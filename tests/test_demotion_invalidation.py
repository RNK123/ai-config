#!/usr/bin/env python3
"""Data-driven model demotions must self-invalidate on catalog/score/TTL changes."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "free-router" / "src"))

import symbiosis  # noqa: E402


HY4 = "opencode-go/hy4-flash"


def _catalog(name: str, **extra) -> dict:
    meta = {
        "name": name,
        "tier": "eco",
        "cost_in": 0.07,
        "cost_out": 0.281,
        "turns_5h": 18832,
        "monthly_go_usd": 100.0,
        "ctx": 1048576,
        "canonical_id": "hy4-flash",
    }
    meta.update(extra)
    return {"go_models": {"hy4-flash": meta}}


class DemotionInvalidationTests(unittest.TestCase):
    def test_default_hardcoded_demotions_are_empty(self) -> None:
        self.assertEqual(symbiosis.DEFAULT_DEMOTED_GO_MODELS, frozenset())
        self.assertNotIn(HY4, symbiosis.DEFAULT_DEMOTED_GO_MODELS)

    def test_name_change_or_score_recovery_clears_demotion(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "model-demotions.json"
            now = 1_800_000_000.0
            catalog = _catalog("Hy4 flash")
            profiles = {
                HY4: {
                    "overall": 0.22,
                    "samples": 4,
                    "status": "healthy",
                    "pub_matched": True,
                }
            }
            pub_scores = {HY4: {"matched": True, "pub_coding": 0.22, "pub_general": 0.21}}

            demoted = symbiosis.parse_demoted_models(
                catalog=catalog,
                profiles=profiles,
                pub_scores=pub_scores,
                now=now,
                state_path=state_path,
                persist=True,
            )
            self.assertIn(HY4, demoted)
            stored = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(stored["models"][HY4]["name"], "Hy4 flash")
            self.assertTrue(stored["models"][HY4]["metadata_hash"])
            self.assertEqual(stored["models"][HY4]["demoted_at"], now)

            upgraded = _catalog("Hy4.1 flash")
            after_upgrade = symbiosis.parse_demoted_models(
                catalog=upgraded,
                profiles=profiles,
                pub_scores=pub_scores,
                now=now + 60,
                state_path=state_path,
                persist=True,
            )
            # Silent in-place upgrade must clear the stale penalty even if the
            # previous weak score is still on disk; the next probe can re-score.
            self.assertNotIn(HY4, after_upgrade)

            # Re-demote on the upgraded catalog after a fresh weak probe, then recover.
            still_weak = {
                HY4: {
                    "overall": 0.22,
                    "samples": 5,
                    "status": "healthy",
                    "pub_matched": True,
                }
            }
            redemoted = symbiosis.parse_demoted_models(
                catalog=upgraded,
                profiles=still_weak,
                pub_scores={HY4: {"matched": True, "pub_coding": 0.22}},
                now=now + 120,
                state_path=state_path,
                persist=True,
            )
            self.assertIn(HY4, redemoted)
            recovered = {
                HY4: {
                    "overall": 0.91,
                    "samples": 6,
                    "status": "healthy",
                    "pub_matched": True,
                }
            }
            after_recovery = symbiosis.parse_demoted_models(
                catalog=upgraded,
                profiles=recovered,
                pub_scores={HY4: {"matched": True, "pub_coding": 0.88, "pub_general": 0.90}},
                now=now + 180,
                state_path=state_path,
                persist=True,
            )
            self.assertNotIn(HY4, after_recovery)

    def test_ttl_clears_demotion_for_clean_reprobe(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "model-demotions.json"
            now = 1_800_000_000.0
            catalog = _catalog("Hy4 flash")
            profiles = {HY4: {"overall": 0.18, "samples": 4, "pub_matched": True}}
            pub_scores = {HY4: {"matched": True, "pub_general": 0.18}}
            self.assertIn(
                HY4,
                symbiosis.parse_demoted_models(
                    catalog=catalog,
                    profiles=profiles,
                    pub_scores=pub_scores,
                    now=now,
                    state_path=state_path,
                ),
            )
            after_ttl = symbiosis.parse_demoted_models(
                catalog=catalog,
                profiles=profiles,
                pub_scores=pub_scores,
                now=now + symbiosis.DEMOTION_TTL_S + 1,
                state_path=state_path,
            )
            self.assertNotIn(HY4, after_ttl)

    def test_user_override_still_applies(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "model-demotions.json"
            demoted = symbiosis.parse_demoted_models(
                {"DEEPSEEK_DEMOTED_MODELS": "opencode-go/qwen3.8-flash"},
                catalog=_catalog("Hy4 flash"),
                state_path=state_path,
                persist=False,
            )
            self.assertIn("opencode-go/qwen3.8-flash", demoted)
            self.assertNotIn(HY4, demoted)


if __name__ == "__main__":
    unittest.main()
