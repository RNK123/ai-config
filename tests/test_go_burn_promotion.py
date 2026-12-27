import sys
import unittest
from unittest.mock import patch
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "free-router" / "src"))

import router
import symbiosis
import opencode_catalog


def mock_get_go_model_info(model_id):
    if model_id.startswith("opencode-go/eco-"):
        return {"id": model_id, "tier": "eco"}
    elif model_id.startswith("opencode-go/pro-"):
        return {"id": model_id, "tier": "pro"}
    elif model_id == "opencode-go/rev-1":
        return {"id": "rev-1", "tier": "reviewer"}
    elif model_id == "opencode-go/heavy-1":
        return {"id": "heavy-1", "tier": "heavy"}
    elif model_id == "opencode-go/beam-contributor":
        return {"id": "beam-contributor", "tier": "off_quota"}
    return None


class TestGoBurnPromotionAndRuntimeHealth(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.state_path = Path(self.temp_dir.name) / "state.json"
        self.lock_path = Path(self.temp_dir.name) / "lock"
        
        self.catalog_patcher = patch.object(opencode_catalog, "get_go_model_info", side_effect=mock_get_go_model_info)
        self.peak_patcher = patch.object(opencode_catalog, "get_go_peak_multiplier", return_value=1.0)
        self.catalog_patcher.start()
        self.peak_patcher.start()

    def tearDown(self):
        self.catalog_patcher.stop()
        self.peak_patcher.stop()
        self.temp_dir.cleanup()

    def test_burn_mode_promotes_eco_ahead_and_pro_at_normal_never_heavy_or_reviewer(self):
        now = 1798346000.0
        q_snap = {
            "mode": "burn",
            "fetched_at": now - 60,
            "reason": "weekly resets in 19h with 85% left",
            "rate_limited": False,
            "pace_limited": False,
            "rolling": {"percent": 10.0, "hours_left": 4.0, "status": "ok"},
            "weekly": {"percent": 15.0, "hours_left": 19.0, "status": "ok"},
            "monthly": {"percent": 7.0, "hours_left": 620.0, "status": "ok"}
        }
        all_models = [
            "opencode-go/eco-1", "opencode-go/eco-2", "opencode-go/eco-3", "opencode-go/eco-4", "opencode-go/eco-5",
            "opencode-go/pro-1", "opencode-go/pro-2", "opencode-go/pro-3",
            "opencode-go/rev-1", "opencode-go/heavy-1"
        ]
        plan, claimed = router.plan_and_claim_first(
            ["groq/m1"], all_models,
            state_path=self.state_path, lock_path=self.lock_path,
            now=now, quota_snapshot={"opencode_go": q_snap}, oc_providers={}
        )
        self.assertEqual(claimed, "opencode-go/eco-1")
        primaries = [lbl for lbl, is_prim, _ in plan if is_prim]
        for m in ["opencode-go/eco-1", "opencode-go/eco-2", "opencode-go/eco-3", "opencode-go/eco-4", "opencode-go/pro-1", "opencode-go/pro-2", "groq/m1"]:
            self.assertIn(m, primaries)
        for m in ["opencode-go/eco-5", "opencode-go/pro-3", "opencode-go/rev-1", "opencode-go/heavy-1"]:
            self.assertNotIn(m, primaries)

    def test_burn_heavy_promotes_pro_ahead_of_normal_but_still_never_heavy(self):
        now = 1798346000.0
        q_snap = {
            "mode": "burn_heavy",
            "fetched_at": now - 60,
            "reason": "heavy burn",
            "rate_limited": False,
            "pace_limited": False,
            "rolling": {"percent": 20.0, "hours_left": 3.0, "status": "ok"},
            "weekly": {"percent": 20.0, "hours_left": 10.0, "status": "ok"},
            "monthly": {"percent": 10.0, "hours_left": 30.0, "status": "ok"}
        }
        all_models = ["opencode-go/pro-1", "opencode-go/heavy-1", "opencode-go/rev-1"]
        plan, claimed = router.plan_and_claim_first(
            ["groq/m1"], all_models,
            state_path=self.state_path, lock_path=self.lock_path,
            now=now, quota_snapshot={"opencode_go": q_snap}, oc_providers={}
        )
        self.assertEqual(claimed, "opencode-go/pro-1")
        primaries = [lbl for lbl, is_prim, _ in plan if is_prim]
        self.assertNotIn("opencode-go/heavy-1", primaries)
        self.assertNotIn("opencode-go/rev-1", primaries)

    def test_monthly_safety_guards_block_promotion(self):
        now = 1798346000.0
        base_snap = {
            "mode": "burn",
            "fetched_at": now - 60,
            "reason": "ok",
            "rate_limited": False,
            "pace_limited": False,
            "rolling": {"percent": 10.0, "hours_left": 4.0, "status": "ok"},
            "weekly": {"percent": 15.0, "hours_left": 19.0, "status": "ok"},
            "monthly": {"percent": 7.0, "hours_left": 620.0, "status": "ok"}
        }

        cases = [
            ("a", {**base_snap, "monthly": {"percent": 30.0, "hours_left": 600.0, "status": "ok"}}),
            ("b", {**base_snap, "rolling": {"percent": 65.0, "hours_left": 3.0, "status": "ok"}}),
            ("c", {**base_snap, "monthly": {"percent": 89.0, "hours_left": 100.0, "status": "ok"}}),
            ("d", base_snap),
            ("e", {**base_snap, "fetched_at": now - 7300.0}),
            ("f", {**base_snap, "mode": "conserve"})
        ]

        for code, snap in cases:
            with self.subTest(case=code):
                sp = self.state_path.with_name(f"state_{code}.json")
                lp = self.lock_path.with_name(f"lock_{code}")
                
                if code == 'd':
                    with patch.object(opencode_catalog, "get_go_peak_multiplier", return_value=2.0):
                        plan, _ = router.plan_and_claim_first(
                            ["groq/m1"], ["opencode-go/eco-1", "opencode-go/pro-1"],
                            state_path=sp, lock_path=lp, now=now, quota_snapshot={"opencode_go": snap}, oc_providers={}
                        )
                else:
                    plan, _ = router.plan_and_claim_first(
                        ["groq/m1"], ["opencode-go/eco-1", "opencode-go/pro-1"],
                        state_path=sp, lock_path=lp, now=now, quota_snapshot={"opencode_go": snap}, oc_providers={}
                    )
                
                primaries = [lbl for lbl, is_prim, _ in plan if is_prim]
                self.assertNotIn("opencode-go/eco-1", primaries)
                self.assertNotIn("opencode-go/pro-1", primaries)

    def test_normal_mode_gentle_eco_rotation_only_when_deep_monthly_and_weekly_surplus(self):
        now = 1798346000.0
        q_snap = {
            "mode": "normal",
            "fetched_at": now - 60,
            "reason": "normal",
            "rate_limited": False,
            "pace_limited": False,
            "rolling": {"percent": 20.0, "hours_left": 3.0, "status": "ok"},
            "weekly": {"percent": 10.0, "hours_left": 100.0, "status": "ok"},
            "monthly": {"percent": 10.0, "hours_left": 500.0, "status": "ok"}
        }
        plan, claimed = router.plan_and_claim_first(
            ["groq/m1"], ["opencode-go/eco-1", "opencode-go/pro-1"],
            state_path=self.state_path, lock_path=self.lock_path,
            now=now, quota_snapshot={"opencode_go": q_snap}, oc_providers={}
        )
        self.assertEqual(claimed, "groq/m1")
        primaries = [lbl for lbl, is_prim, _ in plan if is_prim]
        self.assertIn("opencode-go/eco-1", primaries)
        self.assertNotIn("opencode-go/pro-1", primaries)

        q_snap["monthly"]["percent"] = 28.0
        sp2 = self.state_path.with_name("state_2.json")
        lp2 = self.lock_path.with_name("lock_2")
        plan2, _ = router.plan_and_claim_first(
            ["groq/m1"], ["opencode-go/eco-1", "opencode-go/pro-1"],
            state_path=sp2, lock_path=lp2, now=now, quota_snapshot={"opencode_go": q_snap}, oc_providers={}
        )
        primaries2 = [lbl for lbl, is_prim, _ in plan2 if is_prim]
        self.assertNotIn("opencode-go/eco-1", primaries2)

    def test_runtime_health_flags_three_of_three_zero_ok_as_degraded(self):
        mult, degraded_flag, *_ = symbiosis._evaluate_runtime_health({"ok": 0, "err": 3, "total": 3, "err_rate": 1.0, "fail_streak": 0})
        self.assertTrue(degraded_flag)
        self.assertLessEqual(mult, 0.45)

        _, degraded2, *_ = symbiosis._evaluate_runtime_health({"ok": 1, "err": 2, "total": 3, "err_rate": 0.6667, "fail_streak": 0})
        self.assertFalse(degraded2)

        _, degraded3, *_ = symbiosis._evaluate_runtime_health({"ok": 0, "err": 2, "total": 2, "err_rate": 1.0, "fail_streak": 0})
        self.assertFalse(degraded3)


if __name__ == "__main__":
    unittest.main()
