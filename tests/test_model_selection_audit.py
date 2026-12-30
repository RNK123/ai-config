#!/usr/bin/env python3
"""Regression tests for model selection, cross-tier supersede, 402 quarantine, and role ranking."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "free-router" / "src"))

import symbiosis  # noqa: E402


class ModelSelectionAuditTests(unittest.TestCase):
    def test_generate_dynamic_routes_cross_tier_supersede_and_402_quarantine(self) -> None:
        catalog = {
            "go_models": {
                "beam-contributor": {"tier": "off_quota", "ctx": 1048576, "vision": False, "tools": True},
                "gpt-6-luna": {"tier": "eco", "monthly_go_usd": 15.0, "turns_5h": 1500, "ctx": 1050000, "vision": True, "featured": True},
                "gpt-5.6-luna": {"tier": "pro", "monthly_go_usd": 15.0, "turns_5h": 681, "ctx": 1050000, "vision": True},
                "qwen4-max": {"tier": "reviewer", "monthly_go_usd": 15.0, "turns_5h": 148, "ctx": 1000000, "vision": True},
                "qwen3.8-max": {"tier": "heavy", "monthly_go_usd": 15.0, "turns_5h": 86, "ctx": 1000000, "vision": True},
                "kimi-k3.1-pro": {"tier": "pro", "monthly_go_usd": 60.0, "turns_5h": 300, "ctx": 1048576, "vision": True, "featured": True},
                "kimi-k3.2-flash": {"tier": "pro", "monthly_go_usd": 15.0, "turns_5h": 714, "ctx": 1048576, "vision": True, "featured": True},
                "deepseek-v4.1-flash": {"tier": "eco", "monthly_go_usd": 100.0, "turns_5h": 9523, "ctx": 1000000, "vision": True, "featured": True},
                "muse-ember-1.1": {"tier": "eco", "monthly_go_usd": 60.0, "turns_5h": 10434, "ctx": 1048576, "vision": True},
            }
        }
        meta = {
            "apinex/free/claude-sonnet-4.6": {"provider": "apinex", "id": "free/claude-sonnet-4.6", "ctx": 200000, "vision": False, "uncensored": False, "paid": False},
            "openrouter/google/gemma-4-31b-it:free": {"provider": "openrouter", "id": "google/gemma-4-31b-it:free", "ctx": 262144, "vision": True, "uncensored": False, "paid": False},
            "requesty/nvidia/nemotron-3-ultra-550b-a55b": {"provider": "requesty", "id": "nvidia/nemotron-3-ultra-550b-a55b", "ctx": 1000000, "vision": False, "uncensored": False, "paid": False},
            "gemini/gemini-3.5-flash-lite": {"provider": "gemini", "id": "gemini-3.5-flash-lite", "ctx": 1048576, "vision": True, "uncensored": False, "paid": False},
            "opencode/iceman-free": {"provider": "opencode", "id": "iceman-free", "ctx": 1000000, "vision": False, "uncensored": False, "paid": False},
        }
        profiles = {
            "apinex/free/claude-opus-4.6": {
                "status": "hard_dead",
                "overall": 0.0,
                "consecutive_failures": 2,
                "latest_ok": False,
                "samples": 2,
                "latest_errors": ["http_402:Top up at least $7"],
            },
            "openrouter/google/gemma-4-31b-it:free": {
                "status": "unhealthy",
                "overall": 0.0,
                "consecutive_failures": 2,
                "latest_ok": False,
                "samples": 2,
            },
            "requesty/nvidia/nemotron-3-ultra-550b-a55b": {
                "status": "degraded_temp",
                "overall": 0.0,
                "avg_latency_s": 0.2,
                "consecutive_failures": 1,
                "latest_ok": False,
                "samples": 1,
            },
            "gemini/gemini-3.5-flash-lite": {
                "status": "healthy",
                "overall": 0.93,
                "coding": 0.93,
                "reasoning": 0.90,
                "avg_latency_s": 1.2,
                "consecutive_failures": 0,
                "latest_ok": True,
                "samples": 2,
            },
            "opencode/iceman-free": {
                "status": "degraded_temp",
                "overall": 0.64,
                "reasoning": 1.0,
                "avg_latency_s": 43.3,
                "consecutive_failures": 0,
                "latest_ok": True,
                "samples": 2,
            },
            "opencode-go/kimi-k3.1-pro": {
                "status": "healthy",
                "overall": 1.0,
                "coding": 1.0,
                "reasoning": 1.0,
                "avg_latency_s": 14.6,
                "consecutive_failures": 0,
                "latest_ok": True,
                "samples": 1,
                "pub_matched": True,
                "pub_reasoning": 0.77,
                "pub_coding": 0.75,
            },
            "opencode-go/kimi-k3.2-flash": {
                "status": "healthy",
                "overall": 1.0,
                "coding": 1.0,
                "reasoning": 1.0,
                "avg_latency_s": 14.7,
                "consecutive_failures": 0,
                "latest_ok": True,
                "samples": 1,
                "pub_matched": True,
                "pub_reasoning": 0.77,
                "pub_coding": 0.82,
            },
            "opencode-go/deepseek-v4.1-flash": {
                "status": "healthy",
                "overall": 1.0,
                "coding": 1.0,
                "reasoning": 1.0,
                "avg_latency_s": 20.4,
                "consecutive_failures": 0,
                "latest_ok": True,
                "samples": 1,
                "pub_matched": True,
                "pub_reasoning": 0.66,
                "pub_coding": 0.75,
            },
        }
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "dynamic-routes.json"
            symbiosis.generate_dynamic_routes(
                {},
                meta,
                profiles,
                catalog,
                output_path=out,
                dry_run=False,
                router_state={},
            )
            dr = json.loads(out.read_text(encoding="utf-8"))

        # Cross-tier version supersede drops older pricier siblings
        self.assertNotIn("opencode-go/gpt-5.6-luna", dr["go_pro"])
        self.assertIn("opencode-go/gpt-6-luna", dr["go_eco"])
        self.assertNotIn("opencode-go/qwen3.8-max", dr["go_heavy"])
        self.assertIn("opencode-go/qwen4-max", dr["go_reviewer"])

        # 402-quarantined provider (apinex) and unhealthy/0-score models excluded
        self.assertNotIn("apinex/free/claude-sonnet-4.6", dr["free_routes"])
        self.assertNotIn("openrouter/google/gemma-4-31b-it:free", dr["free_routes"])
        self.assertNotIn("requesty/nvidia/nemotron-3-ultra-550b-a55b", dr["suggestion_pools"]["fast"])

        # High-stakes roles prefer strong Go Pro/Eco over flash-lite or Zen free
        for role in ("boss", "architect", "reviewer"):
            self.assertNotEqual(dr["suggestion_pools"][role][0], "opencode/iceman-free")
            self.assertNotEqual(dr["suggestion_pools"][role][0], "gemini/gemini-3.5-flash-lite")
            self.assertIn(dr["suggestion_pools"][role][0], {"opencode-go/kimi-k3.1-pro", "opencode-go/kimi-k3.2-flash"})


if __name__ == "__main__":
    unittest.main()
