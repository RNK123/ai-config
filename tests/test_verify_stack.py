#!/usr/bin/env python3
"""Regression tests for verify-stack live OpenCode model invariants."""

from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "free-router" / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import policy  # noqa: E402

TEMPLATE_JSON = REPO_ROOT / "opencode" / "opencode.json.template"


def _load_verify_stack():
    path = REPO_ROOT / "scripts" / "verify-stack.py"
    spec = importlib.util.spec_from_file_location("verify_stack", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules["verify_stack"] = module
    spec.loader.exec_module(module)
    return module


verify_stack = _load_verify_stack()


def _base_config() -> dict:
    return {
        "model": "opencode-go/beam-contributor",
        "agents": {
            "reviewer": {"model": "opencode-go/deepseek-v4.1-flash"},
            "architect": {"model": "opencode-go/kimi-k3.2-flash"},
            "boss": {"model": "opencode-go/kimi-k3.1-pro"},
            "mega": {"model": "opencode-go/deepseek-v4.1-flash"},
            "worker": {"model": "opencode-go/beam-contributor"},
            "general": {"model": "opencode-go/beam-contributor"},
            "fast": {"model": "opencode-go/iceman-contributor-free"},
            "explore": {"model": "opencode-go/iceman-contributor-free"},
            "compaction": {"model": "opencode-go/beam-contributor"},
            "summarizer": {"model": "opencode-go/beam-contributor"},
            "vision": {"model": "opencode/hy4-flash-free"},
            "uncensored": {"model": "routeway/gemma-4-26b-a4b-it-chimerax:free"},
        },
    }


class VerifyStackOpencodeModelInvariantTests(unittest.TestCase):
    def test_template_defaults_satisfy_live_model_invariants(self) -> None:
        template = json.loads(TEMPLATE_JSON.read_text(encoding="utf-8"))
        self.assertEqual(verify_stack.opencode_model_invariant_errors(policy, template), [])

    def test_high_stakes_agents_may_use_metered_go_eco_or_pro(self) -> None:
        errors = verify_stack.opencode_model_invariant_errors(policy, _base_config())
        self.assertEqual(errors, [])

    def test_high_stakes_agents_may_fall_back_to_renewing_free(self) -> None:
        oc = _base_config()
        for role in verify_stack.HIGH_STAKES_METERED_AGENTS:
            oc["agents"][role]["model"] = "inferaft/deepseek-v4.1-flash"
        self.assertEqual(verify_stack.opencode_model_invariant_errors(policy, oc), [])

    def test_high_stakes_agents_reject_paid_openrouter(self) -> None:
        oc = _base_config()
        paid = "openrouter/anthropic/claude-haiku-5.5"
        for role in verify_stack.HIGH_STAKES_METERED_AGENTS:
            oc["agents"][role]["model"] = paid
        errors = verify_stack.opencode_model_invariant_errors(policy, oc)
        self.assertEqual(len(errors), 4)
        for role in verify_stack.HIGH_STAKES_METERED_AGENTS:
            self.assertTrue(
                any(f"agents.{role}.model={paid}" in err for err in errors),
                errors,
            )

    def test_default_model_and_high_volume_agents_stay_renewing_free(self) -> None:
        oc = _base_config()
        oc["model"] = "opencode-go/deepseek-v4.1-flash"
        oc["agents"]["worker"]["model"] = "opencode-go/kimi-k3.1-pro"
        oc["agents"]["general"]["model"] = "opencode-go/deepseek-v4.1-flash"
        errors = verify_stack.opencode_model_invariant_errors(policy, oc)
        self.assertTrue(any(err.startswith("opencode.json model=") for err in errors), errors)
        self.assertTrue(any("agents.worker.model=" in err for err in errors), errors)
        self.assertTrue(any("agents.general.model=" in err for err in errors), errors)
        for role in ("fast", "explore", "compaction", "summarizer", "vision", "uncensored"):
            self.assertFalse(any(f"agents.{role}.model=" in err for err in errors), errors)

    def test_unknown_agent_role_rejects_metered_and_allows_renewing_free(self) -> None:
        oc = _base_config()
        oc["agents"]["custom_role"] = {"model": "openrouter/anthropic/claude-haiku-5.5"}
        errors = verify_stack.opencode_model_invariant_errors(policy, oc)
        self.assertTrue(any("agents.custom_role.model=" in err for err in errors), errors)

        oc["agents"]["custom_role"] = {"model": "opencode-go/beam-contributor"}
        self.assertEqual(verify_stack.opencode_model_invariant_errors(policy, oc), [])

    def test_empty_dynamic_routes_json_fails_live_config_check(self) -> None:
        import tempfile
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp)
            fr_dir = fake_home / ".gemini" / "config" / "free-router"
            fr_dir.mkdir(parents=True)
            (fake_home / ".gemini" / "config" / "free-router.env").write_text(
                "OPENCODE_PRIMARY_MODELS=opencode-go/beam-contributor\n",
                encoding="utf-8",
            )
            (fr_dir / "dynamic-routes.json").write_text("{}", encoding="utf-8")
            with mock.patch.object(verify_stack, "HOME", fake_home):
                result = verify_stack.check_live_config(policy, None)
            self.assertEqual(result.status, "FAIL")
            self.assertTrue(any("free_routes missing or empty" in e for e in result.errors), result.errors)
            self.assertTrue(
                any("builtin_agent_defaults missing or empty" in e for e in result.errors),
                result.errors,
            )

    def test_systemctl_timeout_is_caught_into_errors(self) -> None:
        import subprocess
        import tempfile
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp)
            with (
                mock.patch.object(verify_stack, "HOME", fake_home),
                mock.patch.object(verify_stack.shutil, "which", return_value="/usr/bin/systemctl"),
                mock.patch.object(
                    verify_stack.subprocess,
                    "run",
                    side_effect=subprocess.TimeoutExpired(cmd=["systemctl"], timeout=10),
                ),
            ):
                result = verify_stack.check_security_and_timers()
            self.assertEqual(result.status, "FAIL")
            self.assertTrue(any("timed out" in e for e in result.errors), result.errors)


if __name__ == "__main__":
    unittest.main()
