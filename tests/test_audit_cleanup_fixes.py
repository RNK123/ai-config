"""Regression tests for PR #26 fixes, routing hygiene, security redaction, and sync/devtools alignment."""

from __future__ import annotations

import contextlib
import fcntl
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_DIR = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_DIR / "free-router" / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import catalog  # noqa: E402
import optimize  # noqa: E402
import router  # noqa: E402
import server  # noqa: E402


def _load_script(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, REPO_DIR / rel_path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestAuditCleanupFixes(unittest.TestCase):
    def _prof(self, **kwargs):
        base = {
            "coding": 0.9,
            "agent": 0.9,
            "overall": 0.9,
            "clean_rate": 1.0,
            "avg_latency_s": 1.5,
            "latest_ok": True,
            "consecutive_failures": 0,
            "runtime_degraded": False,
            "pub_coding": 0.50,
            "pub_agent": 0.50,
            "pub_reasoning": 0.50,
            "pub_general": 0.50,
            "pub_matched": False,
        }
        base.update(kwargs)
        return base

    def test_unbenchmarked_strong_models_clear_draft_and_agent_primary_gates(self) -> None:
        strong_new = self._prof(coding=0.95, agent=0.95, overall=0.95, clean_rate=1.0, pub_matched=False)
        mediocre_new = self._prof(coding=0.70, agent=0.70, overall=0.70, clean_rate=0.70, pub_matched=False)
        known_weak = self._prof(
            coding=1.0, agent=1.0, overall=1.0, clean_rate=1.0, pub_matched=True, pub_coding=0.25, pub_agent=0.25
        )
        self.assertGreaterEqual(optimize.draft_primary_gate(strong_new), 0.80)
        self.assertGreaterEqual(optimize.agent_primary_gate(strong_new), 0.82)
        self.assertLess(optimize.draft_primary_gate(mediocre_new), 0.80)
        self.assertLess(optimize.agent_primary_gate(mediocre_new), 0.82)
        self.assertLess(optimize.draft_primary_gate(known_weak), 0.80)
        self.assertLess(optimize.agent_primary_gate(known_weak), 0.82)

    def test_catalog_omits_limit_and_synthetic_ctx_tag_when_provider_omits_context(self) -> None:
        meta_no_ctx = catalog._extract_model_meta({"id": "gemini-3.5-flash:free"}, "openrouter")
        self.assertFalse(meta_no_ctx["ctx_explicit"])
        self.assertNotIn("131K", meta_no_ctx["name"])
        self.assertEqual(optimize._extract_explicit_context({"name": meta_no_ctx["name"]}), 0)
        self.assertEqual(
            optimize._infer_model_context("gemini", "gemini-3.5-flash", {"name": meta_no_ctx["name"]}),
            1_000_000,
        )

        meta_with_ctx = catalog._extract_model_meta(
            {"id": "gemini-3.5-flash:free", "context_length": 1_000_000},
            "openrouter",
        )
        self.assertTrue(meta_with_ctx["ctx_explicit"])
        self.assertEqual(meta_with_ctx["ctx"], 1_000_000)
        self.assertIn("1M", meta_with_ctx["name"])

    def test_load_config_blocks_rogue_os_env_routing_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / "free-router.env"
            env_file.write_text("DEEPSEEK_GEMINI_RPM=12\n", encoding="utf-8")
            server._LOAD_CONFIG_CACHE = None
            env_overrides = {
                "DEEPSEEK_CRITIC_PRIMARY": "evil/model",
                "DEEPSEEK_ROGUE_BASE_URL": "https://evil.example/v1",
                "DEEPSEEK_NVIDIA_RPM": "30",
            }
            with (
                mock.patch.object(server, "ENV_PATH", env_file),
                mock.patch.object(server, "_cached_discover_local_provider_keys", return_value={}),
                mock.patch.dict(os.environ, env_overrides, clear=False),
            ):
                cfg = server.load_config()
            self.assertEqual(cfg.get("DEEPSEEK_NVIDIA_RPM"), "30")
            self.assertEqual(cfg.get("DEEPSEEK_GEMINI_RPM"), "12")
            self.assertNotIn("DEEPSEEK_CRITIC_PRIMARY", cfg)
            self.assertNotIn("DEEPSEEK_ROGUE_BASE_URL", cfg)

    def test_redact_secrets_for_external_redacts_live_tokens_without_mutating_input(self) -> None:
        gh_tok = "ghp_" + "A1b2C3d4" * 4
        or_tok = "sk-or-v1-" + "f0e1d2c3" * 3
        pem_blk = "-----BEGIN " + "PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0\n-----END " + "PRIVATE KEY-----"
        cfg_tok = "custom-live-secret-token-987654321"
        normal_code = "def add(a: int, b: int) -> int:\n    return a + b\n"
        orig = [
            {"role": "user", "content": f"tok1={gh_tok}\ntok2={or_tok}\n{pem_blk}\ncfg={cfg_tok}\n{normal_code}"}
        ]
        cleaned, count = server._redact_secrets_for_external(orig, cfg={"DEEPSEEK_TEST_API_KEY": cfg_tok})
        self.assertGreaterEqual(count, 4)
        self.assertIn(gh_tok, orig[0]["content"])
        out_txt = cleaned[0]["content"]
        for secret in (gh_tok, or_tok, cfg_tok, "MIIEvQIBADANBgkqhkiG9w0"):
            self.assertNotIn(secret, out_txt)
        self.assertIn("[REDACTED_SECRET]", out_txt)
        self.assertIn(normal_code, out_txt)

    def test_parse_critic_verdict_and_record_critic_verdict(self) -> None:
        self.assertEqual(server._parse_critic_verdict("Looks solid.\n[VERDICT: PASS]"), "PASS")
        self.assertEqual(server._parse_critic_verdict("Fix bug [verdict: changes_requested]"), "CHANGES_REQUESTED")
        self.assertIsNone(server._parse_critic_verdict("No verdict tag"))

        with tempfile.TemporaryDirectory() as tmp:
            sp = Path(tmp) / "state.json"
            lp = Path(tmp) / "state.lock"
            router.record_critic_verdict("groq/test", "PASS", state_path=sp, lock_path=lp)
            router.record_critic_verdict("groq/test", "CHANGES_REQUESTED", state_path=sp, lock_path=lp)
            data = json.loads(sp.read_text(encoding="utf-8"))
            self.assertEqual(data["stats"]["critic_verdicts"]["pass"], 1)
            self.assertEqual(data["stats"]["critic_verdicts"]["changes_requested"], 1)
            self.assertEqual(data["stats"]["critic_by_model"]["groq/test"]["pass"], 1)
            self.assertEqual(data["stats"]["critic_by_model"]["groq/test"]["changes_requested"], 1)

    def test_call_llm_caps_fallback_network_attempts(self) -> None:
        primaries = [
            (f"https://p{i}.example/v1", "k", f"m{i}", f"prov{i}/m{i}")
            for i in range(10)
        ]
        plan = [(item[3], True, False) for item in primaries]
        cfg = {
            "DEEPSEEK_BACKEND": "openai",
            "DEEPSEEK_MAX_FALLBACK_ATTEMPTS": "3",
            "DEEPSEEK_TOTAL_TIMEOUT": "120",
            "DEEPSEEK_TIMEOUT": "20",
            "DEEPSEEK_TTFT_TIMEOUT": "10",
            "DEEPSEEK_MIN_REMAINING_TIMEOUT": "8",
        }
        calls = 0

        def fake_call(*_args, **_kwargs):
            nonlocal calls
            calls += 1
            raise server.LLMCallError("transient boom", kind="transient")

        @contextlib.contextmanager
        def fake_slot(*_args, **_kwargs):
            yield True

        with (
            mock.patch.object(server, "_resolve_http_pools", return_value=(primaries, [])),
            mock.patch.object(server, "_call_openai_once", side_effect=fake_call),
            mock.patch.object(server, "load_opencode_providers", return_value={}),
            mock.patch.object(server.quota_tracker, "read_quota_snapshot", return_value={}),
            mock.patch.object(server.quota_tracker, "get_learned_provider_caps", return_value={}),
            mock.patch.object(server.smart_router, "plan_and_claim_first", return_value=(plan, plan[0][0])),
            mock.patch.object(server.smart_router, "try_claim_candidate", return_value=True),
            mock.patch.object(server.smart_router, "acquire_provider_slot", side_effect=fake_slot),
            mock.patch.object(server.smart_router, "record_failure"),
            mock.patch.object(server.smart_router, "refund_claim"),
        ):
            with self.assertRaises(RuntimeError) as ctx:
                server.call_llm([{"role": "user", "content": "hi"}], cfg=cfg)
        self.assertEqual(calls, 3)
        self.assertIn("Max fallback attempts (3)", str(ctx.exception))

    def test_export_sync_dry_run_skips_exclusive_lock_and_scan_respects_gitignore(self) -> None:
        es = _load_script("export_sync_audit_test", "scripts/export-sync.py")
        fake_gl = "glpat-" + "AbCdEf12345678901234"
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            (repo / ".gitignore").write_text("ignored_secret.txt\n", encoding="utf-8")
            (repo / "ignored_secret.txt").write_text(f"TOKEN={fake_gl}\n", encoding="utf-8")
            with mock.patch.object(es, "REPO_DIR", repo):
                self.assertEqual(es.scan_repo_for_leaks(set()), [])
                (repo / "tracked_leak.txt").write_text(f"TOKEN={fake_gl}\n", encoding="utf-8")
                findings = es.scan_repo_for_leaks(set())
                self.assertTrue(any("tracked_leak.txt" in f for f in findings), findings)

            lock_path = Path(tmp) / "sync.lock"
            with open(lock_path, "w+", encoding="utf-8") as held:
                fcntl.flock(held, fcntl.LOCK_EX)
                try:
                    @contextlib.contextmanager
                    def noop_lock():
                        yield None

                    with (
                        mock.patch.object(es, "lock_file_path", return_value=lock_path),
                        mock.patch.object(es, "_acquire_shared_maintenance_lock", side_effect=noop_lock),
                        mock.patch.object(es, "collect_live_secrets", return_value=set()),
                        mock.patch.object(es, "build_export_plan", return_value={}),
                        mock.patch.object(es, "scan_plan_for_leaks", return_value=[]),
                        mock.patch.object(es, "scan_repo_for_leaks", return_value=[]),
                        mock.patch.object(es, "compute_dry_run_changes", return_value=[]),
                        mock.patch.object(es, "_unpushed_commit_count", return_value=0),
                        mock.patch.object(sys, "argv", ["export-sync.py", "--dry-run"]),
                    ):
                        rc = es.main()
                    self.assertEqual(rc, 0)
                finally:
                    fcntl.flock(held, fcntl.LOCK_UN)

    def test_verify_stack_enforces_devtools_timeout_alignment(self) -> None:
        vs = _load_script("verify_stack_audit_test", "scripts/verify-stack.py")
        res_ok = vs.check_cross_layer()
        self.assertEqual(res_ok.status, "PASS", res_ok.detail)

        orig_parse = vs._parse_systemd_sec

        def fake_parse(path: Path, key: str):
            if path.name == "ai-config-devtools-update.service" and key == "TimeoutStartSec":
                return 180.0
            return orig_parse(path, key)

        with mock.patch.object(vs, "_parse_systemd_sec", side_effect=fake_parse):
            res_bad = vs.check_cross_layer()
        self.assertEqual(res_bad.status, "FAIL")
        self.assertIn("ai-config-devtools-update.service", " ".join(res_bad.errors))


if __name__ == "__main__":
    unittest.main()
