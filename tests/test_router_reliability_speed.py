import contextlib
import json
import os
import signal
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "free-router" / "src"))

import bench  # noqa: E402
import common  # noqa: E402
import optimize  # noqa: E402
import router  # noqa: E402
import server  # noqa: E402


class IsolatedHomeTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.home = Path(self._tmp.name)
        self._home_patch = mock.patch.dict(os.environ, {"HOME": str(self.home)})
        self._home_patch.start()
        self.addCleanup(self._home_patch.stop)

        self.state_dir = self.home / ".gemini" / "config" / "free-router"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.state_path = self.state_dir / "router-state.json"
        self.lock_path = self.state_dir / ".router-state.lock"
        self.oc_cooldowns_path = self.state_dir / "opencode-cooldowns.json"

        self._state_dir_patch = mock.patch.object(router, "STATE_DIR", self.state_dir)
        self._state_path_patch = mock.patch.object(router, "STATE_PATH", self.state_path)
        self._lock_path_patch = mock.patch.object(router, "LOCK_PATH", self.lock_path)
        self._opt_state_dir_patch = mock.patch.object(optimize, "STATE_DIR", self.state_dir)
        self._opt_history_patch = mock.patch.object(optimize, "HISTORY_PATH", self.state_dir / "bench-history.json")
        self._p1 = self._state_dir_patch.start()
        self._p2 = self._state_path_patch.start()
        self._p3 = self._lock_path_patch.start()
        self._p4 = self._opt_state_dir_patch.start()
        self._p5 = self._opt_history_patch.start()
        for p in (self._state_dir_patch, self._state_path_patch, self._lock_path_patch,
                  self._opt_state_dir_patch, self._opt_history_patch):
            self.addCleanup(p.stop)


class TestReliabilityFixes(IsolatedHomeTestCase):
    def test_systemd_onboard_units(self):
        systemd_dir = REPO_ROOT / "free-router" / "systemd"
        path_unit = systemd_dir / "free-router-onboard.path"
        service_unit = systemd_dir / "free-router-onboard.service"

        path_text = path_unit.read_text(encoding="utf-8")
        service_text = service_unit.read_text(encoding="utf-8")

        self.assertIn("TriggerLimitBurst=5", path_text)
        self.assertIn("TriggerLimitIntervalSec=120s", path_text)
        self.assertIn("OnFailure=ai-config-notify-failure@%n.service", path_text)

        self.assertIn("free-router-sync.service", service_text)
        self.assertIn("free-router-bench.service", service_text)
        self.assertIn("is-active", service_text)
        self.assertIn("||", service_text)
        self.assertRegex(
            service_text,
            r"systemctl[^\n]*is-active[^\n]*free-router-sync\.service[^\n]*\|\|[^\n]*"
            r"systemctl[^\n]*is-active[^\n]*free-router-bench\.service",
        )

    def test_paywall_402_shared_quarantine(self):
        required = ("paid only", "needs credit", "requires credit", "insufficient credit")
        for tok in required:
            self.assertIn(tok, common.PAYWALL_402_TOKENS)

        now = 1_800_000_000.0
        label_402 = "cheapllm/qwen4-35b-a3b"
        router.record_failure(
            label_402,
            "qwen4-35b-a3b is paid only: it needs credit on the account",
            status_code=402,
            state_path=self.state_path,
            lock_path=self.lock_path,
            now=now,
        )
        with router._read_state_locked(self.state_path, self.lock_path, now=now) as (state, _ts):
            pcd = (state.get("provider_cooldowns") or {}).get("cheapllm")
            self.assertIsInstance(pcd, dict)
            self.assertEqual(pcd.get("reason"), "http_402")

        history = {
            "version": 1,
            "runs": [
                {
                    "timestamp": "2026-12-21T00:00:00Z",
                    "models": {
                        label_402: {
                            "overall": 0.0,
                            "coding": 0.0,
                            "ok_tasks": 0,
                            "total_tasks": 2,
                            "clean_rate": 0.0,
                            "errors": ["http_402:paid only, needs credit"],
                        },
                        "cheapllm/another-free-model": {
                            "overall": 0.0,
                            "coding": 0.0,
                            "ok_tasks": 0,
                            "total_tasks": 2,
                            "clean_rate": 0.0,
                            "errors": ["timeout"],
                        },
                        "other-ok/model": {
                            "overall": 0.92,
                            "coding": 0.92,
                            "ok_tasks": 2,
                            "total_tasks": 2,
                            "clean_rate": 1.0,
                            "errors": [],
                        },
                    },
                }
            ],
        }
        profiles = optimize.compute_rolling_profiles(history)
        self.assertEqual(profiles[label_402]["status"], "hard_dead")
        self.assertEqual(profiles["cheapllm/another-free-model"]["status"], "hard_dead")
        self.assertNotEqual(profiles["other-ok/model"]["status"], "hard_dead")

    def test_heal_opencode_agents_skips_runtime_degraded_and_heals_degraded_go(self):
        def prof(overall=0.95, *, degraded=False, ok=True, fails=0, status="healthy"):
            return {
                "overall": overall,
                "coding": overall,
                "reasoning": overall,
                "analyze": overall,
                "agent": overall,
                "clean_rate": 1.0,
                "avg_latency_s": 3.0,
                "latest_overall": overall,
                "latest_ok": ok,
                "latest_errors": [],
                "consecutive_failures": fails,
                "consecutive_hard_dead": 0,
                "samples": 3,
                "status": status,
                "runtime_degraded": degraded,
                "runtime_err_rate": 0.9 if degraded else 0.0,
                "runtime_fail_streak": 5 if degraded else 0,
            }

        opencode_data = {
            "model": "healthy-free/model-a",
            "agents": {
                "boss": {"model": "healthy-free/model-a"},
                "worker": {"model": "healthy-free/model-a"},
                "general": {"model": "healthy-free/model-a"},
                "mega": {"model": "healthy-free/model-a"},
                "summarizer": {"model": "healthy-free/model-a"},
                "architect": {"model": "healthy-free/model-a"},
                "compaction": {"model": "healthy-free/model-a"},
                "explore": {"model": "healthy-free/model-a"},
                "fast": {"model": "healthy-free/model-a"},
                "vision": {"model": "healthy-free/model-a"},
            },
        }
        meta = {
            "healthy-free/model-a": {"provider": "healthy-free", "id": "model-a", "ctx": 1_000_000, "vision": True, "uncensored": False, "paid": False},
            "healthy-free/model-b": {"provider": "healthy-free", "id": "model-b", "ctx": 1_000_000, "vision": True, "uncensored": False, "paid": False},
        }
        profiles = {
            "healthy-free/model-a": prof(0.98),
            "healthy-free/model-b": prof(0.10, degraded=True, ok=False, fails=0, status="ok"),
        }
        changes = optimize._heal_opencode_agents(
            opencode_data,
            meta,
            profiles,
            zen_models=[],
            dry_run=False,
            go_models=["opencode-go/healthy-go"],
        )
        self.assertEqual(changes, [])
        for acfg in opencode_data["agents"].values():
            self.assertEqual(acfg["model"], "healthy-free/model-a")

        go_bad = "opencode-go/iceman-contributor-free"
        go_good = "opencode-go/hy4-flash"
        oc_data_go = {
            "model": go_bad,
            "agents": {"boss": {"model": go_bad}, "worker": {"model": "healthy-free/model-a"}},
        }
        meta_go = dict(meta)
        profiles_go = {
            go_bad: prof(0.10, degraded=True, ok=False, fails=0, status="ok"),
            go_good: prof(0.90, degraded=False, ok=True, fails=0, status="healthy"),
            "healthy-free/model-a": prof(0.95, degraded=False, ok=True, fails=0, status="healthy"),
            "healthy-free/model-b": prof(0.10, degraded=True, ok=False, fails=0, status="ok"),
        }

        with mock.patch.object(common, "is_go_off_quota", side_effect=lambda lbl: lbl in (go_bad, go_good)):
            go_changes = optimize._heal_opencode_agents(
                oc_data_go,
                meta_go,
                profiles_go,
                zen_models=[],
                dry_run=False,
                go_models=[go_bad, go_good],
            )
        self.assertTrue(any(go_bad in c and go_good in c for c in go_changes), go_changes)
        self.assertEqual(oc_data_go["model"], go_good)
        self.assertEqual(oc_data_go["agents"]["boss"]["model"], go_good)
        self.assertEqual(oc_data_go["agents"]["worker"]["model"], "healthy-free/model-a")
        for c in go_changes:
            self.assertNotIn("healthy-free/model-b", c)

        oc_data_fallback = {"model": go_bad, "agents": {}}
        with mock.patch.object(common, "is_go_off_quota", side_effect=lambda lbl: lbl == go_bad):
            fallback_changes = optimize._heal_opencode_agents(
                oc_data_fallback,
                meta,
                profiles_go,
                zen_models=[],
                dry_run=False,
                go_models=[go_bad],
            )
        self.assertTrue(any(go_bad in c and "healthy-free/model-a" in c for c in fallback_changes), fallback_changes)
        self.assertEqual(oc_data_fallback["model"], "healthy-free/model-a")

    def test_record_success_preserves_hard_provider_cooldown_and_wlock_guard(self):
        now = 1_800_000_000.0
        label = "capped/model-a"
        for reason in ("http_401", "http_402", "http_429_daily", "http_429_5h"):
            with self.subTest(reason=reason):
                with router._locked_state(self.state_path, self.lock_path, now=now) as (state, _ts):
                    state["provider_cooldowns"]["capped"] = {
                        "until": now + 3600.0,
                        "reason": reason,
                    }
                router.record_success(
                    label,
                    1.2,
                    state_path=self.state_path,
                    lock_path=self.lock_path,
                    now=now + 1.0,
                )
                with router._read_state_locked(self.state_path, self.lock_path, now=now + 1.0) as (state, _ts):
                    self.assertEqual((state.get("provider_cooldowns") or {}).get("capped", {}).get("reason"), reason)

                oc_cd = {
                    "provider_cooldowns": {"capped": {"until": now + 3600.0, "reason": reason}},
                    "model_cooldowns": {label: {"until": now + 3600.0, "reason": reason}},
                }
                common.atomic_write_json(self.oc_cooldowns_path, oc_cd, mode=0o600)
                before = json.loads(self.oc_cooldowns_path.read_text(encoding="utf-8"))
                with mock.patch.object(router, "_opencode_cooldowns_wlock") as wlock:
                    wlock.return_value = contextlib.nullcontext(False)
                    router._clear_opencode_cooldown_on_success(
                        self.state_path,
                        label,
                        "capped",
                        clear_provider=False,
                        now=now + 1.0,
                    )
                    wlock.assert_called_once()
                self.assertEqual(json.loads(self.oc_cooldowns_path.read_text(encoding="utf-8")), before)

        with router._locked_state(self.state_path, self.lock_path, now=now) as (state, _ts):
            state["provider_cooldowns"]["capped"] = {
                "until": now + 65.0,
                "reason": "http_429",
            }
        router.record_success(
            label,
            1.0,
            state_path=self.state_path,
            lock_path=self.lock_path,
            now=now + 1.0,
        )
        with router._read_state_locked(self.state_path, self.lock_path, now=now + 1.0) as (state, _ts):
            self.assertNotIn("capped", state.get("provider_cooldowns") or {})

    def test_server_default_per_attempt_timeout_capped(self):
        cfg = {
            "OPENCODE_BIN": "/nonexistent/opencode",
            "OPENCODE_PRIMARY_MODELS": "provider-a/model-1,provider-b/model-2",
            "OPENCODE_FALLBACK_MODELS": "",
            "DEEPSEEK_SMART_ROUTING": "0",
            "DEEPSEEK_TIMEOUT": "120",
            "DEEPSEEK_TOTAL_TIMEOUT": "145",
            "DEEPSEEK_MIN_REMAINING_TIMEOUT": "18",
        }
        captured = []

        def fake_run(opencode_bin, model, prompt, cwd, auto_approve, timeout, cfg=None):
            captured.append(timeout)
            raise RuntimeError("stop-after-first-attempt")

        with mock.patch.object(server, "_run_opencode_once", side_effect=fake_run), \
             mock.patch.object(server.Path, "is_file", return_value=True), \
             mock.patch.object(server, "_is_opencode_model_allowed", return_value=True), \
             mock.patch.object(server.smart_router, "acquire_provider_slot", return_value=contextlib.nullcontext(True)), \
             mock.patch.object(server.smart_router, "plan_and_claim_first", return_value=(
                 [("provider-a/model-1", True, False), ("provider-b/model-2", False, False)],
                 "provider-a/model-1",
             )), \
             mock.patch.object(server.smart_router, "record_failure"):
            with self.assertRaises(RuntimeError):
                server.call_opencode([{"role": "user", "content": "hi"}], cfg, timeout_override=None)

        self.assertEqual(captured[0], 87)
        self.assertEqual(len(captured), 2)
        self.assertGreaterEqual(captured[1], 50)

    def test_bench_eval_real_diff_review_clean_fmt_and_sigterm_partial_save(self):
        clean_json = json.dumps({
            "bugs": [
                {
                    "id": "shell-regex-bypass",
                    "severity": "high",
                    "fix": "Use shlex.split and fullmatch anchored shell validation before subprocess with shell=False",
                },
                {
                    "id": "lock-leak",
                    "severity": "high",
                    "fix": "Wrap flock unlock and fh.close in try/finally so exceptions never leak the lock",
                },
            ],
            "verdict": "CHANGES_REQUESTED",
        })
        self.assertEqual(bench.eval_real_diff_review(clean_json), (4, 4, True, ""))

        fenced = "Here is my review:\n```json\n" + clean_json + "\n```\nHope that helps!"
        passed, total, clean_fmt, err = bench.eval_real_diff_review(fenced)
        self.assertLessEqual(passed, 3)
        self.assertEqual(total, 4)
        self.assertFalse(clean_fmt)
        self.assertIn("unclean_fmt", err)

        out_path = self.state_dir / "bench-partial.json"
        result_template = {
            "label": "fake/model",
            "provider": "fake",
            "model": "model",
            "overall": 0.9,
            "coding": 0.9,
            "avg_latency_s": 1.0,
            "ok_tasks": 1,
            "total_tasks": 1,
            "clean_rate": 1.0,
            "tasks": {
                "bugfix": {"score": 1.0, "passed": 6, "total": 6, "err": "", "latency_s": 1.0, "clean": True},
                "codegen": {"score": 1.0, "passed": 8, "total": 8, "err": "", "latency_s": 1.0, "clean": True},
            },
        }
        calls = {"n": 0}

        def fake_bench_model(client, mid, quick=False, include_real_tasks=False):
            calls["n"] += 1
            if calls["n"] == 1:
                return dict(result_template, label=f"{client.name}/{mid}")
            os.kill(os.getpid(), signal.SIGTERM)
            raise RuntimeError("sigterm-simulation")

        class FakeClient:
            def __init__(self, name):
                self.name = name
                self.timeout = 55

        targets = {"provider-a": ["model-1", "model-2"]}
        clients = {p: FakeClient(p) for p in targets}

        prev_sigterm = signal.getsignal(signal.SIGTERM)
        try:
            with mock.patch.object(bench, "load_free_targets", return_value=(clients, targets)), \
                 mock.patch.object(bench, "bench_model", side_effect=fake_bench_model), \
                 mock.patch.object(bench, "print_leaderboard"):
                rc = bench.run_bench(output=str(out_path), quick=True)
        finally:
            signal.signal(signal.SIGTERM, prev_sigterm)

        self.assertEqual(rc, 143)
        data = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertTrue(data["partial"])
        self.assertEqual(data["count"], 1)
        self.assertEqual(len(data["results"]), 1)
        self.assertEqual(data["results"][0]["label"], "provider-a/model-1")

    def test_opencode_cooldowns_wlock_reclaim_verifies_inode_and_token(self):
        """Stale lock reclaim uses .reclaim O_EXCL mutex and refuses to steal a live replacement lock."""
        state_path = self.home / ".config/opencode/opencode-cooldowns.json"
        lock_path = router._opencode_cooldowns_lock_path(state_path)
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        # Seed a dead-PID lock so the reclaim branch triggers.
        lock_path.write_text("99999999:1:dead\n", encoding="utf-8")

        live_token = f"{os.getpid()}:{time.time_ns()}:live"
        orig_open = os.open

        def race_open(path, flags, mode=0o777, *args, **kwargs):
            fd = orig_open(path, flags, mode, *args, **kwargs)
            # Right when the reclaim mutex is acquired, simulate Node replacing the stale lock with a live lock.
            if str(path).endswith(".reclaim"):
                tmp_live = lock_path.with_name(f"{lock_path.name}.live.{os.getpid()}")
                tmp_live.write_text(f"{live_token}\n", encoding="utf-8")
                os.replace(tmp_live, lock_path)
            return fd

        with mock.patch.object(router.os, "open", side_effect=race_open):
            with router._opencode_cooldowns_wlock(state_path, timeout_s=0.05, stale_s=10.0) as acquired:
                self.assertFalse(acquired)

        # Live replacement lock MUST remain untouched and .reclaim mutex MUST be cleaned up.
        self.assertTrue(lock_path.exists())
        self.assertEqual(lock_path.read_text(encoding="utf-8").strip(), live_token)
        self.assertFalse(lock_path.with_name(f"{lock_path.name}.reclaim").exists())

    def test_heal_opencode_agents_respects_unbenchmarked_runtime_degraded_go(self):
        """Unbenchmarked runtime_degraded Go models are healed AND never chosen as replacements."""
        oc_data = {
            "model": "opencode-go/beam-contributor",
            "agents": {
                "explore": {"model": "opencode-go/iceman-contributor-free"},
            },
        }
        meta = {
            "gemini/gemini-3.1-flash-lite-preview": {"paid": False, "provider": "gemini", "ctx": 1_000_000, "vision": True, "uncensored": False},
        }
        profiles = {
            "opencode-go/beam-contributor": {
                "overall": 0.90, "coding": 0.90, "reasoning": 0.90, "analyze": 0.90, "agent": 0.90,
                "latest_ok": True, "consecutive_failures": 0, "samples": 2, "status": "healthy",
                "runtime_degraded": True, "runtime_err_rate": 0.10, "runtime_fail_streak": 7,
            },
            "gemini/gemini-3.1-flash-lite-preview": {
                "overall": 0.85, "coding": 0.85, "reasoning": 0.85, "analyze": 0.85, "agent": 0.85,
                "latest_ok": True, "consecutive_failures": 0, "samples": 2, "status": "healthy",
                "runtime_degraded": False, "avg_latency_s": 5.0,
            },
        }
        # iceman-contributor-free is unbenchmarked (not in profiles) but flagged in runtime_degraded
        changes = optimize._heal_opencode_agents(
            oc_data, meta, profiles, zen_models=[], dry_run=False,
            go_models=["opencode-go/beam-contributor", "opencode-go/iceman-contributor-free"],
            runtime_degraded={"opencode-go/iceman-contributor-free": "err=6/7(86%),streak=0"},
        )
        self.assertEqual(oc_data["model"], "gemini/gemini-3.1-flash-lite-preview")
        self.assertEqual(oc_data["agents"]["explore"]["model"], "gemini/gemini-3.1-flash-lite-preview")
        self.assertTrue(any("agents.explore" in c and "runtime_degraded" in c for c in changes))


if __name__ == "__main__":
    unittest.main()
