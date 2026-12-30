#!/usr/bin/env python3
"""Smart provider-aware load balancer & cooldown tracker for free-router.

Concurrency-safe across multiple processes (persistent MCP server + parallel
`free-router` CLI invocations) via advisory file locking (`fcntl.flock`).

Design principles:
- Quality first: only models explicitly placed in a task's primary pool are
  load-balanced; weaker/backup models stay strictly in ordered fallback.
- Provider spread: burst/parallel calls spread across independent providers
  first (lowest calls in the last 60s), then least-recently-used model.
- Proactive rate-limit protection: enforces per-provider sliding-window RPM
  caps (e.g. APInex 4/min, Routeway 4/min, OpenRouter 15/min, Infron 15/min)
  and daily primary RPD budgets (e.g. OpenRouter 700/day, Infron 700/day,
  Groq 180/day) BEFORE issuing a request, avoiding 429 stalls.
- Automatic failure cooldowns: 429 -> 65s (+ provider cooldown on capped
  providers), overload 429 -> model-only 60s..10m escalating, 401/403 -> 30m,
  404 -> 6h, 5xx/timeout/degenerate -> 90s..30m backoff.
"""

from __future__ import annotations

import contextlib
import datetime as _dt
import fcntl
import json
import math
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Iterator

import common
import quota as quota_tracker

STATE_DIR = Path.home() / ".gemini" / "config" / "free-router"
STATE_PATH = STATE_DIR / "router-state.json"
LOCK_PATH = STATE_DIR / ".router-state.lock"
OPENCODE_COOLDOWNS_NAME = "opencode-cooldowns.json"

DEFAULT_PROVIDER_RPM_CAPS = common.DEFAULT_PROVIDER_RPM_CAPS
DEFAULT_PROVIDER_PRIMARY_RPD_CAPS = common.DEFAULT_PROVIDER_PRIMARY_RPD_CAPS
DEFAULT_PROVIDER_HARD_RPD_CAPS = common.DEFAULT_PROVIDER_HARD_RPD_CAPS
CAPPED_RPM_PROVIDERS = set(common.CAPPED_RPM_PROVIDERS)

COOLDOWN_RATE_LIMIT_S = 65.0
COOLDOWN_OVERLOAD_STEPS_S = (60.0, 120.0, 300.0, 600.0)
COOLDOWN_OVERLOAD_MAX_S = 600.0
COOLDOWN_HTTP_429_RETRY_AFTER_MAX_S = 7 * 86400.0
COOLDOWN_APINEX_402_S = 18 * 3600.0
COOLDOWN_ZEN_GO_ACTIVE_FALLBACK_S = 75 * 60.0
COOLDOWN_CONCURRENCY_429_S = 10.0
COOLDOWN_CAPACITY_429_S = 15.0
COOLDOWN_CAPACITY_429_MAX_S = 60.0
COOLDOWN_PROVIDER_429_S = 60.0
COOLDOWN_PAYLOAD_S = 15.0
COOLDOWN_FORBIDDEN_S = 1800.0
COOLDOWN_NOT_FOUND_S = 21600.0
PAYMENT_402_WINDOW_S = 900.0
AUTO_SYNC_DEBOUNCE_S = 1800.0
AUTO_SYNC_BIN = Path.home() / ".local" / "bin" / "free-router"
COOLDOWN_TRANSIENT_BASE_S = 90.0
COOLDOWN_TRANSIENT_MAX_S = 1800.0
COOLDOWN_CHRONIC_MIN_S = 900.0
_TRANSIENT_CAPPED_REASONS = frozenset({"timeout", "empty", "degenerate", "network"})
FAILURE_STREAK_DECAY_S = 1800.0
FAILURE_STREAK_PRUNE_S = 3600.0
ERROR_RATE_HALF_LIFE_S = 7200.0
HISTORY_DAYS = 14

DEFAULT_MAINTENANCE_RESERVE_FRAC = 0.30
DEFAULT_MAINTENANCE_MIN_RESERVE = 5
DEFAULT_MAINTENANCE_DAILY_CAP = 30


def _decayed_streak(
    state: dict[str, Any],
    label: str,
    now: float | None = None,
    *,
    decay_step_s: float = FAILURE_STREAK_DECAY_S,
) -> tuple[int, float]:
    """Return (effective_streak, quiet_seconds_since_last_err) with time-based decay.

    Once a model's cooldown has expired and at least `decay_step_s` have elapsed since
    its last error, its consecutive failure streak halves per `decay_step_s` window so
    a single transient timeout can never permanently starve it.
    """
    raw_streak = max(0, int((state.get("model_failures") or {}).get(label, 0)))
    st = (state.get("stats") or {}).get(label) or {}
    last_err = float(st.get("last_err", 0.0) or 0.0)
    if now is None or last_err <= 0.0:
        return raw_streak, 0.0
    quiet_s = max(0.0, now - last_err)
    if quiet_s < decay_step_s:
        return raw_streak, quiet_s
    cd_entry = (state.get("model_cooldowns") or {}).get(label)
    if isinstance(cd_entry, dict) and float(cd_entry.get("until", 0.0) or 0.0) > now:
        return raw_streak, 0.0
    steps = int(quiet_s // decay_step_s)
    eff_streak = (raw_streak >> min(steps, 16)) if raw_streak > 0 else 0
    return eff_streak, quiet_s


def _update_latency_samples(entry: dict[str, Any], latency_s: float, cap: int = 20) -> None:
    """Append positive latency sample (bounded ring), updating max_s and nearest-rank p95_s."""
    lat = float(latency_s or 0.0)
    if lat <= 0.0:
        return
    samples = [
        float(x) for x in (entry.get("lat_samples") or [])
        if isinstance(x, (int, float)) and float(x) > 0.0
    ]
    samples.append(round(lat, 3))
    if len(samples) > cap:
        samples = samples[-cap:]
    entry["lat_samples"] = samples
    entry["max_s"] = round(max(float(entry.get("max_s", 0.0) or 0.0), lat), 3)
    s = sorted(samples)
    idx = max(0, min(len(s) - 1, ((95 * len(s) + 99) // 100) - 1))
    entry["p95_s"] = round(s[idx], 3)


def _model_health(state: dict[str, Any], label: str, now: float | None = None) -> tuple[int, float, int]:
    """Return (health_tier, smoothed_err_rate, streak) for reliability-aware routing.

    Optimistic Laplace prior (prior_ok=3) keeps brand-new models (0 ok / 0 err) at tier 0,
    while pushing consecutive failures (streak >= 1) and high-error models behind healthy ones.
    Historical error weight decays with a 2h half-life once the streak has fully decayed and
    the model is out of cooldown, allowing smooth recovery without starving healthy peers.
    """
    streak, quiet_s = _decayed_streak(state, label, now=now)
    st = (state.get("stats") or {}).get(label) or {}
    ok = max(0, int(st.get("ok", 0)))
    err = max(0, int(st.get("err", 0)))
    if now is not None and streak == 0 and err > 0 and quiet_s >= FAILURE_STREAK_DECAY_S:
        eff_err = err * (0.5 ** (quiet_s / ERROR_RATE_HALF_LIFE_S))
    else:
        eff_err = float(err)
    err_rate = eff_err / (ok + eff_err + common.RELIABILITY_LAPLACE_PRIOR)
    if streak >= 3 or err_rate >= 0.65:
        tier = 3
    elif streak >= 2 or err_rate >= common.RELIABILITY_SEVERE_ERR_RATE:
        tier = 2
    elif streak >= 1 or err_rate >= common.RELIABILITY_DEGRADED_ERR_RATE:
        tier = 1
    else:
        tier = 0
    total = ok + err
    p95_s = float(st.get("p95_s", 0.0) or 0.0)
    sum_s = float(st.get("sum_s", 0.0) or 0.0)
    if sum_s <= 0.0:
        sum_s = float(st.get("avg_s", 0.0) or 0.0) * ok
    err_s = float(st.get("err_s", 0.0) or 0.0)
    wasted_ratio = (err_s / (sum_s + err_s)) if (sum_s + err_s) > 0.0 else 0.0
    raw_lat = st.get("lat_samples")
    lat_sample_count = (
        len(raw_lat)
        if isinstance(raw_lat, list)
        else (int(st.get("lat_sample_count", ok) or 0) if p95_s > 0.0 else 0)
    )
    if common.is_slow_or_wasteful(
        total=total,
        err=err,
        p95_s=p95_s,
        lat_sample_count=lat_sample_count,
        wasted_time_ratio=wasted_ratio,
    ):
        tier = min(3, tier + 1)
    return tier, round(err_rate, 3), streak


def _today_str(now: float | None = None) -> str:
    return _dt.datetime.fromtimestamp(
        now if now is not None else time.time(),
        tz=_dt.timezone.utc,
    ).strftime("%Y-%m-%d")


def _day_offset_str(now: float, days_ago: int) -> str:
    return _dt.datetime.fromtimestamp(
        now - (days_ago * 86400.0),
        tz=_dt.timezone.utc,
    ).strftime("%Y-%m-%d")


def provider_from_label(label: str) -> str:
    if "/" in label:
        prov, rest = label.split("/", 1)
        prov = prov.strip().lower()
        if prov == "openrouter":
            mid = rest.strip().lower()
            if mid in ("free", "openrouter/free") or mid.endswith(":free"):
                return "openrouter"
            return "openrouter_paid"
        if prov == "infron" or prov == "infron.ai" or prov.endswith(".infron.ai"):
            mid = rest.strip().lower()
            if (
                not mid.endswith(":free")
                or mid in ("free", "infron/free", "infron.ai/free", ":free")
                or mid.startswith((":free", "~"))
                or mid.rsplit("/", 1)[-1] in ("free", ":free")
            ):
                return "infron_paid"
            return "infron"
        return prov
    return "tokenlab"


def _empty_state() -> dict[str, Any]:
    return {
        "version": 1,
        "provider_rpm": {},
        "provider_daily": {},
        "provider_history": {},
        "model_history": {},
        "provider_cooldowns": {},
        "model_cooldowns": {},
        "provider_402_models": {},
        "model_failures": {},
        "last_used": {},
        "stats": {},
    }


def _bump_model_history(
    state: dict[str, Any],
    day: str,
    label: str,
    *,
    ok: int = 0,
    err: int = 0,
    latency_s: float = 0.0,
    in_tok: int = 0,
    out_tok: int = 0,
    err_s: float = 0.0,
    err_in_tok: int = 0,
    err_out_tok: int = 0,
    max_s: float = 0.0,
) -> None:
    if not day or not label:
        return
    mhist = state.setdefault("model_history", {})
    day_bucket = mhist.setdefault(day, {})
    row = day_bucket.setdefault(label, {"ok": 0, "err": 0, "sum_s": 0.0})
    if ok:
        row["ok"] = int(row.get("ok", 0)) + int(ok)
    if err:
        row["err"] = int(row.get("err", 0)) + int(err)
    if latency_s > 0.0:
        row["sum_s"] = round(float(row.get("sum_s", 0.0)) + float(latency_s), 2)
    if in_tok > 0:
        row["in_tok"] = int(row.get("in_tok", 0)) + int(in_tok)
    if out_tok > 0:
        row["out_tok"] = int(row.get("out_tok", 0)) + int(out_tok)
    if err_s > 0.0:
        row["err_s"] = round(float(row.get("err_s", 0.0)) + float(err_s), 2)
    if err_in_tok > 0:
        row["err_in_tok"] = int(row.get("err_in_tok", 0)) + int(err_in_tok)
    if err_out_tok > 0:
        row["err_out_tok"] = int(row.get("err_out_tok", 0)) + int(err_out_tok)
    if max_s > 0.0:
        row["max_s"] = round(max(float(row.get("max_s", 0.0) or 0.0), float(max_s)), 3)


def _bump_history(
    state: dict[str, Any],
    day: str,
    prov: str,
    *,
    req: int = 0,
    ok: int = 0,
    err: int = 0,
    in_tok: int = 0,
    out_tok: int = 0,
) -> None:
    if not day or not prov:
        return
    hist = state.setdefault("provider_history", {})
    day_bucket = hist.setdefault(day, {})
    row = day_bucket.setdefault(prov, {"req": 0, "ok": 0, "err": 0, "in_tok": 0, "out_tok": 0})
    if req:
        row["req"] = int(row.get("req", 0)) + int(req)
    if ok:
        row["ok"] = int(row.get("ok", 0)) + int(ok)
    if err:
        row["err"] = int(row.get("err", 0)) + int(err)
    if in_tok > 0:
        row["in_tok"] = int(row.get("in_tok", 0)) + int(in_tok)
    if out_tok > 0:
        row["out_tok"] = int(row.get("out_tok", 0)) + int(out_tok)


def _prune_state(state: dict[str, Any], now: float) -> None:
    cutoff_60s = now - 60.0
    rpm = state.setdefault("provider_rpm", {})
    for prov in list(rpm.keys()):
        kept = [ts for ts in rpm[prov] if isinstance(ts, (int, float)) and ts > cutoff_60s]
        if kept:
            rpm[prov] = kept
        else:
            del rpm[prov]

    today = _today_str(now)
    daily = state.setdefault("provider_daily", {})
    for prov in list(daily.keys()):
        entry = daily[prov]
        if not isinstance(entry, dict) or entry.get("day") != today:
            del daily[prov]

    cutoff_day = _day_offset_str(now, HISTORY_DAYS - 1)
    hist = state.setdefault("provider_history", {})
    for day_key in list(hist.keys()):
        if not isinstance(day_key, str) or day_key < cutoff_day or not isinstance(hist[day_key], dict):
            del hist[day_key]
    for prov, entry in daily.items():
        if isinstance(entry, dict) and entry.get("day") == today:
            cnt = int(entry.get("count", 0))
            if cnt > 0:
                row = hist.setdefault(today, {}).setdefault(
                    prov, {"req": 0, "ok": 0, "err": 0, "in_tok": 0, "out_tok": 0}
                )
                if int(row.get("req", 0)) < cnt:
                    row["req"] = cnt

    cutoff_model_day = _day_offset_str(now, 6)
    mhist = state.setdefault("model_history", {})
    for day_key in list(mhist.keys()):
        if not isinstance(day_key, str) or day_key < cutoff_model_day or not isinstance(mhist[day_key], dict):
            del mhist[day_key]

    stats_map = state.get("stats") if isinstance(state.get("stats"), dict) else {}
    for key in ("provider_cooldowns", "model_cooldowns"):
        cd = state.setdefault(key, {})
        for name in list(cd.keys()):
            entry = cd[name]
            if not isinstance(entry, dict) or float(entry.get("until", 0.0)) <= now:
                del cd[name]
                continue
            if key == "model_cooldowns" and entry.get("reason") in _TRANSIENT_CAPPED_REASONS:
                until_val = float(entry.get("until", 0.0))
                if until_val > now + COOLDOWN_TRANSIENT_MAX_S:
                    st_entry = stats_map.get(name) if isinstance(stats_map.get(name), dict) else {}
                    last_err = float(st_entry.get("last_err") or 0.0)
                    max_until = (
                        last_err + COOLDOWN_TRANSIENT_MAX_S
                        if last_err > 0.0
                        else now + COOLDOWN_TRANSIENT_MAX_S
                    )
                    if max_until <= now:
                        del cd[name]
                    else:
                        entry["until"] = round(min(until_val, max_until), 1)

    p402 = state.setdefault("provider_402_models", {})
    if isinstance(p402, dict):
        cutoff_402 = now - PAYMENT_402_WINDOW_S
        for prov in list(p402.keys()):
            models = p402.get(prov)
            if not isinstance(models, dict):
                del p402[prov]
                continue
            kept = {
                lbl: float(ts_val)
                for lbl, ts_val in models.items()
                if isinstance(ts_val, (int, float)) and float(ts_val) > cutoff_402
            }
            if kept:
                p402[prov] = kept
            else:
                del p402[prov]

    failures = state.setdefault("model_failures", {})
    state.setdefault("last_used", {})
    state.setdefault("stats", {})
    for lbl in list(failures.keys()):
        eff_streak, _ = _decayed_streak(state, lbl, now=now, decay_step_s=FAILURE_STREAK_PRUNE_S)
        if eff_streak == 0:
            failures.pop(lbl, None)


def _self_heal_stale_daily_cooldowns(
    state: dict[str, Any],
    now: float,
    *,
    quota_snapshot: dict[str, Any] | None = None,
    state_path: Path | None = None,
) -> bool:
    """Clear persisted http_429_daily provider cooldowns contradicted by token_windows quota."""
    p_cd = state.get("provider_cooldowns")
    if not isinstance(p_cd, dict) or not p_cd:
        return False
    healed = False
    snap = quota_snapshot
    for prov in list(p_cd.keys()):
        entry = p_cd.get(prov)
        if not isinstance(entry, dict) or entry.get("reason") != "http_429_daily":
            continue
        if snap is None and state_path == STATE_PATH:
            try:
                snap = quota_tracker.read_quota_snapshot(now=now)
            except Exception:
                return healed
        if not isinstance(snap, dict):
            continue
        # Incomplete counts that missed OpenCode direct usage must not clear a valid cooldown.
        synced_at = float(snap.get("opencode_usage_synced_at") or 0.0)
        db_path = quota_tracker.opencode_db_path()
        if db_path.is_file() and (synced_at <= 0.0 or (now - synced_at) > 120.0):
            continue
        tw_entry = (snap.get("token_windows") or {}).get(prov)
        if prov not in common.DEFAULT_PROVIDER_TOKEN_WINDOWS and not isinstance(tw_entry, dict):
            continue
        try:
            twp = quota_tracker.compute_token_window_pacing(
                prov, tw_entry if isinstance(tw_entry, dict) else None, now
            )
        except Exception:
            continue
        blocked_until = float((tw_entry or {}).get("blocked_until") or 0.0) if isinstance(tw_entry, dict) else 0.0
        defer_until = float(twp.get("defer_until") or 0.0)
        if blocked_until > now or defer_until > now:
            continue
        if (
            twp.get("mode") == "normal"
            and float(twp.get("daily_pct") or 0.0) < 85.0
            and float(twp.get("rolling_5h_pct") or 0.0) < 85.0
            and not twp.get("hard_block")
        ):
            del p_cd[prov]
            healed = True
    return healed


def _read_state_unlocked(state_path: Path, now: float) -> dict[str, Any]:
    if not state_path.is_file():
        return _empty_state()
    try:
        data = json.loads(state_path.read_text(encoding="utf-8", errors="replace"))
        if not isinstance(data, dict):
            common.backup_corrupt_file(state_path, "top-level JSON is not an object", label="router-state")
            return _empty_state()
    except Exception as exc:
        common.backup_corrupt_file(state_path, exc, label="router-state")
        return _empty_state()
    _prune_state(data, now)
    _self_heal_stale_daily_cooldowns(data, now, state_path=state_path)
    return data


def _write_state_unlocked(state_path: Path, state: dict[str, Any]) -> None:
    common.atomic_write_json(state_path, state, mode=0o600, sort_keys=True)


@contextlib.contextmanager
def _read_state_locked(
    state_path: Path | None = None,
    lock_path: Path | None = None,
    now: float | None = None,
) -> Iterator[tuple[dict[str, Any], float]]:
    if state_path is None:
        state_path = STATE_PATH
    if lock_path is None:
        lock_path = LOCK_PATH
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "a+", encoding="utf-8") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_SH)
        try:
            ts = time.time() if now is None else now
            state = _read_state_unlocked(state_path, ts)
            yield state, ts
        finally:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)


@contextlib.contextmanager
def _locked_state(
    state_path: Path | None = None,
    lock_path: Path | None = None,
    now: float | None = None,
) -> Iterator[tuple[dict[str, Any], float]]:
    if state_path is None:
        state_path = STATE_PATH
    if lock_path is None:
        lock_path = LOCK_PATH
    state_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "a+", encoding="utf-8") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        try:
            ts = time.time() if now is None else now
            state = _read_state_unlocked(state_path, ts)
            yield state, ts
            _prune_state(state, ts)
            _write_state_unlocked(state_path, state)
        finally:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)


@contextlib.contextmanager
def acquire_provider_slot(
    provider: str,
    *,
    max_slots: int | None = None,
    wait_s: float = 0.25,
    lock_dir: Path | None = None,
    cfg: dict[str, Any] | None = None,
) -> Iterator[bool]:
    """Acquire a cross-process advisory flock slot for providers with concurrency caps."""
    prov = (provider or "").strip().lower()
    if max_slots is not None:
        cap = int(max_slots)
    else:
        conc_caps = common.get_effective_provider_caps(cfg).get("concurrency", {})
        cap = int(conc_caps.get(prov, common.DEFAULT_PROVIDER_CONCURRENCY_CAPS.get(prov, 0)))
    if not prov or cap <= 0:
        yield True
        return
    slot_dir = lock_dir or (STATE_DIR / "slots")
    slot_dir.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + max(0.0, float(wait_s))
    acquired_fh = None
    while True:
        for idx in range(cap):
            slot_path = slot_dir / f"{prov}-{idx}.lock"
            fh = open(slot_path, "a+", encoding="utf-8")
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired_fh = fh
                break
            except BlockingIOError:
                fh.close()
        if acquired_fh is not None:
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(0.05, remaining))
    if acquired_fh is None:
        yield False
        return
    try:
        yield True
    finally:
        try:
            fcntl.flock(acquired_fh.fileno(), fcntl.LOCK_UN)
        finally:
            acquired_fh.close()


def _quota_path_for(state_path: Path) -> Path:
    return Path(state_path).with_name("quota-state.json")


def _norm_prov_env_token(prov: Any) -> str:
    return str(prov or "").strip().upper().replace("-", "_")


def _rpm_caps(cfg: dict[str, Any] | None = None, *, quota_path: Path | None = None) -> dict[str, int]:
    eff = common.get_effective_provider_caps(cfg)
    caps = dict(eff.get("rpm") or {})
    learned = quota_tracker.get_learned_provider_caps(
        state_path=quota_path or quota_tracker.QUOTA_STATE_PATH
    )
    for prov, learned_val in (learned.get("rpm") or {}).items():
        try:
            learned_val = int(learned_val)
        except (TypeError, ValueError):
            continue
        if learned_val <= 0:
            continue
        norm = _norm_prov_env_token(prov)
        explicit = False
        if isinstance(cfg, dict):
            raw = cfg.get(f"DEEPSEEK_{norm}_RPM")
            if raw is not None and str(raw).strip().isdigit():
                explicit = True
        if explicit:
            continue
        if caps.get(prov, 0) > 0:
            caps[prov] = min(caps.get(prov, 0), learned_val)
        else:
            caps[prov] = learned_val
    return caps


def _primary_rpd_caps(cfg: dict[str, Any] | None = None, *, quota_path: Path | None = None) -> dict[str, int]:
    eff = common.get_effective_provider_caps(cfg)
    caps = dict(eff.get("primary_rpd") or {})
    learned = quota_tracker.get_learned_provider_caps(
        state_path=quota_path or quota_tracker.QUOTA_STATE_PATH
    )
    for prov, learned_val in (learned.get("primary_rpd") or {}).items():
        try:
            learned_val = int(learned_val)
        except (TypeError, ValueError):
            continue
        if learned_val <= 0:
            continue
        norm = _norm_prov_env_token(prov)
        explicit = False
        if isinstance(cfg, dict):
            raw = cfg.get(f"DEEPSEEK_{norm}_PRIMARY_RPD")
            if raw is not None and str(raw).strip().isdigit():
                explicit = True
        if explicit:
            continue
        if caps.get(prov, 0) > 0:
            caps[prov] = min(caps.get(prov, 0), learned_val)
        else:
            caps[prov] = learned_val
    return caps


def _hard_rpd_caps(cfg: dict[str, Any] | None = None, *, quota_path: Path | None = None) -> dict[str, int]:
    eff = common.get_effective_provider_caps(cfg)
    caps = dict(eff.get("hard_rpd") or {})
    learned = quota_tracker.get_learned_provider_caps(
        state_path=quota_path or quota_tracker.QUOTA_STATE_PATH
    )
    for prov, learned_val in (learned.get("hard_rpd") or {}).items():
        try:
            learned_val = int(learned_val)
        except (TypeError, ValueError):
            continue
        if learned_val <= 0:
            continue
        norm = _norm_prov_env_token(prov)
        explicit = False
        if isinstance(cfg, dict):
            for key in (f"DEEPSEEK_{norm}_RPD", f"DEEPSEEK_{norm}_HARD_RPD"):
                raw = cfg.get(key)
                if raw is not None and str(raw).strip().isdigit():
                    explicit = True
                    break
        if explicit:
            continue
        if caps.get(prov, 0) > 0:
            caps[prov] = min(caps.get(prov, 0), learned_val)
        else:
            caps[prov] = learned_val
    return caps


def _opencode_cooldowns_path(state_path: Path) -> Path:
    return Path(state_path).parent / OPENCODE_COOLDOWNS_NAME


def _opencode_cooldowns_lock_path(state_path: Path) -> Path:
    return Path(state_path).parent / ".opencode-cooldowns.wlock"


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _unlink_if_same_inode(path: Path, expected_ino: int) -> None:
    """Unlink `path` only when it still resolves to `expected_ino` (TOCTOU-safe reclaim)."""
    try:
        st = path.stat()
        if st.st_ino != expected_ino:
            return
        path.unlink(missing_ok=True)
    except OSError:
        return


@contextlib.contextmanager
def _opencode_cooldowns_wlock(state_path: Path, timeout_s: float = 0.5, stale_s: float = 10.0):
    """Cross-language O_EXCL lock matching subagent-model-guard's `.opencode-cooldowns.wlock`."""
    lock_path = _opencode_cooldowns_lock_path(state_path)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    token = f"{os.getpid()}:{time.time_ns()}"
    deadline = time.monotonic() + timeout_s
    acquired = False
    while time.monotonic() <= deadline:
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                os.write(fd, f"{token}\n".encode("utf-8"))
            finally:
                os.close(fd)
            acquired = True
            break
        except FileExistsError:
            try:
                st = lock_path.stat()
                age_s = time.time() - st.st_mtime
                owner_dead = False
                raw = ""
                try:
                    raw = lock_path.read_text(encoding="utf-8", errors="replace").strip()
                    pid = int(raw.split(":", 1)[0])
                    if pid > 0 and not _pid_alive(pid):
                        owner_dead = True
                except Exception as exc:
                    print(f"[free-router] WARN: failed to parse lock PID from {lock_path}: {exc}", file=sys.stderr)
                if owner_dead or age_s > stale_s:
                    # Serialize stale-lock reclaim across concurrent processes via O_EXCL mutex
                    # and re-verify inode + token before unlinking so we never steal a fresh lock.
                    reclaim_path = lock_path.with_name(f"{lock_path.name}.reclaim")
                    reclaim_fd = None
                    try:
                        reclaim_fd = os.open(str(reclaim_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                    except FileExistsError:
                        try:
                            rst = reclaim_path.stat()
                            if time.time() - rst.st_mtime > stale_s:
                                _unlink_if_same_inode(reclaim_path, rst.st_ino)
                        except OSError:
                            pass
                    if reclaim_fd is not None:
                        try:
                            os.close(reclaim_fd)
                            st2 = lock_path.stat()
                            raw2 = lock_path.read_text(encoding="utf-8", errors="replace").strip()
                            age2 = time.time() - st2.st_mtime
                            owner_dead2 = False
                            try:
                                pid2 = int(raw2.split(":", 1)[0])
                                if pid2 > 0 and not _pid_alive(pid2):
                                    owner_dead2 = True
                            except Exception:
                                owner_dead2 = False
                            if st2.st_ino == st.st_ino and raw2 == raw and (owner_dead2 or age2 > stale_s):
                                _unlink_if_same_inode(lock_path, st2.st_ino)
                        except OSError:
                            pass  # lock already gone or replaced
                        finally:
                            reclaim_path.unlink(missing_ok=True)
                        continue
            except FileNotFoundError:
                continue
            time.sleep(0.008)
        except OSError:
            break
    try:
        yield acquired
    finally:
        if acquired:
            try:
                if lock_path.read_text(encoding="utf-8", errors="replace").strip() == token:
                    lock_path.unlink(missing_ok=True)
            except OSError:
                pass


def _clear_opencode_cooldown_on_success(
    state_path: Path,
    label: str,
    prov: str,
    *,
    clear_provider: bool,
    now: float,
) -> None:
    """Best-effort purge of recovered model/provider entries from opencode-cooldowns.json."""
    path = _opencode_cooldowns_path(state_path)
    if not path.is_file():
        return
    try:
        with _opencode_cooldowns_wlock(state_path) as acquired:
            if not acquired or not path.is_file():
                return
            data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
            if not isinstance(data, dict):
                return
            def _is_expired_cd(entry: Any) -> bool:
                if isinstance(entry, (int, float)):
                    val = float(entry)
                    return (val / 1000.0 if val > 1e11 else val) <= now
                if isinstance(entry, dict):
                    raw_until = entry.get("until")
                    if raw_until is None:
                        raw_until = entry.get("until_ms")
                    if isinstance(raw_until, (int, float)):
                        val = float(raw_until)
                        return (val / 1000.0 if val > 1e11 else val) <= now
                return False

            changed = False
            m_cd = data.get("model_cooldowns")
            if isinstance(m_cd, dict):
                lbl_low = label.strip().lower()
                for k in [k for k, v in m_cd.items() if str(k).strip().lower() == lbl_low or _is_expired_cd(v)]:
                    m_cd.pop(k, None)
                    changed = True
            p_cd = data.get("provider_cooldowns")
            if isinstance(p_cd, dict):
                prov_low = prov.strip().lower()
                for k in [
                    k for k, v in p_cd.items()
                    if (clear_provider and str(k).strip().lower() == prov_low) or _is_expired_cd(v)
                ]:
                    p_cd.pop(k, None)
                    changed = True
            if changed:
                common.atomic_write_json(path, data, mode=0o600, sort_keys=True)
    except Exception:
        return


def _cooldown_until_value(entry: Any) -> float:
    if not isinstance(entry, dict):
        return 0.0
    try:
        until = float(entry.get("until", 0.0) or 0.0)
    except (TypeError, ValueError):
        return 0.0
    if until > 1e12:
        until = until / 1000.0
    return until


def _lookup_cooldown_entry(bucket: Any, name: str) -> Any:
    if not isinstance(bucket, dict) or not name:
        return None
    if name in bucket:
        return bucket.get(name)
    lowered = str(name).strip().lower()
    if lowered in bucket:
        return bucket.get(lowered)
    for key, entry in bucket.items():
        if str(key).strip().lower() == lowered:
            return entry
    return None


def _read_opencode_cooldowns(state_path: Path, now: float) -> dict[str, Any]:
    """Best-effort read of OpenCode-observed cooldowns. Missing/malformed files are ignored."""
    empty: dict[str, Any] = {"provider_cooldowns": {}, "model_cooldowns": {}}
    path = _opencode_cooldowns_path(state_path)
    try:
        if not path.is_file():
            return empty
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        if not isinstance(data, dict):
            return empty
    except Exception:
        return empty
    out: dict[str, Any] = {"provider_cooldowns": {}, "model_cooldowns": {}}
    for key in ("provider_cooldowns", "model_cooldowns"):
        raw = data.get(key)
        if not isinstance(raw, dict):
            continue
        kept: dict[str, Any] = {}
        for name, entry in raw.items():
            until = _cooldown_until_value(entry)
            if until <= now:
                continue
            kept[str(name)] = {
                "until": until,
                "reason": str(entry.get("reason") or "opencode-cooldown") if isinstance(entry, dict) else "opencode-cooldown",
            }
        out[key] = kept
    return out


def _cooldown_until(
    state: dict[str, Any],
    label: str,
    prov: str,
    now: float,
    oc_cooldowns: dict[str, Any] | None = None,
) -> float:
    m_until = _cooldown_until_value(_lookup_cooldown_entry(state.get("model_cooldowns"), label))
    p_until = _cooldown_until_value(_lookup_cooldown_entry(state.get("provider_cooldowns"), prov))
    if oc_cooldowns:
        m_until = max(m_until, _cooldown_until_value(_lookup_cooldown_entry(oc_cooldowns.get("model_cooldowns"), label)))
        p_until = max(p_until, _cooldown_until_value(_lookup_cooldown_entry(oc_cooldowns.get("provider_cooldowns"), prov)))
    until = max(m_until, p_until)
    return until if until > now else 0.0


def _provider_rpm_count(state: dict[str, Any], prov: str) -> int:
    return len((state.get("provider_rpm") or {}).get(prov) or [])


def _provider_daily_count(state: dict[str, Any], prov: str, today: str) -> int:
    entry = (state.get("provider_daily") or {}).get(prov)
    if isinstance(entry, dict) and entry.get("day") == today:
        return int(entry.get("count", 0))
    return 0


def _load_opencode_providers() -> dict[str, Any]:
    """Best-effort read of opencode.json provider map for credit-pool pricing checks."""
    path = Path.home() / ".config" / "opencode" / "opencode.json"
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        providers = data.get("provider") if isinstance(data, dict) else None
        return providers if isinstance(providers, dict) else {}
    except Exception:
        return {}


def _credit_pool_model_allowed_in_router(
    prov: str,
    label: str,
    pacing: dict[str, Any],
    oc_providers: dict[str, Any] | None = None,
) -> tuple[bool, bool]:
    """Return (allowed, is_zero_cost) for a credit-pool model under current pacing."""
    prov = (prov or "").strip().lower()
    model_id = label.split("/", 1)[1] if "/" in label else label
    oc_prov = (oc_providers or {}).get(prov) if isinstance(oc_providers, dict) else None
    if not isinstance(oc_prov, dict):
        oc_prov = None
    models = (oc_prov or {}).get("models")
    mid_norm = common.normalize_catalog_model_id(prov, model_id)
    mid = mid_norm.strip().lower()
    mdata = None
    if isinstance(models, dict):
        mdata = models.get(mid_norm) or models.get(model_id)
        if mdata is None:
            for mname, mmeta in models.items():
                if str(mname).strip().lower() == mid:
                    mdata = mmeta
                    break
    if not isinstance(mdata, dict):
        mdata = None

    if (
        mid.endswith(":free")
        or common.is_model_marked_free(mdata)
        or mid in common.ZERO_PRICE_DEFAULT_FREE_MODELS.get(prov, frozenset())
    ):
        return True, True

    if pacing.get("hard_block"):
        return False, False

    pool_cfg = common.get_credit_pool_config(prov, oc_prov)
    pricing = common.extract_model_cost_per_mtok(mdata)
    if pricing is None:
        try:
            import pricing as ds_pricing
            pricing = ds_pricing.get_cached_model_pricing(prov, model_id)
        except Exception:
            pricing = None
    if pricing is None:
        return not bool(pool_cfg.get("require_priced_catalog")), False

    turn_cost = common.estimate_turn_cost_usd(pricing[0], pricing[1])
    if turn_cost <= 0.0:
        return True, True

    mode = str(pacing.get("mode") or "normal")
    if mode == "conserve":
        if pacing.get("affordable_turn_usd") is not None:
            cap = float(pacing["affordable_turn_usd"])
        else:
            cap = float(pool_cfg["max_conserve_turn_usd"])
    elif mode == "burn_heavy":
        cap = float(pool_cfg["max_burn_turn_usd"]) * 1.25
    elif mode == "burn":
        cap = float(pool_cfg["max_burn_turn_usd"])
    elif mode == "hard_block":
        cap = 0.0
    else:
        cap = float(pool_cfg["max_normal_turn_usd"])
    return turn_cost <= cap, False


def _check_eligibility(
    state: dict[str, Any],
    label: str,
    prov: str,
    now: float,
    today: str,
    rpm_caps: dict[str, int],
    primary_rpd_caps: dict[str, int],
    is_primary: bool,
    hard_rpd_caps: dict[str, int] | None = None,
    pacing: dict[str, Any] | None = None,
    oc_cooldowns: dict[str, Any] | None = None,
    oc_providers: dict[str, Any] | None = None,
) -> tuple[str, float]:
    """Return (status, retry_at_ts): 'eligible', 'rpd_demoted', 'hard_rpd_exceeded', or 'deferred'."""
    if prov == "infron_paid":
        return "hard_rpd_exceeded", 0.0
    if prov == "infron":
        model_id = label.split("/", 1)[1] if "/" in label else label
        model_id = common.normalize_catalog_model_id("infron", model_id)
        mid = model_id.strip().lower()
        mdata = None
        oc_prov = (oc_providers or {}).get("infron") if isinstance(oc_providers, dict) else None
        if isinstance(oc_prov, dict):
            models = oc_prov.get("models")
            if isinstance(models, dict):
                mdata = models.get(model_id)
                if mdata is None:
                    for mname, mmeta in models.items():
                        if str(mname).strip().lower() == mid:
                            mdata = mmeta
                            break
        if not isinstance(mdata, dict):
            mdata = None
        pricing = common.extract_model_cost_per_mtok(mdata)
        if pricing is None:
            try:
                import pricing as ds_pricing
                pricing = ds_pricing.get_cached_model_pricing("infron", model_id)
            except Exception:
                pricing = None
        if pricing is not None:
            try:
                if float(pricing[0]) > 0.0 or float(pricing[1]) > 0.0:
                    return "hard_rpd_exceeded", 0.0
            except (TypeError, ValueError, IndexError):
                pass
    cp_zero_budget_exempt = False
    if pacing and pacing.get("is_credit_pool"):
        cp_allowed, cp_is_zero = _credit_pool_model_allowed_in_router(
            prov, label, pacing, oc_providers
        )
        if cp_is_zero:
            cp_zero_budget_exempt = True
        elif not cp_allowed:
            return "hard_rpd_exceeded", 0.0

    if pacing and pacing.get("hard_block") and not cp_zero_budget_exempt:
        return "hard_rpd_exceeded", 0.0

    if hard_rpd_caps is not None:
        hard_cap = hard_rpd_caps.get(prov)
        if hard_cap is not None and hard_cap > 0 and _provider_daily_count(state, prov, today) >= hard_cap:
            return "hard_rpd_exceeded", 0.0

    cd = _cooldown_until(state, label, prov, now, oc_cooldowns=oc_cooldowns)
    if cd > now:
        return "deferred", cd

    defer_until = float((pacing or {}).get("defer_until") or 0.0)
    if defer_until > now and not (cp_zero_budget_exempt and pacing.get("hard_block")):
        return "deferred", defer_until

    rpm_cap = rpm_caps.get(prov)
    if rpm_cap is not None and rpm_cap > 0:
        timestamps = (state.get("provider_rpm") or {}).get(prov) or []
        if len(timestamps) >= rpm_cap:
            oldest = min(timestamps)
            return "deferred", oldest + 60.0

    if is_primary:
        if pacing and pacing.get("demote_primary") and not cp_zero_budget_exempt:
            return "rpd_demoted", 0.0
        if not (pacing and pacing.get("lift_primary_rpd")):
            rpd_cap = primary_rpd_caps.get(prov)
            if rpd_cap is not None and _provider_daily_count(state, prov, today) >= rpd_cap:
                return "rpd_demoted", 0.0

    return "eligible", 0.0


def _stamp_claim(state: dict[str, Any], label: str, prov: str, now: float, today: str) -> None:
    state.setdefault("provider_rpm", {}).setdefault(prov, []).append(now)
    # Off-quota $0 Go models must never consume OpenCode Go's metered daily budget.
    daily_key = "opencode-go:off_quota" if (prov == "opencode-go" and quota_tracker.is_opencode_go_off_quota(label)) else prov
    daily = state.setdefault("provider_daily", {})
    entry = daily.get(daily_key)
    if not isinstance(entry, dict) or entry.get("day") != today:
        daily[daily_key] = {"day": today, "count": 1}
    else:
        entry["count"] = int(entry.get("count", 0)) + 1
    _bump_history(state, today, prov, req=1)
    state.setdefault("last_used", {})[label] = now


MAX_GO_BURN_PROMOTED_ECO = 4
MAX_GO_BURN_PROMOTED_PRO = 2
GO_PROMOTE_ROLLING_CAP_PCT = 75.0
GO_PROMOTE_NORMAL_ROLLING_CAP_PCT = 65.0
GO_PROMOTE_NORMAL_CATCHUP_SURPLUS_PCT = 4.0


def _go_burn_promotion_rank(
    label: str,
    pacing: dict[str, Any],
    q_snap: dict[str, Any] | None,
    now: float,
) -> tuple[int, str] | None:
    """Return (pacing_rank, tier) to dynamically promote a metered opencode-go model.

    Targets ~100% consumption by monthly/weekly reset with zero artificial leftover
    reserve, while pacing smoothly so the subscription never runs dry early:
    - Never promotes Go heavy/reviewer or unknown tiers (eco/pro only).
    - Never promotes during peak multiplier hours (peak_multiplier > 1.0) or stale snapshots.
    - Never promotes when rolling 5h >= 75%, any window >= 98%, or monthly usage is ahead of linear pace.
    - In `burn`/`burn_heavy`: promotes eco at rank -1 (pro at 0 in burn, -1 in burn_heavy) all the way to 98%.
    - In `normal`: tracks the linear monthly curve down to 0% deadband (eco at -1 & pro at 0 when >=4% behind,
      eco at 0 whenever behind linear monthly pace and not ahead of weekly pace).
    """
    if provider_from_label(label) != "opencode-go" or quota_tracker.is_opencode_go_off_quota(label):
        return None
    if pacing.get("hard_block") or pacing.get("demote_primary") or pacing.get("mode") == "conserve":
        return None
    if float(pacing.get("peak_multiplier", 1.0) or 1.0) > 1.0:
        return None
    go = q_snap.get("opencode_go") if isinstance(q_snap, dict) and isinstance(q_snap.get("opencode_go"), dict) else None
    if not go:
        return None
    fetched = float(go.get("fetched_at") or 0.0)
    if fetched <= 0.0 or (now - fetched) > 7200.0:
        return None
    if go.get("rate_limited") or go.get("pace_limited"):
        return None
    try:
        import opencode_catalog as _oc_cat
        info = _oc_cat.get_go_model_info(label)
    except Exception:
        info = None
    tier = str((info or {}).get("tier") or "").strip().lower()
    if tier not in ("eco", "pro"):
        return None

    rolling = go.get("rolling") if isinstance(go.get("rolling"), dict) else {}
    weekly = go.get("weekly") if isinstance(go.get("weekly"), dict) else {}
    monthly = go.get("monthly") if isinstance(go.get("monthly"), dict) else {}
    r_pct = float(rolling.get("percent") or 0.0)
    w_pct = float(weekly.get("percent") or 0.0)
    m_pct = float(monthly.get("percent") or 0.0)
    if r_pct >= GO_PROMOTE_ROLLING_CAP_PCT or m_pct >= 98.0 or w_pct >= 98.0:
        return None

    m_h = monthly.get("hours_left")
    w_h = weekly.get("hours_left")
    m_elapsed = (
        max(0.0, min(100.0, (1.0 - (float(m_h) / common.GO_MONTHLY_CYCLE_HOURS)) * 100.0))
        if m_h is not None
        else None
    )
    w_elapsed = (
        max(0.0, min(100.0, (1.0 - (float(w_h) / common.GO_WEEKLY_CYCLE_HOURS)) * 100.0))
        if w_h is not None
        else None
    )
    mode = str(pacing.get("mode") or "normal")
    if mode in ("burn", "burn_heavy") and int(pacing.get("rank", 0)) < 0:
        if m_elapsed is not None and m_pct > m_elapsed:
            return None
        if tier == "eco":
            return (-1, tier)
        return (-1 if mode == "burn_heavy" else 0, tier)

    if (
        mode == "normal"
        and r_pct < GO_PROMOTE_NORMAL_ROLLING_CAP_PCT
        and m_elapsed is not None
        and m_pct < m_elapsed
        and (w_elapsed is None or w_pct <= w_elapsed)
    ):
        m_surplus = m_elapsed - m_pct
        if tier == "eco":
            return (-1 if m_surplus >= GO_PROMOTE_NORMAL_CATCHUP_SURPLUS_PCT else 0, tier)
        if tier == "pro" and m_surplus >= GO_PROMOTE_NORMAL_CATCHUP_SURPLUS_PCT:
            return (0, tier)
    return None


def _resolve_oc_model_meta_for_label(
    label: str,
    prov: str,
    oc_providers: dict[str, Any] | None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    oc_prov = (oc_providers or {}).get(prov) if isinstance(oc_providers, dict) else None
    if not isinstance(oc_prov, dict):
        return None, None
    model_id = label.split("/", 1)[1] if "/" in label else label
    mid_norm = common.normalize_catalog_model_id(prov, model_id)
    mid = mid_norm.strip().lower()
    models = oc_prov.get("models")
    mdata = None
    if isinstance(models, dict):
        mdata = models.get(mid_norm) or models.get(model_id)
        if mdata is None:
            for mname, mmeta in models.items():
                if str(mname).strip().lower() == mid:
                    mdata = mmeta
                    break
    return oc_prov, mdata if isinstance(mdata, dict) else None


def _label_cost_bucket(
    label: str,
    prov: str,
    oc_providers: dict[str, Any] | None,
) -> int:
    oc_prov, mdata = _resolve_oc_model_meta_for_label(label, prov, oc_providers)
    go_tier = None
    off_quota_set = None
    if prov == "opencode-go":
        try:
            import opencode_catalog as _oc_cat
            info = _oc_cat.get_go_model_info(label)
            go_tier = str((info or {}).get("tier") or "").strip() or None
            off_quota_set = set(_oc_cat.get_go_off_quota_ids())
        except Exception:
            pass
    try:
        return common.provider_cost_bucket(
            label,
            go_tier=go_tier,
            off_quota_set=off_quota_set,
            oc_provider=oc_prov,
            model_meta=mdata,
        )
    except Exception:
        return common.BUCKET_PAID


def _is_paid_last_resort_label(
    label: str,
    prov: str,
    oc_providers: dict[str, Any] | None,
) -> bool:
    if prov == "openrouter_paid":
        return True
    if prov in ("opencode-go", "openrouter", "infron", "apinex", "routeway", "groq", "inferaft", "cheapllm", "requesty"):
        return False
    oc_prov, _mdata = _resolve_oc_model_meta_for_label(label, prov, oc_providers)
    try:
        if common.is_credit_pool_provider(prov, oc_prov) or common.is_custom_free_provider(prov, oc_prov):
            return False
    except Exception:
        pass
    return _label_cost_bucket(label, prov, oc_providers) == common.BUCKET_PAID


def _fallback_cost_tier(
    label: str,
    prov: str,
    pacing: dict[str, Any],
    oc_providers: dict[str, Any] | None,
) -> int:
    oc_prov, _mdata = _resolve_oc_model_meta_for_label(label, prov, oc_providers)
    try:
        metered_cp = bool(pacing.get("is_credit_pool")) or common.is_credit_pool_provider(
            prov, oc_prov
        )
    except Exception:
        metered_cp = bool(pacing.get("is_credit_pool"))
    if metered_cp:
        return 1
    bucket = _label_cost_bucket(label, prov, oc_providers)
    if bucket in (common.BUCKET_RENEWING_FREE, common.BUCKET_SECONDARY_FREE):
        return 0
    if bucket == common.BUCKET_GO_ECO:
        return 1
    if bucket == common.BUCKET_GO_PRO:
        return 2
    return 3


def plan_and_claim_first(
    primary_labels: list[str],
    fallback_labels: list[str],
    cfg: dict[str, Any] | None = None,
    *,
    state_path: Path | None = None,
    lock_path: Path | None = None,
    now: float | None = None,
    quota_snapshot: dict[str, Any] | None = None,
    oc_providers: dict[str, Any] | None = None,
) -> tuple[list[tuple[str, bool, bool]], str | None]:
    """Build the ordered candidate plan and atomically claim the first candidate.

    Returns (plan, claimed_first_label), where each item in `plan` is:
      (label, is_primary_slot, is_deferred_slot)
    - Eligible primary models are ranked by:
        (fail_penalty, pacing_rank, provider_calls_last_60s, last_used_timestamp, configured_index)
      so healthy burn-mode providers lead ahead of normal and conserve providers,
      burst/parallel requests spread across distinct providers, and calm requests
      rotate evenly through every S-tier model in the primary pool.
    - Primary models that hit only their daily primary RPD soft cap (e.g.
      OpenRouter 12/day) are demoted cleanly to the front of fallback (ahead
      of weaker models) so quality stays high if all other primaries fail.
    - Eligible fallback models follow in strict configured quality order.
    - Deferred/cooling-down models appear last (ordered by soonest availability)
      only as a safety net.
    """
    if state_path is None:
        state_path = STATE_PATH
    if lock_path is None:
        lock_path = LOCK_PATH
    seen: set[str] = set()
    primaries: list[str] = []
    for lbl in primary_labels:
        if lbl and lbl not in seen:
            seen.add(lbl)
            primaries.append(lbl)
    fallbacks: list[str] = []
    for lbl in fallback_labels:
        if lbl and lbl not in seen:
            seen.add(lbl)
            fallbacks.append(lbl)

    if not primaries and not fallbacks:
        return [], None

    rpm_caps = _rpm_caps(cfg, quota_path=_quota_path_for(state_path))
    rpd_caps = _primary_rpd_caps(cfg, quota_path=_quota_path_for(state_path))
    hard_rpd_caps = _hard_rpd_caps(cfg, quota_path=_quota_path_for(state_path))
    if quota_snapshot is None and state_path == STATE_PATH:
        q_snap = quota_tracker.get_quota_snapshot(cfg, refresh_async=True)
    else:
        q_snap = quota_snapshot
    if oc_providers is None:
        try:
            oc_providers = _load_opencode_providers()
        except Exception:
            oc_providers = {}

    with _locked_state(state_path=state_path, lock_path=lock_path, now=now) as (state, ts):
        today = _today_str(ts)
        last_used = state.get("last_used") or {}
        oc_cooldowns = _read_opencode_cooldowns(state_path, ts)

        eligible_primary: list[tuple[tuple[int, tuple[float, int], int, int, float, int], str]] = []
        rpd_demoted_primary: list[str] = []
        deferred_primary: list[tuple[tuple[float, int], str]] = []
        last_resort_paid_eligible_scored: list[tuple[tuple[int, tuple[float, int], int, int], str]] = []
        last_resort_paid_deferred: list[tuple[tuple[float, int], str]] = []
        for idx, lbl in enumerate(primaries):
            prov = provider_from_label(lbl)
            pacing = quota_tracker.get_provider_pacing(q_snap, prov, lbl, now=ts, cfg=cfg)
            is_last_resort_paid = _is_paid_last_resort_label(lbl, prov, oc_providers)
            status, retry_at = _check_eligibility(
                state,
                lbl,
                prov,
                ts,
                today,
                rpm_caps,
                rpd_caps,
                is_primary=True,
                hard_rpd_caps=hard_rpd_caps,
                pacing=pacing,
                oc_cooldowns=oc_cooldowns,
                oc_providers=oc_providers,
            )
            if status == "hard_rpd_exceeded":
                continue
            if is_last_resort_paid:
                if status == "eligible":
                    health_tier, err_rate, streak = _model_health(state, lbl, now=ts)
                    degraded_key = (0.0, 0) if health_tier == 0 else (err_rate, streak)
                    fb_cost_tier = _fallback_cost_tier(lbl, prov, pacing, oc_providers)
                    last_resort_paid_eligible_scored.append(((health_tier, degraded_key, fb_cost_tier, idx), lbl))
                else:
                    last_resort_paid_deferred.append(((retry_at, idx), lbl))
                continue
            if status == "eligible":
                health_tier, err_rate, streak = _model_health(state, lbl, now=ts)
                degraded_key = (0.0, 0) if health_tier == 0 else (err_rate, streak)
                pacing_rank = int(pacing.get("rank", 0))
                score = (
                    health_tier,
                    degraded_key,
                    pacing_rank,
                    _provider_rpm_count(state, prov),
                    float(last_used.get(lbl, 0.0)),
                    idx,
                )
                eligible_primary.append((score, lbl))
            elif status == "rpd_demoted":
                rpd_demoted_primary.append(lbl)
            else:
                deferred_primary.append(((retry_at, idx), lbl))

        deferred_primary.sort(key=lambda item: item[0])

        eligible_fallback_scored: list[tuple[tuple[int, tuple[float, int], int, int], str]] = []
        deferred_fallback: list[tuple[tuple[float, int], str]] = []
        promoted_go_eco = 0
        promoted_go_pro = 0
        for idx, lbl in enumerate(fallbacks):
            prov = provider_from_label(lbl)
            pacing = quota_tracker.get_provider_pacing(q_snap, prov, lbl, now=ts, cfg=cfg)
            is_last_resort_paid = _is_paid_last_resort_label(lbl, prov, oc_providers)
            status, retry_at = _check_eligibility(
                state,
                lbl,
                prov,
                ts,
                today,
                rpm_caps,
                rpd_caps,
                is_primary=False,
                hard_rpd_caps=hard_rpd_caps,
                pacing=pacing,
                oc_cooldowns=oc_cooldowns,
                oc_providers=oc_providers,
            )
            if status == "hard_rpd_exceeded":
                continue
            if status == "eligible":
                health_tier, err_rate, streak = _model_health(state, lbl, now=ts)
                degraded_key = (0.0, 0) if health_tier == 0 else (err_rate, streak)
                promo = _go_burn_promotion_rank(lbl, pacing, q_snap, ts) if health_tier == 0 else None
                if promo is not None:
                    promo_rank, promo_tier = promo
                    cap_ok = (
                        (promo_tier == "eco" and promoted_go_eco < MAX_GO_BURN_PROMOTED_ECO)
                        or (promo_tier == "pro" and promoted_go_pro < MAX_GO_BURN_PROMOTED_PRO)
                    )
                    if cap_ok:
                        p_status, _ = _check_eligibility(
                            state,
                            lbl,
                            prov,
                            ts,
                            today,
                            rpm_caps,
                            rpd_caps,
                            is_primary=True,
                            hard_rpd_caps=hard_rpd_caps,
                            pacing=pacing,
                            oc_cooldowns=oc_cooldowns,
                            oc_providers=oc_providers,
                        )
                        if p_status == "eligible":
                            if promo_tier == "eco":
                                promoted_go_eco += 1
                            else:
                                promoted_go_pro += 1
                            promo_score = (
                                0,
                                (0.0, 0),
                                promo_rank,
                                _provider_rpm_count(state, prov),
                                float(last_used.get(lbl, 0.0)),
                                len(primaries) + idx,
                            )
                            eligible_primary.append((promo_score, lbl))
                            continue
                fb_cost_tier = _fallback_cost_tier(lbl, prov, pacing, oc_providers)
                score = (health_tier, degraded_key, fb_cost_tier, len(primaries) + idx)
                if is_last_resort_paid:
                    last_resort_paid_eligible_scored.append((score, lbl))
                else:
                    eligible_fallback_scored.append((score, lbl))
            else:
                if is_last_resort_paid:
                    last_resort_paid_deferred.append(((retry_at, len(primaries) + idx), lbl))
                else:
                    deferred_fallback.append(((retry_at, idx), lbl))

        eligible_primary.sort(key=lambda item: item[0])
        eligible_fallback_scored.sort(key=lambda item: item[0])
        last_resort_paid_eligible_scored.sort(key=lambda item: item[0])
        eligible_fallback = [lbl for _, lbl in eligible_fallback_scored]
        deferred_fallback.sort(key=lambda item: item[0])
        last_resort_paid_deferred.sort(key=lambda item: item[0])

        eligible_count = len(eligible_primary) + len(rpd_demoted_primary) + len(eligible_fallback)
        deferred_primary_kept = deferred_primary
        deferred_fallback_kept = deferred_fallback
        last_resort_paid_deferred_kept = last_resort_paid_deferred
        if eligible_count > 0:
            # Keep cooling models as last resort, but never re-hit an overloaded
            # model while at least one non-cooling candidate is available.
            model_cds = state.get("model_cooldowns") or {}

            def _keep_deferred(item: tuple[tuple[float, int], str]) -> bool:
                info = model_cds.get(item[1])
                reason = str(info.get("reason", "")) if isinstance(info, dict) else ""
                return reason != "http_429_overloaded"

            deferred_primary_kept = [item for item in deferred_primary if _keep_deferred(item)]
            deferred_fallback_kept = [item for item in deferred_fallback if _keep_deferred(item)]
            last_resort_paid_deferred_kept = [
                item for item in last_resort_paid_deferred if _keep_deferred(item)
            ]

        plan: list[tuple[str, bool, bool]] = (
            [(lbl, True, False) for _, lbl in eligible_primary]
            + [(lbl, False, False) for lbl in rpd_demoted_primary]
            + [(lbl, False, False) for lbl in eligible_fallback]
            + [(lbl, False, True) for _, lbl in deferred_primary_kept]
            + [(lbl, False, True) for _, lbl in deferred_fallback_kept]
            + [(lbl, False, False) for _, lbl in last_resort_paid_eligible_scored]
            + [(lbl, False, True) for _, lbl in last_resort_paid_deferred_kept]
        )

        claimed = plan[0][0] if plan else None
        if claimed:
            _stamp_claim(state, claimed, provider_from_label(claimed), ts, today)
        return plan, claimed


def try_claim_candidate(
    label: str,
    is_primary: bool,
    cfg: dict[str, Any] | None = None,
    *,
    allow_deferred: bool = False,
    state_path: Path | None = None,
    lock_path: Path | None = None,
    now: float | None = None,
    quota_snapshot: dict[str, Any] | None = None,
    oc_providers: dict[str, Any] | None = None,
) -> bool:
    """Atomically verify eligibility (unless allow_deferred) and claim a subsequent attempt."""
    if state_path is None:
        state_path = STATE_PATH
    if lock_path is None:
        lock_path = LOCK_PATH
    rpm_caps = _rpm_caps(cfg, quota_path=_quota_path_for(state_path))
    rpd_caps = _primary_rpd_caps(cfg, quota_path=_quota_path_for(state_path))
    hard_rpd_caps = _hard_rpd_caps(cfg, quota_path=_quota_path_for(state_path))
    prov = provider_from_label(label)
    if quota_snapshot is None and state_path == STATE_PATH:
        q_snap = quota_tracker.get_quota_snapshot(cfg, refresh_async=True)
    else:
        q_snap = quota_snapshot
    if oc_providers is None:
        try:
            oc_providers = _load_opencode_providers()
        except Exception:
            oc_providers = {}
    with _locked_state(state_path=state_path, lock_path=lock_path, now=now) as (state, ts):
        today = _today_str(ts)
        pacing = quota_tracker.get_provider_pacing(q_snap, prov, label, now=ts, cfg=cfg)
        status, _ = _check_eligibility(
            state,
            label,
            prov,
            ts,
            today,
            rpm_caps,
            rpd_caps,
            is_primary=is_primary,
            hard_rpd_caps=hard_rpd_caps,
            pacing=pacing,
            oc_cooldowns=_read_opencode_cooldowns(state_path, ts),
            oc_providers=oc_providers,
        )
        if status == "hard_rpd_exceeded":
            return False
        if not allow_deferred and status != "eligible":
            return False
        _stamp_claim(state, label, prov, ts, today)
        return True


def refund_claim(
    label: str,
    *,
    claimed_ts: float | None = None,
    state_path: Path | None = None,
    lock_path: Path | None = None,
    now: float | None = None,
) -> None:
    """Undo one prior RPM/RPD claim when pre-dispatch checks (token window / slot / deadline) reject the attempt."""
    if state_path is None:
        state_path = STATE_PATH
    if lock_path is None:
        lock_path = LOCK_PATH
    prov = provider_from_label(label)
    daily_key = "opencode-go:off_quota" if (prov == "opencode-go" and quota_tracker.is_opencode_go_off_quota(label)) else prov
    with _locked_state(state_path=state_path, lock_path=lock_path, now=now) as (state, ts):
        today = _today_str(ts)
        rpm_list = (state.get("provider_rpm") or {}).get(prov)
        if isinstance(rpm_list, list) and rpm_list:
            if claimed_ts is not None:
                target_ts = float(claimed_ts)
                for idx in range(len(rpm_list) - 1, -1, -1):
                    try:
                        if abs(float(rpm_list[idx]) - target_ts) < 1e-6:
                            rpm_list.pop(idx)
                            break
                    except (TypeError, ValueError):
                        continue
            else:
                rpm_list.pop()
        daily = state.get("provider_daily")
        if isinstance(daily, dict):
            entry = daily.get(daily_key)
            if isinstance(entry, dict) and entry.get("day") == today and int(entry.get("count", 0)) > 0:
                entry["count"] = int(entry.get("count", 0)) - 1
        hist = state.get("provider_history")
        if isinstance(hist, dict):
            day_rec = hist.get(today)
            if isinstance(day_rec, dict):
                prec = day_rec.get(prov)
                if isinstance(prec, dict) and int(prec.get("req", 0)) > 0:
                    prec["req"] = int(prec.get("req", 0)) - 1


def _maintenance_cfg(cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    """Resolve maintenance claim tuning: reserve_frac, min_reserve, daily_cap.

    Reads optional overrides from ``cfg`` (env-style ``DEEPSEEK_MAINT_*`` keys)
    with safe numeric fallbacks to the module defaults.
    """
    c = cfg if isinstance(cfg, dict) else {}
    try:
        reserve_frac = float(
            c.get("DEEPSEEK_MAINT_RESERVE_FRAC", DEFAULT_MAINTENANCE_RESERVE_FRAC)
        )
    except (TypeError, ValueError):
        reserve_frac = DEFAULT_MAINTENANCE_RESERVE_FRAC
    reserve_frac = max(0.05, min(0.90, reserve_frac))
    try:
        min_reserve = int(
            c.get("DEEPSEEK_MAINT_MIN_RESERVE", DEFAULT_MAINTENANCE_MIN_RESERVE)
        )
    except (TypeError, ValueError):
        min_reserve = DEFAULT_MAINTENANCE_MIN_RESERVE
    min_reserve = max(0, min_reserve)
    try:
        daily_cap = int(
            c.get("DEEPSEEK_MAINT_DAILY_CAP", DEFAULT_MAINTENANCE_DAILY_CAP)
        )
    except (TypeError, ValueError):
        daily_cap = DEFAULT_MAINTENANCE_DAILY_CAP
    daily_cap = max(0, daily_cap)
    return {
        "reserve_frac": reserve_frac,
        "min_reserve": min_reserve,
        "daily_cap": daily_cap,
    }


def try_claim_maintenance(
    label: str,
    cfg: dict[str, Any] | None = None,
    *,
    reserve_frac: float | None = None,
    min_reserve: int | None = None,
    daily_maint_cap: int | None = None,
    est_tokens: int = 3500,
    state_path: Path | None = None,
    lock_path: Path | None = None,
    now: float | None = None,
    quota_snapshot: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    """Atomically claim a maintenance call if headroom + interactive reserves allow it.

    Maintenance traffic is low-priority background work that must NEVER consume
    interactive quota, violate RPD/RPM caps, or push any provider into the last
    ``reserve_frac`` of its quota. Interactive RPD budgets are protected by an
    untouchable reserve so maintenance cannot starve primary traffic.
    """
    if state_path is None:
        state_path = STATE_PATH
    if lock_path is None:
        lock_path = LOCK_PATH
    mc = _maintenance_cfg(cfg)
    eff_reserve_frac = (
        max(0.05, min(0.90, float(reserve_frac)))
        if reserve_frac is not None
        else mc["reserve_frac"]
    )
    eff_min_reserve = (
        max(0, int(min_reserve)) if min_reserve is not None else mc["min_reserve"]
    )
    eff_daily_cap = (
        max(0, int(daily_maint_cap)) if daily_maint_cap is not None else mc["daily_cap"]
    )

    prov = provider_from_label(label)
    rpm_caps = _rpm_caps(cfg, quota_path=_quota_path_for(state_path))
    rpd_caps = _primary_rpd_caps(cfg, quota_path=_quota_path_for(state_path))
    hard_rpd_caps = _hard_rpd_caps(cfg, quota_path=_quota_path_for(state_path))

    # Only auto-load a live quota snapshot when operating on the real state path;
    # hermetic tests with a custom ``state_path`` must NEVER read user home state.
    q_snap: dict[str, Any] | None = quota_snapshot
    if q_snap is None and state_path == STATE_PATH:
        try:
            q_snap = quota_tracker.get_quota_snapshot(cfg, refresh_async=True)
        except Exception:
            q_snap = None

    with _locked_state(state_path=state_path, lock_path=lock_path, now=now) as (state, ts):
        today = _today_str(ts)

        # 1. Active model or provider cooldown -> decline.
        model_cooldowns = state.get("model_cooldowns") or {}
        provider_cooldowns = state.get("provider_cooldowns") or {}
        if _cooldown_until_value(_lookup_cooldown_entry(model_cooldowns, label)) > ts:
            return False, "model_cooldown"
        if _cooldown_until_value(_lookup_cooldown_entry(provider_cooldowns, prov)) > ts:
            return False, "provider_cooldown"

        # 2. RPM cap: reserve 1 slot for interactive traffic (when possible).
        rpm_cap = rpm_caps.get(prov)
        if rpm_cap is not None:
            maint_rpm_limit = max(0, rpm_cap - 1) if rpm_cap > 1 else rpm_cap
            if _provider_rpm_count(state, prov) >= maint_rpm_limit:
                return False, "interactive_rpm_reserve"

        # 3. Per-provider maintenance daily budget.
        maint_daily = state.setdefault("maintenance_daily", {})
        maint_entry = maint_daily.get(prov)
        if isinstance(maint_entry, dict) and maint_entry.get("day") == today:
            maint_count = int(maint_entry.get("count", 0))
        else:
            maint_count = 0
            maint_daily[prov] = {"day": today, "count": 0}
        if maint_count >= eff_daily_cap:
            return False, "maintenance_daily_cap"

        # 4. Untouchable interactive RPD reserve.
        daily_key = (
            "opencode-go:off_quota"
            if (prov == "opencode-go" and quota_tracker.is_opencode_go_off_quota(label))
            else prov
        )
        hard_cap = hard_rpd_caps.get(prov)
        primary_cap = rpd_caps.get(prov)
        cap_candidates: list[int] = []
        for candidate in (hard_cap, primary_cap):
            if isinstance(candidate, int) and candidate > 0:
                cap_candidates.append(candidate)
        if cap_candidates:
            cap = min(cap_candidates)
            reserve = max(eff_min_reserve, int(math.ceil(cap * eff_reserve_frac)))
            allowed_total = max(0, cap - reserve)
            today_used = _provider_daily_count(state, daily_key, today)
            if (today_used + 1) > allowed_total:
                return False, f"interactive_rpd_reserve:{today_used}/{cap}:reserve={reserve}"

        # 5. Dynamic quota headroom via quota_tracker.
        ok_headroom, reason_headroom = quota_tracker.check_maintenance_headroom(
            q_snap,
            prov,
            label,
            reserve_frac=eff_reserve_frac,
            est_tokens=est_tokens,
            cfg=cfg,
            quota_path=_quota_path_for(state_path),
            now=ts,
        )
        if not ok_headroom:
            return False, f"interactive_quota_reserve:{reason_headroom}"

        # 6. All checks passed: stamp interactive claim + increment maintenance budget.
        _stamp_claim(state, label, prov, ts, today)
        maint_entry = maint_daily.get(prov)
        if isinstance(maint_entry, dict) and maint_entry.get("day") == today:
            maint_entry["count"] = int(maint_entry.get("count", 0)) + 1
        else:
            maint_daily[prov] = {"day": today, "count": 1}
        return True, "ok"


def refund_maintenance_claim(
    label: str,
    *,
    state_path: Path | None = None,
    lock_path: Path | None = None,
    now: float | None = None,
) -> None:
    """Undo a prior maintenance claim (both interactive RPM/RPD and the maintenance budget)."""
    if state_path is None:
        state_path = STATE_PATH
    if lock_path is None:
        lock_path = LOCK_PATH
    prov = provider_from_label(label)
    refund_claim(label, state_path=state_path, lock_path=lock_path, now=now)
    with _locked_state(state_path=state_path, lock_path=lock_path, now=now) as (state, ts):
        today = _today_str(ts)
        maint_daily = state.get("maintenance_daily")
        if isinstance(maint_daily, dict):
            entry = maint_daily.get(prov)
            if isinstance(entry, dict) and entry.get("day") == today:
                count = int(entry.get("count", 0))
                if count > 0:
                    entry["count"] = count - 1


def record_success(
    label: str,
    latency_s: float,
    *,
    input_tokens: int = 0,
    output_tokens: int = 0,
    state_path: Path | None = None,
    lock_path: Path | None = None,
    now: float | None = None,
) -> None:
    if state_path is None:
        state_path = STATE_PATH
    if lock_path is None:
        lock_path = LOCK_PATH
    in_tok = max(0, int(input_tokens or 0))
    out_tok = max(0, int(output_tokens or 0))
    prov = provider_from_label(label)
    off_quota_go = quota_tracker.is_opencode_go_off_quota(label)
    cleared_prov = False
    with _locked_state(state_path=state_path, lock_path=lock_path, now=now) as (state, ts):
        state.setdefault("model_cooldowns", {}).pop(label, None)
        p_cds = state.setdefault("provider_cooldowns", {})
        if not off_quota_go:
            existing_pcd = p_cds.get(prov)
            existing_reason = (
                str(existing_pcd.get("reason") or "").strip().lower()
                if isinstance(existing_pcd, dict)
                else ""
            )
            existing_until = _cooldown_until_value(existing_pcd)
            is_hard_lock = existing_until > ts and (
                existing_reason in ("http_401", "http_402", "http_429_daily", "http_429_5h")
                or any(tok in existing_reason for tok in ("401", "402", "daily", "paywall", "credit", "billing"))
            )
            if not is_hard_lock:
                p_cds.pop(prov, None)
                cleared_prov = True
        failures = state.setdefault("model_failures", {})
        prev_streak = max(0, int(failures.get(label, 0)))
        last_reason = str((state.get("stats") or {}).get(label, {}).get("last_err_reason") or "")
        if last_reason == "http_429_overloaded" or prev_streak <= 1:
            failures.pop(label, None)
        else:
            failures[label] = prev_streak // 2
        stats = state.setdefault("stats", {}).setdefault(
            label,
            {"ok": 0, "err": 0, "avg_s": 0.0, "last_ok": 0.0},
        )
        ok_count = int(stats.get("ok", 0)) + 1
        prev_avg = float(stats.get("avg_s", 0.0))
        stats["ok"] = ok_count
        stats["avg_s"] = round(latency_s if ok_count == 1 else (0.7 * prev_avg + 0.3 * latency_s), 2)
        if float(latency_s or 0.0) > 0.0:
            stats["sum_s"] = round(float(stats.get("sum_s", 0.0) or 0.0) + float(latency_s), 3)
        stats["last_ok"] = round(ts, 1)
        _update_latency_samples(stats, latency_s)
        success_ts = ts
        if in_tok:
            stats["in_tok"] = int(stats.get("in_tok", 0)) + in_tok
        if out_tok:
            stats["out_tok"] = int(stats.get("out_tok", 0)) + out_tok
        _bump_history(state, _today_str(ts), provider_from_label(label), ok=1, in_tok=in_tok, out_tok=out_tok)
        _bump_model_history(
            state,
            _today_str(ts),
            label,
            ok=1,
            latency_s=latency_s,
            in_tok=in_tok,
            out_tok=out_tok,
            max_s=latency_s,
        )
    _clear_opencode_cooldown_on_success(
        state_path,
        label,
        prov,
        clear_provider=cleared_prov,
        now=success_ts,
    )


COOLDOWN_DAILY_429_FALLBACK_S = 3600.0
COOLDOWN_DAILY_429_MAX_S = 7 * 86400.0
_RETRY_UNIT_S = {
    "ms": 0.001,
    "millisecond": 0.001,
    "milliseconds": 0.001,
    "s": 1.0,
    "sec": 1.0,
    "secs": 1.0,
    "second": 1.0,
    "seconds": 1.0,
    "m": 60.0,
    "min": 60.0,
    "mins": 60.0,
    "minute": 60.0,
    "minutes": 60.0,
    "h": 3600.0,
    "hr": 3600.0,
    "hrs": 3600.0,
    "hour": 3600.0,
    "hours": 3600.0,
    "d": 86400.0,
    "day": 86400.0,
    "days": 86400.0,
}


def _parse_retry_after_seconds_raw(text: str, *, now: float | None = None) -> float | None:
    """Extract provider-supplied retry delay without applying a cooldown floor (capped at 7d)."""
    text = (text or "").lower()
    def _cap(val: float) -> float:
        return max(0.0, min(COOLDOWN_HTTP_429_RETRY_AFTER_MAX_S, val))

    m_ms = re.search(r"retryafterms[\"']?\s*[:=]\s*(\d+)\b", text)
    if m_ms:
        return _cap(float(int(m_ms.group(1))) / 1000.0)
    m_hdr = re.search(r"retry-after[\"']?\s*[:=]\s*(\d+(?:\.\d+)?)", text)
    if m_hdr:
        return _cap(float(m_hdr.group(1)))
    m_try = re.search(
        r"(?:try\s+again|retry)\s+(?:after|in)\s+(\d+(?:\.\d+)?)\s*"
        r"(ms|milliseconds?|s|sec|secs|seconds?|m|min|mins|minutes?|h|hr|hrs|hours?|d|days?)?",
        text,
    )
    if m_try:
        qty = float(m_try.group(1))
        unit = (m_try.group(2) or "s").lower()
        return _cap(qty * _RETRY_UNIT_S.get(unit, 1.0))
    m_reset = re.search(
        r"resets?\s+in\s+(\d+(?:\.\d+)?)\s*(ms|s|sec|secs|seconds?|m|min|mins|minutes?|h|hr|hrs|hours?)?",
        text,
    )
    if m_reset:
        qty = float(m_reset.group(1))
        unit = (m_reset.group(2) or "s").lower()
        return _cap(qty * _RETRY_UNIT_S.get(unit, 1.0))
    ts_ref = time.time() if now is None else now
    for hdr in (
        "x-ratelimit-reset-requests",
        "x-ratelimit-reset-tokens",
        "x-ratelimit-reset-day",
        "x-ratelimit-reset",
    ):
        m_rl = re.search(rf"{hdr}[\"']?\s*[:=]\s*([^\s,;]+)", text)
        if m_rl:
            parsed = quota_tracker.parse_reset_duration_s(m_rl.group(1), ts_ref)
            if parsed is not None:
                return _cap(parsed)
    return None


def _parse_retry_after_seconds(text: str) -> float | None:
    """Extract provider-supplied retry delay (e.g. 'Please try again after 16513 seconds' or retryAfterMs)."""
    secs = _parse_retry_after_seconds_raw(text)
    if secs is None:
        return None
    return max(COOLDOWN_RATE_LIMIT_S, min(COOLDOWN_DAILY_429_MAX_S, secs))


def _is_quota_exhaustion_429(text: str) -> bool:
    return any(
        tok in text
        for tok in (
            "gousagelimiterror",
            "go usage limit",
            "go-usage-limit",
        )
    )


def _is_overload_429(text: str, status_code: int | None, kind: str | None) -> bool:
    if _is_quota_exhaustion_429(text):
        return False
    overloaded = "overloaded" in text
    server_error_429 = "server_error" in text and (
        status_code == 429 or kind == "rate_limit" or bool(re.search(r"\bhttp\s+429\b|\b429\b", text))
    )
    return overloaded or server_error_429


def _overload_cooldown_s(streak: int, retry_after_s: float | None) -> float:
    idx = min(max(int(streak), 1) - 1, len(COOLDOWN_OVERLOAD_STEPS_S) - 1)
    stepped = COOLDOWN_OVERLOAD_STEPS_S[idx]
    retry = float(retry_after_s) if retry_after_s is not None and retry_after_s > 0 else 0.0
    return min(COOLDOWN_OVERLOAD_MAX_S, max(retry, stepped))


def _classify_failure(
    error_text: str,
    status_code: int | None,
    kind: str | None,
    *,
    now: float | None = None,
) -> tuple[str, float, bool]:
    """Return (reason_tag, cooldown_seconds, also_cooldown_provider)."""
    ts_ref = time.time() if now is None else now
    text = (error_text or "").lower()
    if kind == "payload_too_large" or status_code == 413 or re.search(r"http\s+413\b", text):
        return "http_413", COOLDOWN_PAYLOAD_S, False
    is_go_active_zen = any(tok in text for tok in ("freelimitgoactiveerror", "provider.go-active"))
    if is_go_active_zen:
        retry_after = _parse_retry_after_seconds_raw(text, now=ts_ref)
        cd_go = float(retry_after) if retry_after is not None and retry_after > 0 else COOLDOWN_ZEN_GO_ACTIVE_FALLBACK_S
        return "http_429_zen_go_active", cd_go, False
    is_zen_free_limit = any(
        tok in text
        for tok in (
            "free usage limit reached",
            "daily token limit reached",
        )
    )
    is_rate_limit = (
        kind == "rate_limit"
        or status_code == 429
        or is_zen_free_limit
        or (status_code is None and bool(re.search(r"\bhttp\s+429\b|\b429\b", text)))
        or "rate limit" in text
        or "too many requests" in text
    )
    if is_rate_limit:
        if common.is_concurrency_429(text):
            return "http_429_concurrency", COOLDOWN_CONCURRENCY_429_S, False
        if common.is_transient_capacity_429(text):
            ra_cap = _parse_retry_after_seconds_raw(text, now=ts_ref)
            return "http_429_capacity", min(COOLDOWN_CAPACITY_429_MAX_S, max(COOLDOWN_CAPACITY_429_S, float(ra_cap))) if (ra_cap and ra_cap > 0) else COOLDOWN_CAPACITY_429_S, False
        is_daily = is_zen_free_limit or common.is_daily_quota_429(text)
        if is_daily:
            daily_cd = _parse_retry_after_seconds_raw(text, now=ts_ref)
            if daily_cd is None or daily_cd <= 0:
                daily_cd = max(60.0, quota_tracker._next_utc_midnight_ts(ts_ref) - ts_ref)
            else:
                daily_cd = max(COOLDOWN_RATE_LIMIT_S, min(COOLDOWN_DAILY_429_MAX_S, daily_cd))
            return "http_429_daily", daily_cd, True
        is_5h = common.is_rolling_5h_429(text)
        if is_5h:
            ra_5h = _parse_retry_after_seconds_raw(text, now=ts_ref)
            cd_5h = max(COOLDOWN_RATE_LIMIT_S, min(COOLDOWN_DAILY_429_MAX_S, ra_5h)) if (ra_5h and ra_5h > 0) else 900.0
            return "http_429_5h", cd_5h, True
        if _is_quota_exhaustion_429(text):
            ra_go = _parse_retry_after_seconds_raw(text, now=ts_ref)
            go_cd = max(COOLDOWN_RATE_LIMIT_S, min(COOLDOWN_DAILY_429_MAX_S, ra_go)) if (ra_go and ra_go > 0) else COOLDOWN_DAILY_429_FALLBACK_S
            return "http_429_5h", go_cd, True
        if _is_overload_429(text, status_code, kind):
            return "http_429_overloaded", COOLDOWN_OVERLOAD_STEPS_S[0], False
        retry_after = _parse_retry_after_seconds_raw(text, now=ts_ref)
        cd_429 = COOLDOWN_RATE_LIMIT_S
        if retry_after is not None and retry_after > 0:
            cd_429 = max(COOLDOWN_CONCURRENCY_429_S, min(COOLDOWN_DAILY_429_MAX_S, retry_after))
        return "http_429", cd_429, True
    if kind == "payment_required" or status_code == 402 or re.search(r"http\s+402\b", text):
        billing_long = any(tok in text for tok in ("top up", "top-up", "apinex"))
        return "http_402", (COOLDOWN_APINEX_402_S if billing_long else COOLDOWN_FORBIDDEN_S), True
    if (
        status_code == 404
        or re.search(r"http\s+404\b", text)
        or "no endpoints found" in text
        or "model not found" in text
        or "not a valid model" in text
    ):
        return "http_404", COOLDOWN_NOT_FOUND_S, False
    if kind == "forbidden" or status_code in (401, 403) or re.search(r"http\s+(401|403)\b", text):
        return f"http_{status_code or '403'}", COOLDOWN_FORBIDDEN_S, status_code == 401
    if kind in ("timeout", "degenerate", "empty", "server_error", "network", "upstream_error"):
        return kind, COOLDOWN_TRANSIENT_BASE_S, False
    if status_code is not None and status_code >= 500:
        return f"http_{status_code}", COOLDOWN_TRANSIENT_BASE_S, False
    return "error", COOLDOWN_TRANSIENT_BASE_S, False


def record_failure(
    label: str,
    error_text: str,
    *,
    status_code: int | None = None,
    kind: str | None = None,
    latency_s: float = 0.0,
    input_tokens: int = 0,
    output_tokens: int = 0,
    state_path: Path | None = None,
    lock_path: Path | None = None,
    now: float | None = None,
    retry_after_s: float | None = None,
) -> None:
    if state_path is None:
        state_path = STATE_PATH
    if lock_path is None:
        lock_path = LOCK_PATH
    prov = provider_from_label(label)
    ts_eval = time.time() if now is None else now
    reason, base_cd, provider_level = _classify_failure(error_text, status_code, kind, now=ts_eval)
    retry_after = float(retry_after_s) if (retry_after_s is not None and float(retry_after_s) > 0) else _parse_retry_after_seconds_raw((error_text or "").lower(), now=ts_eval)
    known_until = 0.0
    if reason in quota_tracker.QUOTA_RESET_REASONS:
        quota_path = state_path.parent / "quota-state.json"
        quota_lock = state_path.parent / ".quota-state.lock"
        try:
            snap = quota_tracker.get_quota_snapshot(
                refresh_async=False,
                state_path=quota_path,
                lock_path=quota_lock,
                now=now,
            )
        except Exception:
            snap = {}
        try:
            known_until = quota_tracker.resolve_known_reset_ts(
                snap,
                prov,
                now=now if now is not None else time.time(),
                reason=reason,
                error_text=error_text or "",
            )
        except Exception:
            known_until = 0.0
    recorded_until = 0.0
    recorded_reason = reason
    with _locked_state(state_path=state_path, lock_path=lock_path, now=now) as (state, ts):
        if reason == "http_429_concurrency":
            state.setdefault("model_cooldowns", {})[label] = {
                "until": round(ts + COOLDOWN_CONCURRENCY_429_S, 1),
                "reason": reason,
                "streak": 0,
            }
            recorded_until = ts + COOLDOWN_CONCURRENCY_429_S
            return

        failures = state.setdefault("model_failures", {})
        streak = int(failures.get(label, 0)) + 1
        failures[label] = streak

        stats = state.setdefault("stats", {}).setdefault(
            label,
            {"ok": 0, "err": 0, "avg_s": 0.0, "last_ok": 0.0},
        )
        total_err = int(stats.get("err", 0)) + 1
        total_ok = int(stats.get("ok", 0))

        if reason in ("http_429_daily", "http_429_5h", "http_429_zen_go_active"):
            cd_s = base_cd
        elif reason == "http_429_capacity":
            cd_s = min(COOLDOWN_CAPACITY_429_MAX_S, max(float(retry_after or 0.0), min(COOLDOWN_CAPACITY_429_MAX_S, COOLDOWN_CAPACITY_429_S * min(streak, 4))))
        elif reason == "http_429_overloaded":
            cd_s = _overload_cooldown_s(streak, retry_after)
        elif reason == "http_429":
            cd_s = base_cd
        elif reason == "http_413":
            cd_s = COOLDOWN_PAYLOAD_S
        elif reason == "http_404":
            cd_s = COOLDOWN_NOT_FOUND_S
        elif reason == "http_402":
            cd_s = base_cd
        elif reason.startswith("http_40"):
            cd_s = COOLDOWN_FORBIDDEN_S
        else:
            cd_s = min(COOLDOWN_TRANSIENT_MAX_S, base_cd * (2 ** min(streak - 1, 5)))
            err_s = float(stats.get("err_s", 0.0))
            sum_s = float(stats.get("sum_s", 0.0))
            wasted_ratio = (err_s / (sum_s + err_s)) if (sum_s + err_s) > 0 else 0.0
            is_chronic_err = total_err >= 4 and (total_err / (total_ok + total_err + 2.0)) >= 0.60
            is_chronic_waste = err_s >= 120.0 and wasted_ratio >= 0.65
            if is_chronic_err or is_chronic_waste:
                chronic_cd = COOLDOWN_CHRONIC_MIN_S * (2 ** min(streak - 1, 1))
                cd_s = min(COOLDOWN_TRANSIENT_MAX_S, max(cd_s, chronic_cd))

        text_low = (error_text or "").lower()
        has_retry_after = (
            retry_after is not None
            and retry_after > 0
            and reason not in ("http_429_overloaded", "http_429_capacity")
        )
        if has_retry_after:
            clamped_ra = max(COOLDOWN_CONCURRENCY_429_S, min(COOLDOWN_DAILY_429_MAX_S, float(retry_after)))
            if reason in ("http_401", "http_402", "http_403"):
                cd_s = max(cd_s, clamped_ra)
            elif reason in ("http_429_daily", "http_429_5h"):
                cd_s = max(COOLDOWN_RATE_LIMIT_S, clamped_ra)
            elif reason == "http_429_zen_go_active":
                cd_s = float(retry_after)
            else:
                cd_s = clamped_ra
        if known_until > ts and reason in quota_tracker.QUOTA_RESET_REASONS:
            known_cd = max(COOLDOWN_CONCURRENCY_429_S, min(COOLDOWN_DAILY_429_MAX_S, known_until - ts))
            if not has_retry_after and reason in ("http_429_daily", "http_429_5h"):
                cd_s = known_cd
            else:
                cd_s = max(cd_s, known_cd)
        if reason == "http_402" and (prov == "apinex" or "top up" in text_low or "top-up" in text_low):
            cd_s = max(cd_s, COOLDOWN_APINEX_402_S)

        state.setdefault("model_cooldowns", {})[label] = {
            "until": round(ts + cd_s, 1),
            "reason": reason,
            "streak": streak,
        }
        recorded_until = ts + cd_s
        recorded_reason = reason
        is_multi_model_402 = False
        if reason == "http_402":
            p402 = state.setdefault("provider_402_models", {})
            models_402 = p402.setdefault(prov, {})
            models_402[label] = round(ts, 1)
            cutoff_402 = ts - PAYMENT_402_WINDOW_S
            models_402 = {
                lbl: float(t_val)
                for lbl, t_val in models_402.items()
                if isinstance(t_val, (int, float)) and float(t_val) > cutoff_402
            }
            p402[prov] = models_402
            is_multi_model_402 = len(models_402) >= 2

        gemini_model_only_429 = prov == "gemini" and reason in (
            "http_429",
            "http_429_daily",
            "http_429_5h",
        )
        if provider_level and not gemini_model_only_429 and (
            (reason == "http_429" and prov in CAPPED_RPM_PROVIDERS)
            or reason in ("http_401", "http_429_daily", "http_429_5h")
            or (
                reason == "http_402"
                and (
                    is_multi_model_402
                    or prov in ("openrouter_paid", "opencode-go", "apinex")
                    or any(
                        tok in (error_text or "").lower()
                        for tok in common.PAYWALL_402_TOKENS
                    )
                )
            )
        ):
            if reason in ("http_429_daily", "http_429_5h", "http_402"):
                prov_cd = cd_s
            elif reason == "http_401":
                prov_cd = COOLDOWN_FORBIDDEN_S
            else:
                prov_cd = COOLDOWN_PROVIDER_429_S
            state.setdefault("provider_cooldowns", {})[prov] = {
                "until": round(ts + prov_cd, 1),
                "reason": reason,
            }

        stats["err"] = total_err
        stats["last_err"] = round(ts, 1)
        stats["last_err_reason"] = reason
        err_lat = max(0.0, float(latency_s or 0.0))
        err_in = max(0, int(input_tokens or 0))
        err_out = max(0, int(output_tokens or 0))
        if err_lat > 0.0:
            stats["err_s"] = round(float(stats.get("err_s", 0.0) or 0.0) + err_lat, 2)
        if err_in > 0:
            stats["err_in_tok"] = int(stats.get("err_in_tok", 0) or 0) + err_in
        if err_out > 0:
            stats["err_out_tok"] = int(stats.get("err_out_tok", 0) or 0) + err_out
        _bump_history(state, _today_str(ts), prov, err=1)
        _bump_model_history(
            state,
            _today_str(ts),
            label,
            err=1,
            err_s=err_lat,
            err_in_tok=err_in,
            err_out_tok=err_out,
        )

        should_auto_sync = False
        if (
            (reason == "http_404" or (reason == "http_402" and prov != "openrouter_paid"))
            and common.is_auto_managed_provider(prov)
            and state_path == STATE_PATH
            and AUTO_SYNC_BIN.exists()
        ):
            last_sync = float(state.get("last_auto_sync", 0.0) or 0.0)
            if ts - last_sync >= AUTO_SYNC_DEBOUNCE_S:
                state["last_auto_sync"] = round(ts, 1)
                should_auto_sync = True

    if should_auto_sync:
        try:
            import subprocess

            subprocess.Popen(
                [str(AUTO_SYNC_BIN), "maintain", "--sync"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        except Exception as exc:
            sys.stderr.write(
                f"[free-router] warning: auto-sync spawn failed ({type(exc).__name__}): {exc}\n"
            )

    if recorded_until > 0 and prov in common.DEFAULT_PROVIDER_TOKEN_WINDOWS:
        try:
            q_state_path = state_path.parent / "quota-state.json"
            q_lock_path = state_path.parent / ".quota-state.lock"
            quota_tracker.record_token_window_429(
                prov,
                recorded_reason,
                retry_after_s=max(1.0, recorded_until - (now if now is not None else time.time())),
                is_daily=recorded_reason == "http_429_daily",
                is_rolling_5h=recorded_reason == "http_429_5h",
                state_path=q_state_path,
                lock_path=q_lock_path,
                now=now,
            )
        except Exception as exc:
            sys.stderr.write(
                f"[free-router] warning: record_token_window_429 failed ({type(exc).__name__}): {exc}\n"
            )


def reset_cooldowns(*, state_path: Path | None = None, lock_path: Path | None = None) -> None:
    if state_path is None:
        state_path = STATE_PATH
    if lock_path is None:
        lock_path = LOCK_PATH
    with _locked_state(state_path=state_path, lock_path=lock_path) as (state, _ts):
        state["model_cooldowns"] = {}
        state["provider_cooldowns"] = {}
        state["model_failures"] = {}


def get_runtime_health(
    *,
    window_days: int = 3,
    state_path: Path | None = None,
    now: float | None = None,
) -> dict[str, dict[str, Any]]:
    """Return rolling per-model runtime reliability metrics from router-state.json.

    Prefers the rolling `model_history` window (last `window_days` UTC days).
    Falls back to `stats` ONLY for models without rolling history yet whose
    latest activity is within `window_days`, so existing deployments gain
    immediate feedback without being haunted by stale all-time counts once
    rolling buckets accumulate.
    """
    if state_path is None:
        state_path = STATE_PATH
    ts = float(now if now is not None else time.time())
    state = _read_state_unlocked(state_path, ts)
    days = max(1, int(window_days))
    cutoff_day = _day_offset_str(ts, days - 1)
    cutoff_ts = ts - days * 86400.0

    agg: dict[str, dict[str, float]] = {}
    mhist = state.get("model_history") or {}
    if isinstance(mhist, dict):
        for day_key, bucket in mhist.items():
            if not isinstance(day_key, str) or day_key < cutoff_day or not isinstance(bucket, dict):
                continue
            for label, row in bucket.items():
                if not isinstance(row, dict):
                    continue
                cur = agg.setdefault(
                    label,
                    {
                        "ok": 0.0,
                        "err": 0.0,
                        "sum_s": 0.0,
                        "err_s": 0.0,
                        "err_in_tok": 0.0,
                        "err_out_tok": 0.0,
                        "max_s": 0.0,
                    },
                )
                cur["ok"] += float(row.get("ok", 0) or 0)
                cur["err"] += float(row.get("err", 0) or 0)
                cur["sum_s"] += float(row.get("sum_s", 0.0) or 0.0)
                cur["err_s"] += float(row.get("err_s", 0.0) or 0.0)
                cur["err_in_tok"] += float(row.get("err_in_tok", 0) or 0)
                cur["err_out_tok"] += float(row.get("err_out_tok", 0) or 0)
                cur["max_s"] = max(cur["max_s"], float(row.get("max_s", 0.0) or 0.0))

    failures = state.get("model_failures") or {}
    cooldowns = state.get("model_cooldowns") or {}
    stats = state.get("stats") or {}

    all_labels = set(agg.keys()) | set(failures.keys()) | set(cooldowns.keys()) | set(stats.keys())
    out: dict[str, dict[str, Any]] = {}
    for label in all_labels:
        source = "rolling"
        st = stats.get(label) if isinstance(stats, dict) else None
        st_dict = st if isinstance(st, dict) else {}
        if label in agg:
            ok = int(agg[label]["ok"])
            err = int(agg[label]["err"])
            sum_s = float(agg[label]["sum_s"])
            avg_s = round(sum_s / ok, 2) if ok > 0 else 0.0
            err_s = round(float(agg[label]["err_s"]), 2)
            err_tok = int(agg[label]["err_in_tok"] + agg[label]["err_out_tok"])
            hist_max_s = float(agg[label]["max_s"])
        else:
            if st_dict:
                last_act = max(float(st_dict.get("last_ok", 0.0) or 0.0), float(st_dict.get("last_err", 0.0) or 0.0))
                if last_act >= cutoff_ts:
                    ok = int(st_dict.get("ok", 0) or 0)
                    err = int(st_dict.get("err", 0) or 0)
                    avg_s = float(st_dict.get("avg_s", 0.0) or 0.0)
                    sum_s = avg_s * ok
                    err_s = round(float(st_dict.get("err_s", 0.0) or 0.0), 2)
                    err_tok = int(st_dict.get("err_in_tok", 0) or 0) + int(st_dict.get("err_out_tok", 0) or 0)
                    hist_max_s = float(st_dict.get("max_s", 0.0) or 0.0)
                    source = "stats_bootstrap"
                else:
                    ok, err, avg_s, sum_s, err_s, err_tok, hist_max_s = 0, 0, 0.0, 0.0, 0.0, 0, 0.0
            else:
                ok, err, avg_s, sum_s, err_s, err_tok, hist_max_s = 0, 0, 0.0, 0.0, 0.0, 0, 0.0

        total = ok + err
        streak = int(failures.get(label, 0) or 0) if isinstance(failures, dict) else 0
        cd = cooldowns.get(label) if isinstance(cooldowns, dict) else None
        in_cd = isinstance(cd, dict) and float(cd.get("until", 0.0) or 0.0) > ts
        if total == 0 and streak == 0 and not in_cd:
            continue
        err_rate = round(err / total, 4) if total > 0 else (1.0 if streak > 0 else 0.0)
        if ok > 0:
            p95_s = round(float(st_dict.get("p95_s", 0.0) or 0.0), 3)
            raw_lat = st_dict.get("lat_samples")
            lat_sample_count = len(raw_lat) if isinstance(raw_lat, list) else (ok if p95_s > 0.0 else 0)
        else:
            p95_s = 0.0
            lat_sample_count = 0
        max_s = round(max(hist_max_s, float(st_dict.get("max_s", 0.0) or 0.0)), 3)
        total_time = sum_s + err_s
        wasted_time_ratio = round(err_s / total_time, 4) if total_time > 0.0 else 0.0
        out[label] = {
            "ok": ok,
            "err": err,
            "total": total,
            "err_rate": err_rate,
            "avg_s": avg_s,
            "err_s": err_s,
            "err_tok": err_tok,
            "p95_s": p95_s,
            "lat_sample_count": lat_sample_count,
            "max_s": max_s,
            "wasted_time_ratio": wasted_time_ratio,
            "fail_streak": streak,
            "in_cooldown": in_cd,
            "cooldown_reason": str(cd.get("reason", "")) if in_cd and isinstance(cd, dict) else "",
            "source": source,
        }
    return out


def get_status_snapshot(
    cfg: dict[str, Any] | None = None,
    *,
    state_path: Path | None = None,
    lock_path: Path | None = None,
    refresh_quota: bool = False,
    quota_snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if state_path is None:
        state_path = STATE_PATH
    if lock_path is None:
        lock_path = LOCK_PATH
    with _read_state_locked(state_path=state_path, lock_path=lock_path) as (state, ts):
        today = _today_str(ts)
        rpm_caps = _rpm_caps(cfg, quota_path=_quota_path_for(state_path))
        rpd_caps = _primary_rpd_caps(cfg, quota_path=_quota_path_for(state_path))
        hard_rpd_caps = _hard_rpd_caps(cfg, quota_path=_quota_path_for(state_path))
        providers: dict[str, Any] = {}
        maint_daily = state.get("maintenance_daily")
        maint_daily = maint_daily if isinstance(maint_daily, dict) else {}
        all_provs = (
            set(state.get("provider_rpm", {}).keys())
            | set(state.get("provider_daily", {}).keys())
            | set(rpm_caps.keys())
            | set(rpd_caps.keys())
            | set(hard_rpd_caps.keys())
            | set(maint_daily.keys())
        )
        for prov in sorted(all_provs):
            p_cd = (state.get("provider_cooldowns") or {}).get(prov)
            m_entry = maint_daily.get(prov)
            maint_today = (
                int(m_entry.get("count", 0))
                if isinstance(m_entry, dict) and m_entry.get("day") == today
                else 0
            )
            providers[prov] = {
                "rpm_60s": _provider_rpm_count(state, prov),
                "rpm_cap": rpm_caps.get(prov),
                "today": _provider_daily_count(state, prov, today),
                "primary_rpd_cap": rpd_caps.get(prov),
                "hard_rpd_cap": hard_rpd_caps.get(prov),
                "cooldown_s": round(max(0.0, float(p_cd["until"]) - ts), 1) if p_cd else 0.0,
                "maint_today": maint_today,
            }
        cooldowns = {
            lbl: {
                "remaining_s": round(max(0.0, float(info["until"]) - ts), 1),
                "reason": info.get("reason", ""),
            }
            for lbl, info in sorted((state.get("model_cooldowns") or {}).items())
        }
    if quota_snapshot is not None:
        q_snap = quota_snapshot
    elif state_path == STATE_PATH:
        q_snap = quota_tracker.get_quota_snapshot(cfg, refresh=refresh_quota, refresh_async=not refresh_quota)
    else:
        q_snap = None
    return {
        "today": today,
        "providers": providers,
        "cooldowns": cooldowns,
        "stats": dict(sorted((state.get("stats") or {}).items())),
        "history": dict(sorted((state.get("provider_history") or {}).items())),
        "quota": q_snap,
    }


def record_critic_verdict(
    label: str,
    verdict: str | None,
    *,
    reviewed_model: str | None = None,
    state_path: Path | None = None,
    lock_path: Path | None = None,
    now: float | None = None,
) -> None:
    """Record a parsed critic review verdict (PASS / CHANGES_REQUESTED / unknown).

    When *reviewed_model* is supplied, also tracks acceptance vs CHANGES_REQUESTED
    on the reviewed generator model so critic rejections are distinguished from
    mere transport successes.
    """
    if state_path is None:
        state_path = STATE_PATH
    if lock_path is None:
        lock_path = LOCK_PATH
    if not label:
        return
    norm = str(verdict or "").strip().upper()
    bucket = "pass" if norm == "PASS" else "changes_requested" if norm == "CHANGES_REQUESTED" else "unknown"
    with _locked_state(state_path=state_path, lock_path=lock_path, now=now) as (state, _ts):
        stats = state.setdefault("stats", {})
        totals = stats.setdefault("critic_verdicts", {})
        totals[bucket] = int(totals.get(bucket, 0) or 0) + 1
        by_model = stats.setdefault("critic_by_model", {})
        m_counts = by_model.setdefault(label, {})
        m_counts[bucket] = int(m_counts.get(bucket, 0) or 0) + 1
        if reviewed_model:
            rev_by_model = stats.setdefault("critic_reviewed_by_model", {})
            r_counts = rev_by_model.setdefault(reviewed_model, {})
            r_counts[bucket] = int(r_counts.get(bucket, 0) or 0) + 1
