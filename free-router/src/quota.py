#!/usr/bin/env python3
"""Dynamic quota & burn-rate pacing tracker for free-router and OpenCode.

Tracks live remaining quota across configured providers without blocking hot
request paths:
- OpenCode Go: GET https://opencode.ai/inference/go/v1/usage (rolling 5h,
  weekly, monthly percentages + exact resetsAt timestamps), cached 5 min.
- OpenRouter: GET https://openrouter.ai/api/v1/key (daily :free usage and
  paid key limit_remaining), cached 10 min. Paid credits NEVER enter burn
  mode; only expiring/resetting quotas do.
- Groq & OpenAI-compatible providers: passive capture of HTTP response
  headers (x-ratelimit-remaining-requests/tokens, reset, retry-after).

Persists an atomic, 0600-protected JSON snapshot at
`~/.gemini/config/free-router/quota-state.json` shared with OpenCode's
`subagent-model-guard` plugin.
"""

from __future__ import annotations

import contextlib
import datetime as _dt
import fcntl
import json
import os
import re
import threading
import time
from pathlib import Path
from typing import Any, Iterator

import common

STATE_DIR = Path.home() / ".gemini" / "config" / "free-router"
QUOTA_STATE_PATH = STATE_DIR / "quota-state.json"
QUOTA_LOCK_PATH = STATE_DIR / ".quota-state.lock"

OPENCODE_GO_USAGE_URL = "https://opencode.ai/inference/go/v1/usage"
OPENROUTER_KEY_URL = "https://openrouter.ai/api/v1/key"
OPENCODE_JSON_PATH = Path.home() / ".config" / "opencode" / "opencode.json"
OPENCODE_AUTH_PATH = Path.home() / ".local" / "share" / "opencode" / "auth.json"
OPENCODE_DB_PATH = Path.home() / ".local" / "share" / "opencode" / "opencode.db"
ENV_PATH = Path.home() / ".gemini" / "config" / "free-router.env"

OPENCODE_GO_OFF_QUOTA_MODELS = common.OPENCODE_GO_OFF_QUOTA_DEFAULT

OPENCODE_GO_TTL_S = 300.0
OPENROUTER_TTL_S = 600.0
FAILURE_BACKOFF_S = 120.0
HEADER_STALE_S = 3600.0
OPENROUTER_PAID_MIN_REMAINING_USD = 0.25

TOKEN_WINDOW_ROLLING_S = 5 * 3600
TOKEN_WINDOW_RETENTION_S = 26 * 3600
TOKEN_WINDOW_CONSERVE_PCT = 85.0
TOKEN_WINDOW_HARD_BLOCK_PCT = 97.0
TOKEN_WINDOW_MIN_REMAINING = 32_000
OPENCODE_USAGE_SYNC_TTL_S = 20.0
APINEX_402_BACKOFF_S = 18 * 3600.0
HARD_LIMIT_FALLBACK_S = 3600.0
DEFAULT_MAINTENANCE_RESERVE_FRAC = 0.30
CREDIT_POOL_TTL_S = 300.0
CREDIT_POOL_ROLLING_CYCLE_S = 30 * 86400.0
CREDIT_POOL_DAILY_CYCLE_S = 86400.0

_REFRESH_LOCK = threading.Lock()
_REFRESH_IN_FLIGHT = False

_DURATION_PART_RE = re.compile(r"(\d+(?:\.\d+)?)\s*(ms|s|m|h|d)", re.IGNORECASE)
_TRY_AGAIN_RE = re.compile(
    r"(?:try\s+again|retry)\s+(?:after|in)\s+(\d+(?:\.\d+)?)\s*"
    r"(ms|milliseconds?|s|sec|secs|seconds?|m|min|mins|minutes?|h|hr|hrs|hours?|d|days?)?",
    re.IGNORECASE,
)
_OPENCODE_USAGE_TABLES = frozenset({"session_message", "message"})


def _is_placeholder_key(val: str) -> bool:
    s = (val or "").strip()
    return (
        not s
        or s.startswith("__YOUR_")
        or s in ("COLLE_TA_CLE_ICI", "YOUR_API_KEY")
        or s.startswith("dsh:")
    )


def _empty_quota_state() -> dict[str, Any]:
    return {
        "version": 1,
        "updated_at": 0.0,
        "opencode_go": {},
        "openrouter": {},
        "headers": {},
        "token_windows": {},
        "credit_pools": {},
    }


def _utc_day_str(ts: float) -> str:
    return _dt.datetime.fromtimestamp(ts, tz=_dt.timezone.utc).strftime("%Y-%m-%d")


def _next_utc_midnight_ts(ts: float) -> float:
    dt = _dt.datetime.fromtimestamp(ts, tz=_dt.timezone.utc)
    nxt = _dt.datetime(dt.year, dt.month, dt.day, tzinfo=_dt.timezone.utc) + _dt.timedelta(days=1)
    return nxt.timestamp()


def _next_pacific_midnight_ts(now_ts: float) -> float:
    try:
        from zoneinfo import ZoneInfo

        tz = ZoneInfo("America/Los_Angeles")
    except Exception:
        tz = _dt.timezone(_dt.timedelta(hours=-8))
    dt = _dt.datetime.fromtimestamp(now_ts, tz=tz)
    nxt = (dt + _dt.timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    return nxt.timestamp()


def _next_month_start_ts(now_ts: float) -> float:
    dt = _dt.datetime.fromtimestamp(now_ts, tz=_dt.timezone.utc)
    if dt.month == 12:
        nxt = _dt.datetime(dt.year + 1, 1, 1, tzinfo=_dt.timezone.utc)
    else:
        nxt = _dt.datetime(dt.year, dt.month + 1, 1, tzinfo=_dt.timezone.utc)
    return nxt.timestamp()


def _format_compact_tokens(n: int) -> str:
    val = max(0, int(n))
    if val >= 1_000_000:
        num = f"{val / 1_000_000:.2f}".rstrip("0").rstrip(".")
        return f"{num}M"
    if val >= 1_000:
        num = f"{val / 1_000:.1f}".rstrip("0").rstrip(".")
        return f"{num}K"
    return str(val)


def get_token_window_limits(prov: str, cfg: dict[str, Any] | None = None) -> tuple[int, int]:
    """Return (rolling_5h_tokens_limit, daily_tokens_limit) for a token-window provider."""
    p = (prov or "").strip().lower()
    defaults = common.DEFAULT_PROVIDER_TOKEN_WINDOWS.get(p) or {}
    lim_5h = int(defaults.get("rolling_5h_tokens") or 0)
    lim_day = int(defaults.get("daily_tokens") or 0)
    tag = p.upper().replace("-", "_")
    for key, is_5h in ((f"DEEPSEEK_{tag}_5H_TOKENS", True), (f"DEEPSEEK_{tag}_DAILY_TOKENS", False)):
        raw = None
        if isinstance(cfg, dict) and key in cfg and str(cfg.get(key) or "").strip():
            raw = str(cfg.get(key)).strip()
        elif os.environ.get(key, "").strip():
            raw = os.environ.get(key, "").strip()
        if raw is not None and raw.isdigit():
            val = max(0, int(raw))
            if is_5h:
                lim_5h = val
            else:
                lim_day = val
    return lim_5h, lim_day


def _iter_token_buckets(raw_buckets: Any) -> list[tuple[int, int]]:
    items: list[tuple[int, int]] = []
    if not isinstance(raw_buckets, dict):
        return items
    for k, v in raw_buckets.items():
        try:
            minute = int(k)
            tok = max(0, int(v or 0))
        except (TypeError, ValueError):
            continue
        if tok > 0:
            items.append((minute, tok))
    items.sort()
    return items


def _token_window_hard_blocked(used: int, limit: int) -> bool:
    if limit <= 0:
        return False
    remaining = max(0, limit - used)
    pct = (used * 100.0 / limit) if limit > 0 else 0.0
    return pct >= TOKEN_WINDOW_HARD_BLOCK_PCT or remaining < TOKEN_WINDOW_MIN_REMAINING


def compute_rolling_5h_free_up_ts(
    raw_buckets: Any,
    now: float,
    lim_5h: int,
) -> float:
    """Return the timestamp when enough oldest 5h buckets expire to leave hard-block."""
    cutoff_5h = now - TOKEN_WINDOW_ROLLING_S
    active: list[tuple[int, int]] = []
    used = 0
    for minute, tok in _iter_token_buckets(raw_buckets):
        b_ts = minute * 60.0
        if b_ts > cutoff_5h and b_ts <= now + 120.0:
            active.append((minute, tok))
            used += tok
    if not active:
        return 0.0
    oldest_expiry = float(active[0][0] * 60) + TOKEN_WINDOW_ROLLING_S
    if lim_5h <= 0 or not _token_window_hard_blocked(used, lim_5h):
        return oldest_expiry
    remaining_used = used
    for minute, tok in active:
        remaining_used -= tok
        expire_at = float(minute * 60) + TOKEN_WINDOW_ROLLING_S
        if not _token_window_hard_blocked(remaining_used, lim_5h):
            return expire_at
    return float(active[-1][0] * 60) + TOKEN_WINDOW_ROLLING_S


def compute_token_window_pacing(
    prov: str,
    entry: dict[str, Any] | None,
    now: float,
    *,
    cfg: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute live rolling-5h and UTC-daily token usage + pacing directives."""
    p = (prov or "").strip().lower()
    lim_5h, lim_day = get_token_window_limits(p, cfg=cfg)
    raw_buckets = (entry or {}).get("buckets") if isinstance(entry, dict) else None
    today_utc = _utc_day_str(now)
    cutoff_5h = now - TOKEN_WINDOW_ROLLING_S

    used_5h = 0
    used_day = 0
    if isinstance(raw_buckets, dict):
        for minute, tok in _iter_token_buckets(raw_buckets):
            b_ts = minute * 60.0
            if b_ts > cutoff_5h and b_ts <= now + 120.0:
                used_5h += tok
            if _utc_day_str(b_ts) == today_utc:
                used_day += tok

    rem_5h = max(0, lim_5h - used_5h) if lim_5h > 0 else 0
    rem_day = max(0, lim_day - used_day) if lim_day > 0 else 0
    pct_5h = round((used_5h * 100.0 / lim_5h), 2) if lim_5h > 0 else 0.0
    pct_day = round((used_day * 100.0 / lim_day), 2) if lim_day > 0 else 0.0
    reset_5h = compute_rolling_5h_free_up_ts(raw_buckets, now, lim_5h)
    reset_day = _next_utc_midnight_ts(now)

    blocked_until = float((entry or {}).get("blocked_until") or 0.0) if isinstance(entry, dict) else 0.0
    blocked_reason = str((entry or {}).get("blocked_reason") or "") if isinstance(entry, dict) else ""

    mode = "normal"
    hard_block = False
    demote_primary = False
    defer_until = 0.0
    reason = "ok"

    if blocked_until > now:
        mode = "conserve"
        hard_block = True
        demote_primary = True
        defer_until = blocked_until
        reason = blocked_reason or "upstream 429 cooldown"
    elif lim_5h > 0 and (pct_5h >= TOKEN_WINDOW_HARD_BLOCK_PCT or rem_5h < TOKEN_WINDOW_MIN_REMAINING):
        mode = "conserve"
        hard_block = True
        demote_primary = True
        defer_until = reset_5h if reset_5h > now else now + 300.0
        reason = f"5h token cap ({_format_compact_tokens(used_5h)}/{_format_compact_tokens(lim_5h)})"
    elif lim_day > 0 and (pct_day >= TOKEN_WINDOW_HARD_BLOCK_PCT or rem_day < TOKEN_WINDOW_MIN_REMAINING):
        mode = "conserve"
        hard_block = True
        demote_primary = True
        defer_until = reset_day
        reason = f"daily token cap ({_format_compact_tokens(used_day)}/{_format_compact_tokens(lim_day)})"
    elif (lim_5h > 0 and pct_5h >= TOKEN_WINDOW_CONSERVE_PCT) or (lim_day > 0 and pct_day >= TOKEN_WINDOW_CONSERVE_PCT):
        mode = "conserve"
        demote_primary = True
        reason = f"token budget high (5h {pct_5h:.0f}%, day {pct_day:.0f}%)"

    return {
        "provider": p,
        "mode": mode,
        "hard_block": hard_block,
        "demote_primary": demote_primary,
        "defer_until": round(defer_until, 1),
        "reason": reason,
        "utc_day": today_utc,
        "rolling_5h_used": used_5h,
        "rolling_5h_limit": lim_5h,
        "rolling_5h_remaining": rem_5h,
        "rolling_5h_pct": pct_5h,
        "rolling_5h_reset_at": round(reset_5h, 1),
        "daily_used": used_day,
        "daily_limit": lim_day,
        "daily_remaining": rem_day,
        "daily_pct": pct_day,
        "daily_reset_at": round(reset_day, 1),
    }


def _configured_token_window_providers(cfg: dict[str, Any] | None = None) -> set[str]:
    found: set[str] = set()
    for prov in common.DEFAULT_PROVIDER_TOKEN_WINDOWS:
        env_key = f"{prov.upper().replace('-', '_')}_API_KEY"
        if isinstance(cfg, dict) and not _is_placeholder_key(str(cfg.get(env_key) or "")):
            found.add(prov)
            continue
        if not _is_placeholder_key(os.environ.get(env_key, "")):
            found.add(prov)
            continue
    try:
        if OPENCODE_JSON_PATH.is_file():
            oc = json.loads(OPENCODE_JSON_PATH.read_text(encoding="utf-8", errors="replace"))
            oc_provs = oc.get("provider") or {}
            for prov in common.DEFAULT_PROVIDER_TOKEN_WINDOWS:
                key = str(((oc_provs.get(prov) or {}).get("options") or {}).get("apiKey") or "")
                if not _is_placeholder_key(key):
                    found.add(prov)
    except Exception:
        pass
    return found


def _prune_minute_buckets(raw: Any, ts: float) -> dict[str, int]:
    min_keep = int((ts - TOKEN_WINDOW_RETENTION_S) // 60)
    pruned: dict[str, int] = {}
    if not isinstance(raw, dict):
        return pruned
    for k, v in raw.items():
        try:
            minute = int(k)
            tok = max(0, int(v or 0))
        except (TypeError, ValueError):
            continue
        if minute >= min_keep and tok > 0:
            pruned[str(minute)] = tok
    return pruned


def _merge_token_window_buckets(entry: dict[str, Any], ts: float) -> dict[str, int]:
    """Merge free-router and OpenCode minute buckets without double-counting."""
    router_buckets = entry.get("router_buckets")
    opencode_buckets = entry.get("opencode_buckets")
    if not isinstance(router_buckets, dict):
        # Legacy snapshots stored only the combined `buckets` map.
        router_buckets = entry.get("buckets") if isinstance(entry.get("buckets"), dict) else {}
        entry["router_buckets"] = dict(router_buckets)
    router_pruned = _prune_minute_buckets(router_buckets, ts)
    opencode_pruned = _prune_minute_buckets(opencode_buckets, ts)
    entry["router_buckets"] = router_pruned
    entry["opencode_buckets"] = opencode_pruned
    merged: dict[str, int] = dict(router_pruned)
    for minute, tok in opencode_pruned.items():
        merged[minute] = int(merged.get(minute, 0) or 0) + tok
    entry["buckets"] = merged
    return merged


def _sync_token_window_entry(
    entry: dict[str, Any],
    prov: str,
    ts: float,
    *,
    cfg: dict[str, Any] | None = None,
) -> dict[str, Any]:
    _merge_token_window_buckets(entry, ts)
    if float(entry.get("blocked_until") or 0.0) <= ts:
        entry.pop("blocked_until", None)
        entry.pop("blocked_reason", None)
    summary = compute_token_window_pacing(prov, entry, ts, cfg=cfg)
    entry.update(summary)
    entry["updated_at"] = round(ts, 1)
    return entry


def record_token_usage(
    provider: str,
    total_tokens: int = 0,
    *,
    prompt_tokens: int = 0,
    completion_tokens: int = 0,
    state_path: Path = QUOTA_STATE_PATH,
    lock_path: Path = QUOTA_LOCK_PATH,
    now: float | None = None,
    cfg: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Persist token usage into rolling 5h + UTC daily buckets for a token-window provider."""
    prov = (provider or "").strip().lower()
    in_tok = max(0, int(prompt_tokens or 0))
    out_tok = max(0, int(completion_tokens or 0))
    used = max(0, int(total_tokens or 0))
    if used <= 0:
        used = in_tok + out_tok
    if not prov or used <= 0:
        return None
    ts = time.time() if now is None else now
    minute_key = str(int(ts // 60))
    today_utc = _utc_day_str(ts)
    with _locked_quota_state(state_path=state_path, lock_path=lock_path) as data:
        tw = data.setdefault("token_windows", {})
        entry = tw.get(prov)
        if not isinstance(entry, dict):
            entry = {}
            tw[prov] = entry
        router_buckets = entry.get("router_buckets")
        if not isinstance(router_buckets, dict):
            router_buckets = dict(entry.get("buckets") or {}) if isinstance(entry.get("buckets"), dict) else {}
            entry["router_buckets"] = router_buckets
        router_buckets[minute_key] = int(router_buckets.get(minute_key, 0) or 0) + used
        if entry.get("utc_day") != today_utc:
            entry["prompt_tokens_day"] = in_tok
            entry["completion_tokens_day"] = out_tok
        else:
            entry["prompt_tokens_day"] = int(entry.get("prompt_tokens_day", 0) or 0) + in_tok
            entry["completion_tokens_day"] = int(entry.get("completion_tokens_day", 0) or 0) + out_tok
        _sync_token_window_entry(entry, prov, ts, cfg=cfg)
        data["updated_at"] = round(ts, 1)
        return dict(entry)


def record_token_window_429(
    provider: str,
    reason: str = "",
    *,
    retry_after_s: float | None = None,
    is_daily: bool = False,
    is_rolling_5h: bool = False,
    is_capacity: bool = False,
    state_path: Path = QUOTA_STATE_PATH,
    lock_path: Path = QUOTA_LOCK_PATH,
    now: float | None = None,
    cfg: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Record an upstream 429 block into token_windows so router & OpenCode honor it."""
    prov = (provider or "").strip().lower()
    if not prov:
        return None
    ts = time.time() if now is None else now
    is_concurrency = common.is_concurrency_429(reason)
    is_capacity = (
        bool(is_capacity)
        or common.is_transient_capacity_429(reason)
        or (reason or "").strip().lower() == "http_429_capacity"
    )
    with _locked_quota_state(state_path=state_path, lock_path=lock_path) as data:
        tw = data.setdefault("token_windows", {})
        entry = tw.get(prov)
        if not isinstance(entry, dict):
            entry = {}
            tw[prov] = entry
        _sync_token_window_entry(entry, prov, ts, cfg=cfg)
        pacing = compute_token_window_pacing(prov, entry, ts, cfg=cfg)
        eff_ra = float(retry_after_s) if (retry_after_s is not None and retry_after_s > 0) else None
        if eff_ra is None:
            hdr = data.get("headers", {}).get(prov)
            hdr = hdr if isinstance(hdr, dict) else {}
            hdr_ra_at = float(hdr.get("retry_after_at") or 0.0)
            hdr_updated_at = float(hdr.get("updated_at") or 0.0)
            if hdr_ra_at > ts and (ts - hdr_updated_at) <= 60.0:
                eff_ra = max(1.0, hdr_ra_at - ts)
        known_until = 0.0
        if not is_concurrency and not is_capacity:
            if is_daily:
                known_until = float(pacing.get("daily_reset_at") or 0.0)
            elif is_rolling_5h:
                known_until = float(pacing.get("rolling_5h_reset_at") or pacing.get("defer_until") or 0.0)
            else:
                known_until = max(
                    float(pacing.get("defer_until") or 0.0),
                    float(pacing.get("rolling_5h_reset_at") or 0.0) if pacing.get("hard_block") else 0.0,
                    float(pacing.get("daily_reset_at") or 0.0) if pacing.get("hard_block") else 0.0,
                )
        if is_concurrency:
            until = ts + min(15.0, max(1.0, float(eff_ra or 5.0)))
        elif is_capacity:
            until = ts + min(60.0, max(5.0, float(eff_ra or 15.0)))
        elif eff_ra is not None and eff_ra > 0:
            until = ts + eff_ra
        elif known_until > ts:
            until = known_until
        elif is_daily:
            until = _next_utc_midnight_ts(ts)
        elif is_rolling_5h:
            until = ts + 900.0
        else:
            until = ts + 180.0
        prev_until = float(entry.get("blocked_until") or 0.0)
        if (not is_concurrency and not is_capacity) or until > prev_until:
            entry["blocked_until"] = round(max(prev_until, until), 1)
            entry["blocked_reason"] = (reason or "upstream 429")[:120]
        _sync_token_window_entry(entry, prov, ts, cfg=cfg)
        data["updated_at"] = round(ts, 1)
        return dict(entry)


def can_fit_token_window(
    provider: str,
    est_tokens: int,
    *,
    snapshot: dict[str, Any] | None = None,
    state_path: Path = QUOTA_STATE_PATH,
    now: float | None = None,
    cfg: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    """Return (ok, reason) checking if est_tokens fits inside remaining 5h & daily token windows."""
    prov = (provider or "").strip().lower()
    lim_5h, lim_day = get_token_window_limits(prov, cfg=cfg)
    if lim_5h <= 0 and lim_day <= 0:
        return True, ""
    ts = time.time() if now is None else now
    snap = snapshot if isinstance(snapshot, dict) else _read_quota_unlocked(state_path)
    entry = (snap.get("token_windows") or {}).get(prov)
    tw = compute_token_window_pacing(prov, entry if isinstance(entry, dict) else None, ts, cfg=cfg)
    if tw["hard_block"]:
        return False, tw["reason"]
    need = max(0, int(est_tokens or 0))
    if lim_5h > 0 and need > tw["rolling_5h_remaining"]:
        return False, f"request (~{_format_compact_tokens(need)} tok) exceeds 5h remaining ({_format_compact_tokens(tw['rolling_5h_remaining'])})"
    if lim_day > 0 and need > tw["daily_remaining"]:
        return False, f"request (~{_format_compact_tokens(need)} tok) exceeds daily remaining ({_format_compact_tokens(tw['daily_remaining'])})"
    return True, ""


def parse_iso_ts(raw: str | None) -> float | None:
    if not raw or not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = _dt.datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=_dt.timezone.utc)
        return dt.timestamp()
    except Exception:
        return None


def parse_reset_duration_s(raw: str | None, now: float) -> float | None:
    """Parse reset header values like '2m59.5s', '450ms', '120', or unix epoch."""
    if raw is None:
        return None
    s = str(raw).strip()
    if not s:
        return None
    # Pure number: seconds, epoch seconds, or epoch ms
    try:
        num = float(s)
        if num > 1e12:  # epoch milliseconds
            return max(0.0, (num / 1000.0) - now)
        if num > 1e9:  # epoch seconds
            return max(0.0, num - now)
        return max(0.0, num)
    except ValueError:
        pass
    # Go-style composite duration (Groq): e.g. "2m59.56s", "1h3m", "450ms"
    matches = _DURATION_PART_RE.findall(s)
    if matches:
        total = 0.0
        for val_s, unit in matches:
            val = float(val_s)
            u = unit.lower()
            if u == "ms":
                total += val / 1000.0
            elif u == "s":
                total += val
            elif u == "m":
                total += val * 60.0
            elif u == "h":
                total += val * 3600.0
            elif u == "d":
                total += val * 86400.0
        return max(0.0, total)
    # ISO timestamp fallback
    ts = parse_iso_ts(s)
    if ts is not None:
        return max(0.0, ts - now)
    return None


def _hours_to_utc_midnight(now: float) -> float:
    dt = _dt.datetime.fromtimestamp(now, tz=_dt.timezone.utc)
    next_day = (dt + _dt.timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    return max(0.0, (next_day.timestamp() - now) / 3600.0)


def _window_summary(raw_win: Any, now: float) -> dict[str, Any]:
    if not isinstance(raw_win, dict):
        return {"status": "unknown", "percent": 0.0, "resets_at": None, "hours_left": None}
    status = str(raw_win.get("status") or "ok").strip().lower()
    try:
        pct = max(0.0, min(100.0, float(raw_win.get("percent", 0.0))))
    except (TypeError, ValueError):
        pct = 0.0
    resets_at = raw_win.get("resetsAt") or raw_win.get("resets_at")
    reset_ts = parse_iso_ts(resets_at)
    if reset_ts is not None and reset_ts <= now:
        return {
            "status": "ok",
            "percent": 0.0,
            "resets_at": resets_at,
            "reset_ts": None,
            "hours_left": None,
            "expired": True,
        }
    hours_left = round((reset_ts - now) / 3600.0, 2) if reset_ts is not None else None
    return {
        "status": status,
        "percent": round(pct, 2),
        "resets_at": resets_at,
        "reset_ts": round(reset_ts, 1) if reset_ts is not None else None,
        "hours_left": hours_left,
    }


def compute_opencode_go_pacing(usage_payload: dict[str, Any], now: float) -> dict[str, Any]:
    """Derive burn_heavy / burn / normal / conserve pacing from OpenCode Go /usage."""
    usage = usage_payload.get("usage") if isinstance(usage_payload.get("usage"), dict) else usage_payload
    rolling = _window_summary(usage.get("rolling"), now)
    weekly = _window_summary(usage.get("weekly"), now)
    monthly = _window_summary(usage.get("monthly"), now)

    r_pct, w_pct, m_pct = rolling["percent"], weekly["percent"], monthly["percent"]
    r_rem, w_rem, m_rem = 100.0 - r_pct, 100.0 - w_pct, 100.0 - m_pct
    r_h, w_h, m_h = rolling["hours_left"], weekly["hours_left"], monthly["hours_left"]

    mode = "normal"
    reason = "balanced"
    unlock_reviewer = False
    unlock_heavy = False
    rate_limited = False
    pace_limited = False

    m_elapsed_pct: float | None = None
    w_elapsed_pct: float | None = None
    monthly_pace_cap: float | None = None
    weekly_pace_cap: float | None = None
    if m_h is not None:
        m_elapsed_pct = max(0.0, min(100.0, (1.0 - (m_h / common.GO_MONTHLY_CYCLE_HOURS)) * 100.0))
        monthly_pace_cap = min(100.0, m_elapsed_pct + common.GO_MONTHLY_PACE_MARGIN_PCT)
    if w_h is not None:
        w_elapsed_pct = max(0.0, min(100.0, (1.0 - (w_h / common.GO_WEEKLY_CYCLE_HOURS)) * 100.0))
        weekly_pace_cap = min(100.0, w_elapsed_pct + common.GO_WEEKLY_PACE_MARGIN_PCT)

    # 1. Hard rate-limit / high-pressure CONSERVE checks
    for wname, win in (("rolling", rolling), ("weekly", weekly), ("monthly", monthly)):
        if win["status"] == "rate-limited" or win["percent"] >= 98.0:
            mode = "conserve"
            rate_limited = True
            reason = f"{wname} {win['status']} ({win['percent']:.0f}%)"
            break

    if mode == "normal":
        if r_pct >= common.GO_ROLLING_CONSERVE_PCT and (r_h is None or r_h > 1.0):
            mode = "conserve"
            pace_limited = True
            reason = f"rolling 5h high ({r_pct:.0f}%, {r_h or '?'}h left)"
        elif w_pct >= common.GO_WEEKLY_HARD_CONSERVE_PCT and (w_h is None or w_h > 12.0):
            mode = "conserve"
            pace_limited = True
            reason = f"weekly high ({w_pct:.0f}%, {w_h or '?'}h left)"
        elif (
            (m_pct >= common.GO_MONTHLY_HARD_CONSERVE_PCT and (m_h is None or m_h > 36.0))
            or (m_pct >= 90.0 and (m_h is None or m_h > 72.0))
        ):
            mode = "conserve"
            pace_limited = True
            reason = f"monthly high ({m_pct:.0f}%, {m_h or '?'}h left)"
        elif monthly_pace_cap is not None and m_pct > monthly_pace_cap:
            sustainable_monthly = (
                m_pct < 85.0
                and m_h is not None
                and (m_h / 24.0) >= 2.0
                and (m_rem / (m_h / 24.0)) >= 2.2
                and (weekly_pace_cap is None or w_pct <= weekly_pace_cap)
                and r_pct < 70.0
                and not rate_limited
            )
            if sustainable_monthly:
                if m_elapsed_pct is not None and m_elapsed_pct < 10.0 and m_pct > 20.0:
                    mode = "conserve"
                    pace_limited = False
                    reason = (
                        f"monthly pace ahead early-cycle spike ({m_pct:.1f}% used vs "
                        f"{m_elapsed_pct:.1f}% elapsed, {(m_h or 0.0) / 24.0:.1f}d left)"
                    )
                else:
                    mode = "normal"
                    pace_limited = False
                    reason = "balanced"
            else:
                mode = "conserve"
                pace_limited = True
                reason = (
                    f"monthly pace ahead ({m_pct:.1f}% used vs {m_elapsed_pct:.1f}% elapsed, "
                    f"{(m_h or 0.0) / 24.0:.1f}d left)"
                )
        elif weekly_pace_cap is not None and w_pct > weekly_pace_cap:
            mode = "conserve"
            pace_limited = True
            reason = (
                f"weekly pace ahead ({w_pct:.1f}% used vs {w_elapsed_pct:.1f}% elapsed, "
                f"{(w_h or 0.0) / 24.0:.1f}d left)"
            )

    m_surplus = (m_elapsed_pct - m_pct) if m_elapsed_pct is not None else None
    w_surplus = (w_elapsed_pct - w_pct) if w_elapsed_pct is not None else None
    on_monthly_budget = m_elapsed_pct is None or m_pct <= m_elapsed_pct
    on_weekly_budget = w_elapsed_pct is None or w_pct <= w_elapsed_pct

    # 2. Deep surplus -> BURN_HEAVY (only when genuinely behind monthly linear pace)
    if mode == "normal" and on_monthly_budget and r_pct < 65.0:
        if m_h is not None and m_h <= 24.0 and m_rem >= 4.0:
            mode = "burn_heavy"
            unlock_reviewer = True
            unlock_heavy = True
            reason = f"monthly resets in {m_h:.1f}h with {m_rem:.0f}% left"
        elif m_h is not None and m_h <= 48.0 and m_rem >= 8.0:
            mode = "burn_heavy"
            unlock_reviewer = True
            unlock_heavy = True
            reason = f"monthly resets in {m_h:.1f}h with {m_rem:.0f}% left"
        elif m_h is not None and m_h <= 72.0 and m_rem >= 20.0:
            mode = "burn_heavy"
            unlock_reviewer = True
            unlock_heavy = True
            reason = f"monthly resets in {m_h:.1f}h with {m_rem:.0f}% surplus"
        elif w_h is not None and w_h <= 12.0 and w_rem >= 12.0 and m_rem >= 4.0:
            mode = "burn_heavy"
            unlock_reviewer = True
            unlock_heavy = True
            reason = f"weekly resets in {w_h:.1f}h with {w_rem:.0f}% left"

    # 3. Moderate surplus -> BURN (drain toward ~100% by reset without overshooting linear pace)
    if mode == "normal" and on_monthly_budget and r_pct < 75.0:
        if m_h is not None and m_h <= 72.0 and m_rem > 2.0:
            mode = "burn"
            unlock_reviewer = True
            reason = f"monthly resets in {m_h:.1f}h with {m_rem:.0f}% left"
        elif m_h is not None and m_h <= 168.0 and m_surplus is not None and m_surplus >= 5.0:
            mode = "burn"
            unlock_reviewer = True
            reason = f"last week of cycle ({m_h:.0f}h left) with {m_rem:.0f}% remaining"
        elif m_surplus is not None and m_surplus >= 8.0 and on_weekly_budget:
            mode = "burn"
            unlock_reviewer = True
            reason = (
                f"monthly pace behind ({m_pct:.0f}% used vs {m_elapsed_pct:.0f}% elapsed, "
                f"{m_rem:.0f}% left)"
            )
        elif w_h is not None and w_h <= 24.0 and w_rem >= 10.0 and m_rem > 2.0:
            mode = "burn"
            unlock_reviewer = True
            reason = f"weekly resets in {w_h:.1f}h with {w_rem:.0f}% left"
        elif w_h is not None and w_h <= 48.0 and w_surplus is not None and w_surplus >= 12.0 and m_rem >= 4.0:
            mode = "burn"
            unlock_reviewer = True
            reason = (
                f"weekly pace behind ({w_pct:.0f}% used vs {w_elapsed_pct:.0f}% elapsed, "
                f"{w_h:.0f}h left)"
            )
        elif r_h is not None and 0.0 < r_h <= 1.0 and r_rem >= 25.0 and on_weekly_budget:
            mode = "burn"
            unlock_reviewer = True
            reason = f"rolling 5h resets in {r_h * 60:.0f}m with {r_rem:.0f}% left"

    return {
        "fetched_at": round(now, 1),
        "mode": mode,
        "reason": reason,
        "rate_limited": rate_limited,
        "pace_limited": pace_limited,
        "monthly_pace_cap": round(monthly_pace_cap, 1) if monthly_pace_cap is not None else None,
        "weekly_pace_cap": round(weekly_pace_cap, 1) if weekly_pace_cap is not None else None,
        "unlock_reviewer": unlock_reviewer,
        "unlock_heavy": unlock_heavy,
        "rolling": rolling,
        "weekly": weekly,
        "monthly": monthly,
    }


def compute_openrouter_pacing(key_payload: dict[str, Any], now: float) -> dict[str, Any]:
    """Derive free-tier pacing and paid-cap guardrail from OpenRouter /api/v1/key."""
    data = key_payload.get("data") if isinstance(key_payload.get("data"), dict) else key_payload

    def _f(name: str) -> float | None:
        v = data.get(name)
        if v is None:
            return None
        try:
            return float(v)
        except (TypeError, ValueError):
            return None

    limit = _f("limit")
    limit_remaining = _f("limit_remaining")
    usage = _f("usage")
    usage_daily = _f("usage_daily")
    is_free_tier = data.get("is_free_tier")

    # Paid cap safety: NEVER burn paid credits; block paid auto-routing if low.
    paid_blocked = limit_remaining is not None and limit_remaining <= OPENROUTER_PAID_MIN_REMAINING_USD

    free_limit: int | None = None
    free_used: int | None = None
    free_remaining: int | None = None
    fdr = data.get("free_model_daily_requests")
    if isinstance(fdr, dict):
        if fdr.get("limit") is not None:
            free_limit = int(fdr["limit"])
        if fdr.get("used") is not None:
            free_used = int(fdr["used"])
        if fdr.get("remaining") is not None:
            free_remaining = int(fdr["remaining"])
        elif free_limit is not None and free_used is not None:
            free_remaining = max(0, free_limit - free_used)
    elif isinstance(fdr, (int, float)):
        free_used = int(fdr)
        free_limit = 50 if is_free_tier is True else 1000
        free_remaining = max(0, free_limit - free_used)

    free_mode = "normal"
    free_reason = "balanced"
    if free_limit and free_remaining is not None:
        hours_left = _hours_to_utc_midnight(now)
        if free_remaining <= max(10, int(0.05 * free_limit)):
            free_mode = "conserve"
            free_reason = f"free daily low ({free_remaining}/{free_limit})"
        elif hours_left <= 6.0 and free_remaining >= int(0.40 * free_limit):
            free_mode = "burn"
            free_reason = f"UTC reset in {hours_left:.1f}h with {free_remaining}/{free_limit} free left"

    return {
        "fetched_at": round(now, 1),
        "free_mode": free_mode,
        "free_reason": free_reason,
        "paid_blocked": paid_blocked,
        "limit": limit,
        "limit_remaining": limit_remaining,
        "usage": usage,
        "usage_daily": usage_daily,
        "is_free_tier": is_free_tier,
        "free_daily_limit": free_limit,
        "free_daily_used": free_used,
        "free_daily_remaining": free_remaining,
    }


def _compute_header_pacing_inner(entry: dict[str, Any], now: float) -> dict[str, Any]:
    """Derive mode, hard_block, demote_primary & defer_until from x-ratelimit-* HTTP headers."""
    base: dict[str, Any] = {
        "mode": "normal",
        "reason": "ok",
        "defer_until": 0.0,
        "hard_block": False,
        "demote_primary": False,
    }
    updated = float(entry.get("updated_at") or 0.0)
    if updated <= 0.0 or (now - updated) > HEADER_STALE_S:
        return {**base, "reason": "stale"}
    prov = str(entry.get("provider") or "").strip().lower()

    status_code = int(entry.get("status_code") or 0)
    prov = str(entry.get("provider") or "").strip().lower()
    vercel_403_account_wide = True
    if prov == "vercel" and status_code == 403:
        if "account_wide_403" in entry:
            vercel_403_account_wide = bool(entry.get("account_wide_403"))
        elif entry.get("error_body"):
            if common.is_model_only_403_reason(str(entry.get("error_body"))):
                vercel_403_account_wide = False
            elif common.is_account_wide_403_reason(str(entry.get("error_body"))):
                vercel_403_account_wide = True
            else:
                try:
                    bal = entry.get("balance_usd")  # not in header entry usually
                except Exception:
                    bal = None
                vercel_403_account_wide = True
    handled_402_403 = (
        (status_code == 402 and prov in ("apinex", "openrouter_paid", "opencode-go", "mistral", "ollama-cloud", "vercel"))
        or (status_code == 403 and prov == "vercel" and vercel_403_account_wide)
    )
    if handled_402_403:
        defer_until = 0.0
        if prov == "apinex":
            defer_until = updated + APINEX_402_BACKOFF_S
        elif prov in ("mistral", "ollama-cloud", "vercel"):
            defer_until = updated + APINEX_402_BACKOFF_S
        if status_code == 403:
            reason = "http 403 card/activation required"
        elif prov in ("mistral", "ollama-cloud", "vercel"):
            reason = "http 402 payment/activation required"
        else:
            reason = "http 402 payment required"
        return {
            **base,
            "mode": "conserve",
            "hard_block": True,
            "demote_primary": True,
            "defer_until": defer_until if defer_until > now else 0.0,
            "reason": reason,
        }

    # 1. Monthly/user USD budget headers (e.g. AMD TokenLab $5/month user cap)
    budget_lim = entry.get("budget_limit_usd")
    budget_rem = entry.get("budget_remaining_usd")
    budget_reset_at = float(entry.get("budget_reset_at") or 0.0)
    if budget_reset_at > 0.0 and budget_reset_at <= now:
        budget_rem = None
    if budget_rem is not None and budget_lim and float(budget_lim) > 0.0:
        b_rem = float(budget_rem)
        b_lim = float(budget_lim)
        if b_rem <= max(0.15, 0.03 * b_lim):
            return {
                **base,
                "mode": "conserve",
                "hard_block": True,
                "demote_primary": True,
                "defer_until": budget_reset_at if budget_reset_at > now else 0.0,
                "reason": f"budget USD low (${b_rem:.2f}/${b_lim:.2f})",
            }
        if b_rem <= max(0.50, 0.15 * b_lim):
            return {
                **base,
                "mode": "conserve",
                "demote_primary": True,
                "reason": f"budget USD low (${b_rem:.2f}/${b_lim:.2f})",
            }

    # 2. Dedicated daily request headers (e.g. Routeway x-ratelimit-*-day)
    lim_day = entry.get("limit_day")
    rem_day = entry.get("remaining_day")
    reset_day_at = float(entry.get("reset_day_at") or 0.0)
    if reset_day_at > 0.0 and reset_day_at <= now:
        rem_day = None
    elif reset_day_at <= 0.0 and updated > 0.0 and rem_day is not None:
        _reset_policy = common.get_provider_reset_policy(prov)
        if _reset_policy == "pacific_midnight" and _next_pacific_midnight_ts(updated) <= now:
            rem_day = None
        elif _reset_policy == "utc_midnight" and _next_utc_midnight_ts(updated) <= now:
            rem_day = None
    if rem_day is not None and lim_day and lim_day > 0:
        if rem_day <= 0:
            if common.get_provider_reset_policy(prov) == "pacific_midnight":
                _fallback = _next_pacific_midnight_ts(now)
            else:
                _fallback = _next_utc_midnight_ts(now)
            daily_until = reset_day_at if reset_day_at > now else _fallback
            return {
                **base,
                "mode": "conserve",
                "hard_block": True,
                "demote_primary": True,
                "defer_until": daily_until,
                "reason": f"0/{lim_day} daily requests remaining",
            }
        if rem_day <= max(5, int(0.08 * lim_day)):
            return {
                **base,
                "mode": "conserve",
                "demote_primary": True,
                "reason": f"daily requests low ({rem_day}/{lim_day})",
            }

    lim_req = entry.get("limit_requests")
    rem_req = entry.get("remaining_requests")
    reset_req_at = float(entry.get("reset_requests_at") or 0.0)
    lim_tok = entry.get("limit_tokens")
    rem_tok = entry.get("remaining_tokens")
    reset_tok_at = float(entry.get("reset_tokens_at") or 0.0)

    # Ignore already-reset request/token buckets
    if reset_req_at > 0.0 and reset_req_at <= now:
        rem_req = None
    if reset_tok_at > 0.0 and reset_tok_at <= now:
        rem_tok = None

    defer_until = 0.0
    if rem_req is not None and rem_req <= 0 and reset_req_at > now:
        return {**base, "mode": "conserve", "reason": "0 requests remaining", "defer_until": reset_req_at}
    if rem_tok is not None and rem_tok <= 0 and reset_tok_at > now:
        return {**base, "mode": "conserve", "reason": "0 tokens remaining", "defer_until": reset_tok_at}

    if rem_req is not None and lim_req and lim_req > 0:
        low_req_thresh = 1 if lim_req <= 10 else max(2, int(0.08 * lim_req))
        if rem_req <= low_req_thresh:
            return {**base, "mode": "conserve", "reason": f"requests low ({rem_req}/{lim_req})", "defer_until": defer_until}
        rem_reset_s = (reset_req_at - now) if reset_req_at > now else None
        prov = str(entry.get("provider") or "").strip().lower()
        is_rpm_bucket = bool(entry.get("is_rpm_bucket")) or (rem_reset_s is not None and rem_reset_s <= 300.0)
        # Never treat short-window RPM headers (e.g. APInex 5 RPM / 60s) or leaky-bucket refill
        # headers (e.g. Groq x-ratelimit-reset-requests where 2 used -> 28m refill) as expiring daily quota.
        is_leaky_refill = prov == "groq" or (
            rem_reset_s is not None and lim_req >= 50 and (rem_req / lim_req) >= 0.85 and rem_reset_s < 4.0 * 3600.0
        )
        if (
            not is_rpm_bucket
            and not is_leaky_refill
            and rem_reset_s is not None
            and 300.0 < rem_reset_s <= 6.0 * 3600.0
            and (rem_req / lim_req) >= 0.50
        ):
            return {
                **base,
                "mode": "burn",
                "reason": f"resets in {rem_reset_s / 3600.0:.1f}h with {rem_req}/{lim_req} left",
            }

    if rem_tok is not None and lim_tok and lim_tok > 0 and (rem_tok / lim_tok) <= 0.15:
        return {**base, "mode": "conserve", "reason": f"tokens low ({rem_tok}/{lim_tok})", "defer_until": defer_until}

    return base


def compute_header_pacing(entry: dict[str, Any], now: float) -> dict[str, Any]:
    """Derive mode, hard_block, demote_primary & defer_until from x-ratelimit-* HTTP headers."""
    res = _compute_header_pacing_inner(entry, now)
    prov = str(entry.get("provider") or "").strip().lower()
    status_code = int(entry.get("status_code") or 0)
    if prov == "gemini" and status_code == 429:
        updated = float(entry.get("updated_at") or 0.0)
        reset_day_at = float(entry.get("reset_day_at") or 0.0)
        rem_day = entry.get("remaining_day")
        if reset_day_at > 0.0 and reset_day_at <= now:
            rem_day = None
        elif reset_day_at <= 0.0 and updated > 0.0 and rem_day is not None:
            _reset_policy = common.get_provider_reset_policy(prov)
            if _reset_policy == "pacific_midnight" and _next_pacific_midnight_ts(updated) <= now:
                rem_day = None
            elif _reset_policy == "utc_midnight" and _next_utc_midnight_ts(updated) <= now:
                rem_day = None
        if rem_day is None:
            res = {**res, "hard_block": False, "defer_until": 0.0}
    return res


@contextlib.contextmanager
def _locked_quota_state(
    state_path: Path = QUOTA_STATE_PATH,
    lock_path: Path = QUOTA_LOCK_PATH,
) -> Iterator[dict[str, Any]]:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "a+", encoding="utf-8") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        try:
            data = _read_quota_unlocked(state_path)
            yield data
            common.atomic_write_json(state_path, data, mode=0o600, sort_keys=True)
        finally:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)


def _read_quota_unlocked(state_path: Path = QUOTA_STATE_PATH) -> dict[str, Any]:
    if not state_path.is_file():
        return _empty_quota_state()
    try:
        data = json.loads(state_path.read_text(encoding="utf-8", errors="replace"))
        if isinstance(data, dict):
            data.setdefault("version", 1)
            data.setdefault("opencode_go", {})
            data.setdefault("openrouter", {})
            data.setdefault("headers", {})
            data.setdefault("credit_pools", {})
            tw = data.get("token_windows")
            if isinstance(tw, dict):
                now_ts = time.time()
                for _prov, tw_entry in tw.items():
                    if not isinstance(tw_entry, dict):
                        continue
                    b_until = float(tw_entry.get("blocked_until") or 0.0)
                    b_reason = str(tw_entry.get("blocked_reason") or "")
                    if (
                        (b_until > (now_ts + 60.0) and common.is_concurrency_429(b_reason))
                        or (b_until > (now_ts + 120.0) and common.is_transient_capacity_429(b_reason))
                    ):
                        tw_entry.pop("blocked_until", None)
                        tw_entry.pop("blocked_reason", None)
            return data
        common.backup_corrupt_file(state_path, "top-level JSON is not an object", label="quota-state")
    except Exception as exc:
        common.backup_corrupt_file(state_path, exc, label="quota-state")
    return _empty_quota_state()


def opencode_db_path() -> Path:
    override = os.environ.get("OPENCODE_DB_PATH", "").strip()
    if override:
        return Path(override).expanduser()
    return OPENCODE_DB_PATH


def _as_epoch_seconds(raw: Any) -> float:
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return 0.0
    if val != val or abs(val) == float("inf") or val < 0.0:
        return 0.0
    if val > 1e12:
        return val / 1000.0
    return val


def _sqlite_ro_uri(path: Path) -> str:
    from urllib.parse import quote

    posix = path.expanduser().resolve().as_posix()
    return f"file:{quote(posix, safe='/')}?mode=ro"


def _decode_json_payload(data_raw: Any) -> dict[str, Any] | None:
    if isinstance(data_raw, bytes):
        try:
            data_raw = data_raw.decode("utf-8", errors="replace")
        except Exception:
            return None
    if not isinstance(data_raw, str) or not data_raw.strip():
        return None
    try:
        payload = json.loads(data_raw)
    except Exception:
        return None
    return payload if isinstance(payload, dict) else None


def opencode_message_token_total(payload: dict[str, Any] | None) -> int:
    """Count Inferaft-style tokens: input + cache read + output + reasoning."""
    if not isinstance(payload, dict):
        return 0
    tokens = payload.get("tokens") if isinstance(payload.get("tokens"), dict) else {}
    cache = tokens.get("cache") if isinstance(tokens.get("cache"), dict) else {}

    def _n(raw: Any) -> int:
        try:
            return max(0, int(raw or 0))
        except (TypeError, ValueError):
            return 0

    return _n(tokens.get("input")) + _n(cache.get("read")) + _n(tokens.get("output")) + _n(tokens.get("reasoning"))


def _opencode_payload_provider(payload: dict[str, Any]) -> str:
    model = payload.get("model")
    if isinstance(model, dict):
        return str(model.get("providerID") or model.get("providerId") or "").strip().lower()
    return str(payload.get("providerID") or payload.get("providerId") or "").strip().lower()


def _sqlite_table_names(conn: Any) -> set[str]:
    try:
        rows = conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    except Exception:
        return set()
    names: set[str] = set()
    for row in rows:
        name = row[0]
        if name:
            names.add(str(name))
    return names


def _sqlite_table_columns(conn: Any, table: str) -> set[str]:
    if table not in _OPENCODE_USAGE_TABLES:
        return set()
    try:
        rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    except Exception:
        return set()
    return {str(row[1]) for row in rows if row and row[1]}


def collect_opencode_token_buckets(
    *,
    db_path: Path | None = None,
    providers: set[str] | None = None,
    now: float | None = None,
) -> dict[str, dict[str, int]]:
    """Return per-provider per-minute OpenCode token usage from the local SQLite DB."""
    path = Path(db_path) if db_path is not None else opencode_db_path()
    wanted = {p.strip().lower() for p in (providers or set(common.DEFAULT_PROVIDER_TOKEN_WINDOWS)) if p}
    ts = time.time() if now is None else now
    cutoff = ts - TOKEN_WINDOW_RETENTION_S
    out: dict[str, dict[str, int]] = {prov: {} for prov in wanted}
    if not path.is_file() or not wanted:
        return out
    conn: Any = None
    try:
        import sqlite3

        conn = sqlite3.connect(_sqlite_ro_uri(path), uri=True, timeout=2.0)
        tables = _sqlite_table_names(conn)
        seen_ids: set[str] = set()

        def _ingest(msg_id: str, msg_type: str, time_created: Any, data_raw: Any) -> None:
            typed = str(msg_type or "").strip().lower()
            payload = _decode_json_payload(data_raw)
            if typed not in ("assistant",) and payload:
                role = str(payload.get("role") or payload.get("type") or typed).strip().lower()
                typed = role
            if typed != "assistant" or not payload:
                return
            mid = str(msg_id or "").strip()
            if mid:
                if mid in seen_ids:
                    return
                seen_ids.add(mid)
            prov = _opencode_payload_provider(payload)
            if prov not in wanted:
                return
            used = opencode_message_token_total(payload)
            if used <= 0:
                return
            event_ts = _as_epoch_seconds(time_created)
            if event_ts <= 0:
                time_obj = payload.get("time") if isinstance(payload.get("time"), dict) else {}
                event_ts = _as_epoch_seconds(time_obj.get("created") or time_obj.get("completed"))
            if event_ts <= 0 or event_ts < cutoff:
                return
            minute_key = str(int(event_ts // 60))
            bucket = out.setdefault(prov, {})
            bucket[minute_key] = int(bucket.get(minute_key, 0) or 0) + used

        cutoff_ms = int(cutoff * 1000)
        cutoff_s = int(cutoff)
        if "session_message" in tables:
            cols = _sqlite_table_columns(conn, "session_message")
            if {"type", "time_created", "data"} <= cols:
                id_expr = "id" if "id" in cols else "NULL"
                try:
                    cur = conn.execute(
                        f"SELECT {id_expr}, type, time_created, data FROM session_message "
                        "WHERE type = ? AND ("
                        "time_created >= ? OR (time_created >= ? AND time_created < 1000000000000) "
                        "OR time_created IS NULL OR time_created <= 0"
                        ")",
                        ("assistant", cutoff_ms, cutoff_s),
                    )
                    for msg_id, msg_type, time_created, data_raw in cur:
                        _ingest(str(msg_id or ""), str(msg_type or ""), time_created, data_raw)
                except Exception:
                    pass
        if "message" in tables:
            cols = _sqlite_table_columns(conn, "message")
            if {"time_created", "data"} <= cols:
                id_expr = "id" if "id" in cols else "NULL"
                type_expr = "type" if "type" in cols else "NULL"
                try:
                    cur = conn.execute(
                        f"SELECT {id_expr}, {type_expr}, time_created, data FROM message "
                        "WHERE ("
                        "time_created >= ? OR (time_created >= ? AND time_created < 1000000000000) "
                        "OR time_created IS NULL OR time_created <= 0"
                        ")",
                        (cutoff_ms, cutoff_s),
                    )
                    for msg_id, msg_type, time_created, data_raw in cur:
                        _ingest(str(msg_id or ""), str(msg_type or ""), time_created, data_raw)
                except Exception:
                    pass
    except Exception:
        return {prov: {} for prov in wanted}
    finally:
        if conn is not None:
            with contextlib.suppress(Exception):
                conn.close()
    return out


def sync_opencode_token_windows(
    *,
    cfg: dict[str, Any] | None = None,
    state_path: Path = QUOTA_STATE_PATH,
    lock_path: Path = QUOTA_LOCK_PATH,
    db_path: Path | None = None,
    now: float | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Merge OpenCode direct token usage into token_windows without double-counting router calls."""
    ts = time.time() if now is None else now
    snap = _read_quota_unlocked(state_path)
    last_sync = float(snap.get("opencode_usage_synced_at") or 0.0)
    if not force and last_sync > 0.0 and (ts - last_sync) < OPENCODE_USAGE_SYNC_TTL_S:
        return snap
    if db_path is None and state_path != QUOTA_STATE_PATH and not os.environ.get("OPENCODE_DB_PATH", "").strip():
        return snap
    providers = set(common.DEFAULT_PROVIDER_TOKEN_WINDOWS) | set((snap.get("token_windows") or {}).keys())
    providers |= _configured_token_window_providers(cfg)
    buckets_by_prov = collect_opencode_token_buckets(db_path=db_path, providers=providers, now=ts)
    with _locked_quota_state(state_path=state_path, lock_path=lock_path) as data:
        locked_last_sync = float(data.get("opencode_usage_synced_at") or 0.0)
        if not force and locked_last_sync > 0.0 and (ts - locked_last_sync) < OPENCODE_USAGE_SYNC_TTL_S:
            return dict(data)
        tw = data.setdefault("token_windows", {})
        for prov in sorted(providers):
            if not prov:
                continue
            entry = tw.get(prov)
            if not isinstance(entry, dict):
                entry = {}
                tw[prov] = entry
            entry["opencode_buckets"] = dict(buckets_by_prov.get(prov) or {})
            _sync_token_window_entry(entry, prov, ts, cfg=cfg)
        data["opencode_usage_synced_at"] = round(ts, 1)
        data["updated_at"] = round(ts, 1)
        return dict(data)


def is_opencode_go_subscription_active(
    snapshot: dict[str, Any] | None = None,
    *,
    cfg: dict[str, Any] | None = None,
    now: float | None = None,
) -> bool:
    """True when an OpenCode Go key or a recent Go usage snapshot is present."""
    if _resolve_opencode_go_key(cfg):
        return True
    snap = snapshot if isinstance(snapshot, dict) else None
    if not snap:
        return False
    go = snap.get("opencode_go") if isinstance(snap.get("opencode_go"), dict) else {}
    fetched = float(go.get("fetched_at") or 0.0)
    ts = time.time() if now is None else now
    return fetched > 0.0 and (ts - fetched) <= 7200.0


QUOTA_RESET_REASONS = frozenset({"http_429", "http_429_daily", "http_429_5h", "http_402"})


def resolve_known_reset_ts(
    snapshot: dict[str, Any] | None,
    prov: str,
    *,
    now: float | None = None,
    reason: str = "",
    error_text: str = "",
    cfg: dict[str, Any] | None = None,
) -> float:
    """Return the best known unavailable-until timestamp for a provider, or 0."""
    if not snapshot or not isinstance(snapshot, dict):
        snapshot = {}
    ts = time.time() if now is None else now
    p = (prov or "").strip().lower()
    reset_pol = common.get_provider_reset_policy(p)
    reason_norm = (reason or "").strip().lower()
    if reason_norm and reason_norm not in QUOTA_RESET_REASONS:
        return 0.0
    text = f"{reason_norm} {error_text}".lower()
    if common.is_concurrency_429(text) or common.is_transient_capacity_429(text):
        hdrs_cap = (snapshot.get("headers") or {}).get(p)
        retry_at = float(hdrs_cap.get("retry_after_at") or 0.0) if isinstance(hdrs_cap, dict) else 0.0
        return retry_at if ts < retry_at <= ts + 120.0 else 0.0
    daily_like = reason_norm.endswith("daily") or common.is_daily_quota_429(text)
    rolling_like = reason_norm.endswith("5h") or common.is_rolling_5h_429(text)
    short_like = any(tok in text for tok in ("tpm", "rpm", "per minute", "tokens per min", "requests per min"))
    budget_like = (
        reason_norm == "http_402"
        or any(
            tok in text
            for tok in (
                "budget",
                "spending limit",
                "insufficient credits",
                "out of credits",
                "credit balance",
                "account balance",
                "top up",
                "top-up",
            )
        )
    )
    candidates: list[float] = []

    tw_entry = (snapshot.get("token_windows") or {}).get(p)
    if p in common.DEFAULT_PROVIDER_TOKEN_WINDOWS or isinstance(tw_entry, dict):
        twp = compute_token_window_pacing(p, tw_entry if isinstance(tw_entry, dict) else None, ts, cfg=cfg)
        defer_until = float(twp.get("defer_until") or 0.0)
        blocked_until = float((tw_entry or {}).get("blocked_until") or 0.0) if isinstance(tw_entry, dict) else 0.0
        rolling_reset = float(twp.get("rolling_5h_reset_at") or 0.0)
        daily_reset = float(twp.get("daily_reset_at") or 0.0)
        daily_blocked = bool(twp.get("hard_block")) and "daily token cap" in str(twp.get("reason") or "")
        rolling_blocked = bool(twp.get("hard_block")) and "5h token cap" in str(twp.get("reason") or "")
        if defer_until > ts:
            candidates.append(defer_until)
        if blocked_until > ts:
            candidates.append(blocked_until)
        if rolling_reset > ts and (rolling_blocked or rolling_like):
            candidates.append(rolling_reset)
        if daily_reset > ts and (daily_blocked or daily_like):
            candidates.append(daily_reset)

    hdrs = (snapshot.get("headers") or {}).get(p)
    if isinstance(hdrs, dict):
        retry_at = float(hdrs.get("retry_after_at") or 0.0)
        if retry_at > ts:
            candidates.append(retry_at)

        rem_day = hdrs.get("remaining_day")
        reset_day = float(hdrs.get("reset_day_at") or 0.0)
        if reset_day > ts and (daily_like or (rem_day is not None and float(rem_day) <= 0.0)):
            candidates.append(reset_day)

        rem_req = hdrs.get("remaining_requests")
        reset_req = float(hdrs.get("reset_requests_at") or 0.0)
        if reset_req > ts and (
            rem_req is None
            or float(rem_req) <= 0.0
            or (reset_req - ts) <= 300.0
            or (daily_like and not short_like)
        ):
            candidates.append(reset_req)

        rem_tok = hdrs.get("remaining_tokens")
        reset_tok = float(hdrs.get("reset_tokens_at") or 0.0)
        if reset_tok > ts and (
            rem_tok is None
            or float(rem_tok) <= 0.0
            or (reset_tok - ts) <= 300.0
            or (daily_like and not short_like and ("token" in text or "tpd" in text))
        ):
            candidates.append(reset_tok)

        budget_reset = float(hdrs.get("budget_reset_at") or 0.0)
        budget_rem = hdrs.get("budget_remaining_usd")
        budget_lim = float(hdrs.get("budget_limit_usd") or 0.0)
        budget_exhausted = budget_rem is not None and float(budget_rem) <= max(0.15, 0.03 * budget_lim)
        if budget_reset > ts and (budget_like or budget_exhausted):
            candidates.append(budget_reset)

        hp = compute_header_pacing(hdrs, ts)
        defer_until = float(hp.get("defer_until") or 0.0)
        if defer_until > ts:
            candidates.append(defer_until)

    # Credit-pool providers
    cp = (snapshot.get("credit_pools") or {}).get(p)
    if isinstance(cp, dict):
        cycle_reset = float(cp.get("cycle_reset_at") or 0.0)
        floor = float(cp.get("floor_usd") or common.DEFAULT_CREDIT_POOL_FLOOR_USD)
        balance = float(cp.get("balance_usd") or 999.0)
        hard_block = bool(cp.get("hard_block"))
        if cycle_reset > ts and (budget_like or hard_block or balance <= floor):
            candidates.append(cycle_reset)
        rp = str(cp.get("reset_policy") or "")
        if rp in ("monthly", "rolling_30d") and (budget_like or "month" in text or (daily_like and not short_like)):
            # if no cycle_reset_at candidate yet
            if not any(c == cycle_reset for c in candidates):
                candidates.append(_next_month_start_ts(ts))

    if p == "opencode-go":
        go = snapshot.get("opencode_go") if isinstance(snapshot.get("opencode_go"), dict) else {}
        named = ""
        if "week" in text:
            named = "weekly"
        elif "month" in text:
            named = "monthly"
        elif "5h" in text or "5-hour" in text or "rolling" in text or "per 5" in text:
            named = "rolling"
        exhausted: list[float] = []
        named_reset = 0.0
        for wname in ("rolling", "weekly", "monthly"):
            win = go.get(wname) if isinstance(go.get(wname), dict) else {}
            reset_ts = float(win.get("reset_ts") or 0.0)
            if reset_ts <= ts:
                parsed = parse_iso_ts(str(win.get("resets_at") or win.get("resetsAt") or ""))
                reset_ts = float(parsed or 0.0)
            status = str(win.get("status") or "").lower()
            pct = float(win.get("percent") or 0.0)
            if reset_ts <= ts:
                continue
            if named and wname == named:
                named_reset = reset_ts
            if status == "rate-limited" or pct >= 98.0:
                exhausted.append(reset_ts)
        if named_reset > ts:
            candidates.append(named_reset)
        elif exhausted:
            candidates.append(max(exhausted))
        elif "gousagelimit" in text or "go usage" in text:
            rolling = go.get("rolling") if isinstance(go.get("rolling"), dict) else {}
            reset_ts = float(rolling.get("reset_ts") or 0.0)
            if reset_ts > ts:
                candidates.append(reset_ts)

    if p in ("openrouter", "infron", "routeway") and daily_like:
        candidates.append(_next_utc_midnight_ts(ts))
    if p == "groq" and daily_like and not short_like:
        reset_day = float((hdrs or {}).get("reset_day_at") or 0.0) if isinstance(hdrs, dict) else 0.0
        candidates.append(reset_day if reset_day > ts else _next_utc_midnight_ts(ts))
    if p == "groq" and short_like:
        for key, rem_key in (
            ("reset_tokens_at", "remaining_tokens"),
            ("reset_requests_at", "remaining_requests"),
            ("retry_after_at", None),
        ):
            val = float((hdrs or {}).get(key) or 0.0) if isinstance(hdrs, dict) else 0.0
            if val <= ts:
                continue
            rem_val = (hdrs or {}).get(rem_key) if (rem_key and isinstance(hdrs, dict)) else None
            if rem_key == "remaining_requests" and rem_val is not None and float(rem_val) > 0.0 and (val - ts) > 300.0:
                continue
            candidates.append(val)

    # Generalized reset-policy-driven daily fallback.
    if daily_like and not short_like:
        if reset_pol == "pacific_midnight":
            candidates.append(_next_pacific_midnight_ts(ts))
        elif reset_pol == "utc_midnight" or p in ("openrouter", "infron", "routeway", "groq"):
            reset_day = float((hdrs or {}).get("reset_day_at") or 0.0) if isinstance(hdrs, dict) else 0.0
            candidates.append(reset_day if reset_day > ts else _next_utc_midnight_ts(ts))
        elif reset_pol == "rolling_24h" and not candidates:
            candidates.append(ts + 86400.0)

    if reset_pol in ("monthly", "rolling_30d") and (budget_like or "month" in text or (daily_like and not short_like)):
        if not any(c > ts for c in candidates):
            candidates.append(_next_month_start_ts(ts))

    future = [c for c in candidates if c > ts]
    if not future:
        return 0.0
    # Hard quota waits until the provider is actually usable again.
    if daily_like or budget_like or "gousagelimit" in text or "go usage" in text or "5h" in text:
        return max(future)
    return min(future)


def _resolve_opencode_go_key(cfg: dict[str, Any] | None = None) -> str:
    """Resolve OpenCode Go API key without ever logging or exposing it."""
    for candidate in (
        (cfg or {}).get("OPENCODE_GO_API_KEY", ""),
        os.environ.get("OPENCODE_GO_API_KEY", ""),
        os.environ.get("OPENCODE_API_KEY", ""),
    ):
        if not _is_placeholder_key(str(candidate)):
            return str(candidate).strip()

    if OPENCODE_JSON_PATH.is_file():
        try:
            oc = json.loads(OPENCODE_JSON_PATH.read_text(encoding="utf-8"))
            for pname in ("opencode-go", "opencode"):
                key = str(((oc.get("provider") or {}).get(pname) or {}).get("options", {}).get("apiKey") or "").strip()
                if not _is_placeholder_key(key):
                    return key
        except Exception:
            pass

    if OPENCODE_AUTH_PATH.is_file():
        try:
            auth = json.loads(OPENCODE_AUTH_PATH.read_text(encoding="utf-8"))
            for pname in ("opencode-go", "opencode"):
                entry = auth.get(pname)
                if isinstance(entry, dict):
                    key = str(entry.get("key") or entry.get("apiKey") or entry.get("access") or "").strip()
                    if not _is_placeholder_key(key):
                        return key
        except Exception:
            pass
    return ""


def _resolve_openrouter_key(cfg: dict[str, Any] | None = None) -> str:
    """Resolve OpenRouter API key without ever logging or exposing it."""
    for candidate in (
        (cfg or {}).get("OPENROUTER_API_KEY", ""),
        os.environ.get("OPENROUTER_API_KEY", ""),
    ):
        if not _is_placeholder_key(str(candidate)):
            return str(candidate).strip()

    if OPENCODE_JSON_PATH.is_file():
        try:
            oc = json.loads(OPENCODE_JSON_PATH.read_text(encoding="utf-8"))
            key = str(((oc.get("provider") or {}).get("openrouter") or {}).get("options", {}).get("apiKey") or "").strip()
            if not _is_placeholder_key(key):
                return key
        except Exception:
            pass

    if ENV_PATH.is_file():
        try:
            for line in ENV_PATH.read_text(encoding="utf-8", errors="replace").splitlines():
                s = line.strip()
                if s.startswith("OPENROUTER_API_KEY="):
                    val = s.split("=", 1)[1].strip().strip('"').strip("'")
                    if not _is_placeholder_key(val):
                        return val
        except Exception:
            pass
    return ""


_MAX_HTTP_JSON_BYTES = 2 * 1024 * 1024


def _http_get_json(url: str, bearer_key: str, *, timeout: float = 6.0) -> dict[str, Any]:
    import urllib.request

    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {bearer_key}",
            "Accept": "application/json",
            "User-Agent": "opencode/2.5",
        },
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(_MAX_HTTP_JSON_BYTES + 1)
    if len(raw) > _MAX_HTTP_JSON_BYTES:
        raise ValueError(f"JSON response exceeds {_MAX_HTTP_JSON_BYTES} bytes")
    parsed = json.loads(raw.decode("utf-8", errors="replace"))
    if not isinstance(parsed, dict):
        raise ValueError("expected JSON object from quota endpoint")
    return parsed


def refresh_quota_sync(
    cfg: dict[str, Any] | None = None,
    *,
    force: bool = False,
    state_path: Path = QUOTA_STATE_PATH,
    lock_path: Path = QUOTA_LOCK_PATH,
    timeout: float = 6.0,
) -> dict[str, Any]:
    """Poll stale OpenCode Go & OpenRouter usage endpoints and persist snapshot."""
    now = time.time()
    try:
        refresh_credit_pools(cfg, force=force, state_path=state_path, lock_path=lock_path, timeout=timeout)
    except Exception:
        pass
    snap = _read_quota_unlocked(state_path)

    def _is_stale(section: dict[str, Any], ttl: float) -> bool:
        if force:
            return True
        fetched = float(section.get("fetched_at") or 0.0)
        last_err = float(section.get("last_error_at") or 0.0)
        if last_err > fetched and (now - last_err) < FAILURE_BACKOFF_S:
            return False
        return (now - fetched) >= ttl

    updates_go: dict[str, Any] | None = None
    updates_or: dict[str, Any] | None = None

    if _is_stale(snap.get("opencode_go") or {}, OPENCODE_GO_TTL_S):
        go_key = _resolve_opencode_go_key(cfg)
        if go_key:
            try:
                raw = _http_get_json(OPENCODE_GO_USAGE_URL, go_key, timeout=timeout)
                updates_go = compute_opencode_go_pacing(raw, time.time())
            except Exception as exc:
                prev = dict(snap.get("opencode_go") or {})
                prev["last_error"] = f"{type(exc).__name__}: {str(exc)[:120]}"
                prev["last_error_at"] = round(time.time(), 1)
                updates_go = prev

    if _is_stale(snap.get("openrouter") or {}, OPENROUTER_TTL_S):
        or_key = _resolve_openrouter_key(cfg)
        if or_key:
            try:
                raw = _http_get_json(OPENROUTER_KEY_URL, or_key, timeout=timeout)
                updates_or = compute_openrouter_pacing(raw, time.time())
            except Exception as exc:
                prev = dict(snap.get("openrouter") or {})
                prev["last_error"] = f"{type(exc).__name__}: {str(exc)[:120]}"
                prev["last_error_at"] = round(time.time(), 1)
                updates_or = prev

    tw_provs = _configured_token_window_providers(cfg) | set((snap.get("token_windows") or {}).keys())
    try:
        sync_opencode_token_windows(
            cfg=cfg,
            state_path=state_path,
            lock_path=lock_path,
            now=now,
            force=force,
        )
    except Exception:
        pass
    snap = _read_quota_unlocked(state_path)
    if updates_go is not None or updates_or is not None or tw_provs:
        with _locked_quota_state(state_path=state_path, lock_path=lock_path) as data:
            ts_now = time.time()
            if updates_go is not None:
                cur_go = data.get("opencode_go") if isinstance(data.get("opencode_go"), dict) else {}
                cur_fetched = float(cur_go.get("fetched_at") or 0.0)
                new_fetched = float(updates_go.get("fetched_at") or 0.0)
                if new_fetched > cur_fetched:
                    data["opencode_go"] = updates_go
                elif updates_go.get("last_error_at") and float(updates_go.get("last_error_at") or 0.0) > cur_fetched:
                    merged_go = dict(cur_go)
                    merged_go["last_error"] = updates_go.get("last_error")
                    merged_go["last_error_at"] = updates_go.get("last_error_at")
                    data["opencode_go"] = merged_go
            if updates_or is not None:
                cur_or = data.get("openrouter") if isinstance(data.get("openrouter"), dict) else {}
                cur_fetched = float(cur_or.get("fetched_at") or 0.0)
                new_fetched = float(updates_or.get("fetched_at") or 0.0)
                if new_fetched > cur_fetched:
                    data["openrouter"] = updates_or
                elif updates_or.get("last_error_at") and float(updates_or.get("last_error_at") or 0.0) > cur_fetched:
                    merged_or = dict(cur_or)
                    merged_or["last_error"] = updates_or.get("last_error")
                    merged_or["last_error_at"] = updates_or.get("last_error_at")
                    data["openrouter"] = merged_or
            if tw_provs:
                tw = data.setdefault("token_windows", {})
                for prov in sorted(tw_provs):
                    entry = tw.get(prov)
                    if not isinstance(entry, dict):
                        entry = {}
                        tw[prov] = entry
                    _sync_token_window_entry(entry, prov, ts_now, cfg=cfg)
            data["updated_at"] = round(ts_now, 1)
            return dict(data)
    return snap


def refresh_credit_pools(
    cfg: dict[str, Any] | None = None,
    *,
    force: bool = False,
    state_path: Path = QUOTA_STATE_PATH,
    lock_path: Path = QUOTA_LOCK_PATH,
    timeout: float = 5.0,
    opencode_providers: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Live-refresh credit-pool provider state (credits endpoints, headers, daily)."""
    now = time.time()
    if opencode_providers is None:
        try:
            if OPENCODE_JSON_PATH.is_file():
                raw = json.loads(OPENCODE_JSON_PATH.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    opencode_providers = raw.get("provider") or {}
            else:
                opencode_providers = {}
        except Exception:
            opencode_providers = {}
    oc_providers = opencode_providers if isinstance(opencode_providers, dict) else {}

    def _resolve_key(pname: str, pdata: dict[str, Any]) -> str:
        opts = pdata.get("options") if isinstance(pdata.get("options"), dict) else {}
        key = opts.get("apiKey") or opts.get("api_key") or opts.get("_auto_apiKey")
        if _is_placeholder_key(str(key or "")):
            key = ""
        if not key:
            key = os.environ.get("AI_GATEWAY_API_KEY") or os.environ.get("VERCEL_AI_GATEWAY_API_KEY") or ""
        return str(key or "")

    with _locked_quota_state(state_path=state_path, lock_path=lock_path) as data:
        data.setdefault("credit_pools", {})
        data.setdefault("headers", {})
        pools = data["credit_pools"]
        headers = data["headers"]

        for pname, pdata in oc_providers.items():
            if not isinstance(pdata, dict):
                continue
            if not common.is_credit_pool_provider(pname, pdata):
                continue
            prov = str(pname).strip().lower()
            pol = common.get_credit_pool_config(prov, pdata)
            reset_policy = str(pol.get("credit_reset_policy") or "monthly").lower()
            credits_endpoint = str(pol.get("credits_endpoint") or "").strip()
            opts = pdata.get("options") if isinstance(pdata.get("options"), dict) else {}
            base_url = str(opts.get("baseURL") or opts.get("baseUrl") or "").rstrip("/")
            api_key = _resolve_key(prov, pdata)

            prev_entry = pools.get(prov)
            if not isinstance(prev_entry, dict):
                prev_entry = {}

            if credits_endpoint:
                fetched = float(prev_entry.get("fetched_at") or 0.0)
                last_err = float(prev_entry.get("last_error_at") or 0.0)
                stale = bool(force) or (now - fetched) >= CREDIT_POOL_TTL_S
                if (not force) and last_err > fetched and (now - last_err) < FAILURE_BACKOFF_S:
                    stale = False
                if stale:
                    url = base_url + (credits_endpoint if credits_endpoint.startswith("/") else "/" + credits_endpoint)
                    try:
                        raw = _http_get_json(url, api_key, timeout=timeout)
                    except Exception as exc:
                        new_entry = dict(prev_entry)
                        new_entry["provider"] = prov
                        new_entry["last_error"] = f"{type(exc).__name__}: {str(exc)[:120]}"
                        new_entry["last_error_at"] = round(now, 1)
                        pools[prov] = new_entry
                        continue

                    data_raw = raw.get("data") if isinstance(raw.get("data"), dict) else raw
                    if not isinstance(data_raw, dict):
                        data_raw = raw

                    def _num(v):
                        try:
                            return float(v)
                        except (TypeError, ValueError):
                            return None

                    balance = _num(data_raw.get("balance"))
                    if balance is None:
                        balance = _num(data_raw.get("remaining"))
                    if balance is None:
                        balance = _num(data_raw.get("credit_balance"))
                    used = _num(data_raw.get("total_used"))
                    if used is None:
                        used = _num(data_raw.get("used"))
                    if used is None:
                        used = _num(data_raw.get("credit_used"))
                    limit = _num(data_raw.get("limit"))
                    if limit is None:
                        limit = _num(data_raw.get("credit_limit"))

                    policy_pool_usd = float(pol.get("credit_pool_usd") or 5.0)
                    if limit is None:
                        if balance is not None and used is not None and (balance + used) > 0:
                            limit = max(policy_pool_usd, round(balance + used, 4))
                        else:
                            limit = policy_pool_usd
                    if balance is None:
                        if used is not None:
                            balance = max(0.0, limit - used)
                        else:
                            balance = limit
                    if used is None:
                        used = max(0.0, limit - balance)

                    floor = float(pol.get("budget_hard_floor_usd") or common.DEFAULT_CREDIT_POOL_FLOOR_USD)

                    # auto-manage cycle
                    prev_used = prev_entry.get("last_total_used_usd")
                    prev_balance = prev_entry.get("last_balance_usd")
                    prev_reset = float(prev_entry.get("cycle_reset_at") or 0.0)
                    prev_started = float(prev_entry.get("cycle_started_at") or 0.0)

                    reset_cycle = False
                    if prev_used is not None:
                        try:
                            if used + 0.005 < float(prev_used):
                                reset_cycle = True
                        except (TypeError, ValueError):
                            pass
                    if prev_balance is not None:
                        try:
                            if balance > float(prev_balance) + 0.25:
                                reset_cycle = True
                        except (TypeError, ValueError):
                            pass
                    if prev_reset > 0 and now >= prev_reset and balance > floor:
                        reset_cycle = True

                    if reset_cycle:
                        cycle_started = 0.0
                        cycle_reset = 0.0
                    else:
                        cycle_started = prev_started
                        cycle_reset = prev_reset

                    if cycle_started <= 0 and used > 0:
                        cycle_started = now
                    if cycle_started > 0:
                        cycle_reset = cycle_started + CREDIT_POOL_ROLLING_CYCLE_S
                    else:
                        cycle_reset = 0.0

                    entry = {
                        "provider": prov,
                        "source": "credits_endpoint",
                        "limit_usd": limit,
                        "balance_usd": balance,
                        "used_usd": used,
                        "cycle_started_at": cycle_started,
                        "cycle_reset_at": cycle_reset,
                        "fetched_at": round(now, 1),
                        "last_total_used_usd": used,
                        "last_balance_usd": balance,
                        "last_error": "",
                    }
                    cp = compute_credit_pool_pacing(entry, pol, now)
                    for k in ("mode", "rank", "hard_block", "pace_limited", "demote_primary", "lift_primary_rpd", "defer_until", "unlock_burn", "unlock_heavy", "used_pct", "remaining_pct", "elapsed_pct", "pace_cap_pct", "days_left", "hours_left", "daily_budget_usd", "reason", "is_credit_pool"):
                        if k in cp:
                            entry[k] = cp[k]
                    pools[prov] = entry

                    # auto-heal poisoned vercel 403
                    if prov == "vercel" and balance > floor:
                        hdr = headers.get(prov)
                        if isinstance(hdr, dict) and int(hdr.get("status_code") or 0) == 403 and "card/activation" in str(hdr.get("reason") or "").lower():
                            hdr["status_code"] = 200
                            hdr["mode"] = "normal"
                            hdr["reason"] = "ok (credits active)"

            elif reset_policy == "header":
                hdr = headers.get(prov)
                if isinstance(hdr, dict) and (hdr.get("budget_limit_usd") is not None or hdr.get("budget_remaining_usd") is not None):
                    limit = float(hdr.get("budget_limit_usd")) if hdr.get("budget_limit_usd") is not None else float(pol.get("credit_pool_usd") or 5.0)
                    if hdr.get("budget_remaining_usd") is not None:
                        balance = float(hdr.get("budget_remaining_usd"))
                    else:
                        balance = limit
                    if hdr.get("budget_used_usd") is not None:
                        used = float(hdr.get("budget_used_usd"))
                    else:
                        used = max(0.0, limit - balance)
                    cycle_reset = float(hdr.get("budget_reset_at") or 0.0)
                    cycle_started = float(prev_entry.get("cycle_started_at") or 0.0)
                    if cycle_started <= 0 and used > 0:
                        cycle_started = now
                    if cycle_reset <= 0 and cycle_started > 0:
                        cycle_reset = cycle_started + CREDIT_POOL_ROLLING_CYCLE_S
                    entry = {
                        "provider": prov,
                        "source": "headers",
                        "limit_usd": limit,
                        "balance_usd": balance,
                        "used_usd": used,
                        "cycle_started_at": cycle_started,
                        "cycle_reset_at": cycle_reset,
                        "fetched_at": float(hdr.get("updated_at") or now),
                    }
                    cp = compute_credit_pool_pacing(entry, pol, now)
                    for k in ("mode", "rank", "hard_block", "pace_limited", "demote_primary", "lift_primary_rpd", "defer_until", "unlock_burn", "unlock_heavy", "used_pct", "remaining_pct", "elapsed_pct", "pace_cap_pct", "days_left", "hours_left", "daily_budget_usd", "reason", "is_credit_pool"):
                        if k in cp:
                            entry[k] = cp[k]
                    pools[prov] = entry

            elif reset_policy == "daily":
                hdr = headers.get(prov)
                if isinstance(hdr, dict) and (hdr.get("budget_limit_usd") is not None or hdr.get("budget_remaining_usd") is not None):
                    limit = float(hdr.get("budget_limit_usd")) if hdr.get("budget_limit_usd") is not None else float(pol.get("credit_pool_usd") or 5.0)
                    if hdr.get("budget_remaining_usd") is not None:
                        balance = float(hdr.get("budget_remaining_usd"))
                    else:
                        balance = limit
                    if hdr.get("budget_used_usd") is not None:
                        used = float(hdr.get("budget_used_usd"))
                    else:
                        used = max(0.0, limit - balance)
                    cycle_reset = float(hdr.get("budget_reset_at") or _next_utc_midnight_ts(now))
                    cycle_started = float(prev_entry.get("cycle_started_at") or 0.0)
                    if cycle_started <= 0 and used > 0:
                        cycle_started = now
                    entry = {
                        "provider": prov,
                        "source": "headers",
                        "limit_usd": limit,
                        "balance_usd": balance,
                        "used_usd": used,
                        "cycle_started_at": cycle_started,
                        "cycle_reset_at": cycle_reset,
                        "fetched_at": float(hdr.get("updated_at") or now),
                    }
                    cp = compute_credit_pool_pacing(entry, pol, now)
                    for k in ("mode", "rank", "hard_block", "pace_limited", "demote_primary", "lift_primary_rpd", "defer_until", "unlock_burn", "unlock_heavy", "used_pct", "remaining_pct", "elapsed_pct", "pace_cap_pct", "days_left", "hours_left", "daily_budget_usd", "reason", "is_credit_pool"):
                        if k in cp:
                            entry[k] = cp[k]
                    pools[prov] = entry
                else:
                    entry = prev_entry if isinstance(prev_entry, dict) and prev_entry else {}
                    if not entry:
                        entry = {
                            "provider": prov,
                            "source": "policy_estimated",
                            "limit_usd": float(pol.get("credit_pool_usd") or 5.0),
                            "balance_usd": float(pol.get("credit_pool_usd") or 5.0),
                            "used_usd": 0.0,
                            "cycle_started_at": 0.0,
                            "cycle_reset_at": _next_utc_midnight_ts(now),
                            "fetched_at": round(now, 1),
                            "last_error": "",
                        }
                    else:
                        entry = dict(entry)
                        if entry.get("fetched_day") != _utc_day_str(now):
                            entry["balance_usd"] = entry.get("limit_usd", float(pol.get("credit_pool_usd") or 5.0))
                            entry["used_usd"] = 0.0
                            entry["cycle_reset_at"] = _next_utc_midnight_ts(now)
                        entry["fetched_at"] = round(now, 1)
                        entry["source"] = entry.get("source") or "policy_estimated"
                    cp = compute_credit_pool_pacing(entry, pol, now)
                    for k in ("mode", "rank", "hard_block", "pace_limited", "demote_primary", "lift_primary_rpd", "defer_until", "unlock_burn", "unlock_heavy", "used_pct", "remaining_pct", "elapsed_pct", "pace_cap_pct", "days_left", "hours_left", "daily_budget_usd", "reason", "is_credit_pool"):
                        if k in cp:
                            entry[k] = cp[k]
                    entry["fetched_day"] = _utc_day_str(now)
                    pools[prov] = entry

        data["updated_at"] = round(now, 1)
        return dict(data)


def _trigger_async_refresh(
    cfg: dict[str, Any] | None,
    state_path: Path,
    lock_path: Path,
) -> None:
    global _REFRESH_IN_FLIGHT
    with _REFRESH_LOCK:
        if _REFRESH_IN_FLIGHT:
            return
        _REFRESH_IN_FLIGHT = True

    def _worker() -> None:
        global _REFRESH_IN_FLIGHT
        try:
            refresh_quota_sync(cfg, force=False, state_path=state_path, lock_path=lock_path, timeout=5.0)
        except Exception as exc:
            print(f"[free-router] WARN: async quota refresh failed: {exc}", file=sys.stderr)
        finally:
            with _REFRESH_LOCK:
                _REFRESH_IN_FLIGHT = False

    t = threading.Thread(target=_worker, name="free-router-quota-refresh", daemon=True)
    t.start()


def get_quota_snapshot(
    cfg: dict[str, Any] | None = None,
    *,
    refresh: bool = False,
    refresh_async: bool = True,
    force: bool = False,
    state_path: Path = QUOTA_STATE_PATH,
    lock_path: Path = QUOTA_LOCK_PATH,
    now: float | None = None,
) -> dict[str, Any]:
    """Return current quota snapshot; never blocks hot path unless refresh=True."""
    if refresh:
        return refresh_quota_sync(cfg, force=force, state_path=state_path, lock_path=lock_path)
    ts_sync = time.time() if now is None else now
    try:
        snap_preview = _read_quota_unlocked(state_path)
        last_sync = float(snap_preview.get("opencode_usage_synced_at") or 0.0)
        allow_live_db = state_path == QUOTA_STATE_PATH or bool(os.environ.get("OPENCODE_DB_PATH", "").strip())
        if allow_live_db and (force or last_sync <= 0.0 or (ts_sync - last_sync) >= OPENCODE_USAGE_SYNC_TTL_S):
            sync_opencode_token_windows(
                cfg=cfg,
                state_path=state_path,
                lock_path=lock_path,
                now=ts_sync,
                force=force,
            )
    except Exception:
        pass
    snap = _read_quota_unlocked(state_path)
    if refresh_async and state_path == QUOTA_STATE_PATH:
        ts = time.time() if now is None else now
        go = snap.get("opencode_go") or {}
        orr = snap.get("openrouter") or {}
        go_stale = (ts - float(go.get("fetched_at") or 0.0)) >= OPENCODE_GO_TTL_S and (
            ts - float(go.get("last_error_at") or 0.0)
        ) >= FAILURE_BACKOFF_S
        or_stale = (ts - float(orr.get("fetched_at") or 0.0)) >= OPENROUTER_TTL_S and (
            ts - float(orr.get("last_error_at") or 0.0)
        ) >= FAILURE_BACKOFF_S
        cp_stale = False
        for prov, cp in (snap.get("credit_pools") or {}).items():
            if not isinstance(cp, dict):
                continue
            if not common.get_credit_pool_config(prov).get("credits_endpoint"):
                continue
            fetched = float(cp.get("fetched_at") or 0.0)
            last_err = float(cp.get("last_error_at") or 0.0)
            if (ts - fetched) >= CREDIT_POOL_TTL_S and (ts - last_err) >= FAILURE_BACKOFF_S:
                cp_stale = True
                break
        if go_stale or or_stale or cp_stale:
            _trigger_async_refresh(cfg, state_path, lock_path)
    return snap


def read_quota_snapshot(
    cfg: dict[str, Any] | None = None,
    *,
    now: float | None = None,
    state_path: Path = QUOTA_STATE_PATH,
    lock_path: Path = QUOTA_LOCK_PATH,
) -> dict[str, Any]:
    """Compatibility alias used by router self-heal; refreshes OpenCode usage on read."""
    return get_quota_snapshot(
        cfg,
        refresh=False,
        refresh_async=False,
        state_path=state_path,
        lock_path=lock_path,
        now=now,
    )


def record_response_headers(
    prov: str,
    headers: Any,
    *,
    status_code: int = 200,
    error_body: str = "",
    state_path: Path = QUOTA_STATE_PATH,
    lock_path: Path = QUOTA_LOCK_PATH,
    now: float | None = None,
) -> None:
    """Passively record x-ratelimit-* / retry-after headers from any HTTP response."""
    if not prov or headers is None:
        return
    try:
        items = headers.items() if hasattr(headers, "items") else list(headers)
    except Exception:
        return
    low = {str(k).lower(): str(v).strip() for k, v in items if k is not None and v is not None}

    def _int_hdr(*names: str) -> int | None:
        for n in names:
            raw = low.get(n)
            if raw is not None:
                try:
                    return int(float(raw))
                except ValueError:
                    pass
        return None

    def _float_hdr(*names: str) -> float | None:
        for n in names:
            raw = low.get(n)
            if raw is not None:
                try:
                    return float(raw)
                except ValueError:
                    pass
        return None

    lim_req = _int_hdr(
        "x-ratelimit-limit-requests",
        "x-ratelimit-limit-rpm",
        "x-ratelimit-limit-user-rpm",
        "x-ratelimit-limit-minute",
        "x-ratelimit-limit-req-minute",
        "x-ratelimit-limit-requests-per-minute",
        "x-ratelimit-limit",
        "ratelimit-limit",
    )
    rem_req = _int_hdr(
        "x-ratelimit-remaining-requests",
        "x-ratelimit-remaining-rpm",
        "x-ratelimit-remaining-user-rpm",
        "x-ratelimit-remaining-minute",
        "x-ratelimit-remaining-req-minute",
        "x-ratelimit-remaining-requests-per-minute",
        "x-ratelimit-remaining",
        "ratelimit-remaining",
    )
    lim_day = _int_hdr(
        "x-ratelimit-limit-day",
        "x-ratelimit-limit-rpd",
        "x-ratelimit-limit-requests-per-day",
    )
    rem_day = _int_hdr(
        "x-ratelimit-remaining-day",
        "x-ratelimit-remaining-rpd",
        "x-ratelimit-remaining-requests-per-day",
    )
    raw_reset_day = low.get("x-ratelimit-reset-day")
    lim_tok_month = _int_hdr("x-ratelimit-limit-tokens-month")
    lim_tok = _int_hdr(
        "x-ratelimit-limit-tokens",
        "x-ratelimit-limit-tpm",
        "x-ratelimit-limit-tokens-minute",
    )
    is_monthly_tokens = False
    if lim_tok is None and lim_tok_month is not None:
        lim_tok = lim_tok_month
        is_monthly_tokens = True
    rem_tok_month = _int_hdr("x-ratelimit-remaining-tokens-month")
    rem_tok = _int_hdr(
        "x-ratelimit-remaining-tokens",
        "x-ratelimit-remaining-tokens-minute",
    )
    if rem_tok is None and rem_tok_month is not None:
        rem_tok = rem_tok_month
    raw_reset_req = (
        low.get("x-ratelimit-reset-requests")
        or low.get("x-ratelimit-reset-rpm")
        or low.get("x-ratelimit-reset-user-rpm")
        or low.get("x-ratelimit-reset-minute")
        or low.get("x-ratelimit-reset")
        or low.get("ratelimit-reset")
    )
    raw_reset_tok = low.get("x-ratelimit-reset-tokens")
    raw_retry_after = low.get("retry-after")
    budget_lim = _float_hdr("x-ratelimit-limit-user-budget-usd")
    budget_used = _float_hdr("x-ratelimit-used-user-budget-usd")
    budget_rem = _float_hdr("x-ratelimit-remaining-user-budget-usd")
    raw_budget_reset = low.get("x-ratelimit-reset-user-budget-usd")

    has_rate_headers = any(
        x is not None
        for x in (
            lim_req,
            rem_req,
            lim_day,
            rem_day,
            lim_tok,
            rem_tok,
            raw_reset_req,
            raw_reset_tok,
            raw_retry_after,
            budget_lim,
            budget_rem,
        )
    )
    # Resolve vercel 403 account-wide vs model-only
    vercel_403_account_wide = False
    if int(status_code) == 403 and prov == "vercel":
        if common.is_model_only_403_reason(error_body):
            vercel_403_account_wide = False
        elif common.is_account_wide_403_reason(error_body):
            vercel_403_account_wide = True
        else:
            try:
                snap0 = _read_quota_unlocked(state_path)
                cp0 = (snap0.get("credit_pools") or {}).get(prov)
                bal = cp0.get("balance_usd") if isinstance(cp0, dict) else None
                pol0 = common.get_credit_pool_config(prov)
                floor0 = float(pol0.get("budget_hard_floor_usd") or common.DEFAULT_CREDIT_POOL_FLOOR_USD)
                if bal is not None and float(bal) > floor0:
                    vercel_403_account_wide = False
                else:
                    vercel_403_account_wide = True
            except Exception:
                vercel_403_account_wide = True

    account_wide_402 = (
        (int(status_code) == 402 and prov in ("apinex", "openrouter_paid", "opencode-go", "mistral", "ollama-cloud", "vercel"))
        or (int(status_code) == 403 and prov == "vercel" and vercel_403_account_wide)
    )
    if not has_rate_headers and not account_wide_402:
        if 200 <= int(status_code) < 300:
            existing = (_read_quota_unlocked(state_path).get("headers") or {}).get(prov)
            if isinstance(existing, dict) and int(existing.get("status_code") or 0) in (402, 403):
                ts_clear = time.time() if now is None else now
                with _locked_quota_state(state_path=state_path, lock_path=lock_path) as data:
                    cur = (data.get("headers") or {}).get(prov)
                    if isinstance(cur, dict) and int(cur.get("status_code") or 0) in (402, 403):
                        cur["status_code"] = int(status_code)
                        cur["updated_at"] = round(ts_clear, 1)
                        pacing_clear = compute_header_pacing(cur, ts_clear)
                        cur["mode"] = pacing_clear["mode"]
                        cur["reason"] = pacing_clear["reason"]
                        data["updated_at"] = round(ts_clear, 1)
        return

    ts = time.time() if now is None else now
    reset_req_s = parse_reset_duration_s(raw_reset_req, ts)
    reset_day_s = parse_reset_duration_s(raw_reset_day, ts)
    reset_tok_s = parse_reset_duration_s(raw_reset_tok, ts)
    retry_after_s = parse_reset_duration_s(raw_retry_after, ts)
    budget_reset_s = parse_reset_duration_s(raw_budget_reset, ts)

    is_rpm_bucket = any(
        k in low
        for k in (
            "x-ratelimit-limit-rpm",
            "x-ratelimit-limit-user-rpm",
            "x-ratelimit-limit-minute",
            "x-ratelimit-limit-req-minute",
            "x-ratelimit-limit-requests-per-minute",
        )
    ) or (reset_req_s is not None and reset_req_s <= 300.0)

    entry: dict[str, Any] = {
        "provider": prov,
        "updated_at": round(ts, 1),
        "status_code": int(status_code),
    }
    if is_rpm_bucket:
        entry["is_rpm_bucket"] = True
    if lim_req is not None:
        entry["limit_requests"] = lim_req
    if rem_req is not None:
        entry["remaining_requests"] = rem_req
    if reset_req_s is not None:
        entry["reset_requests_s"] = round(reset_req_s, 1)
        entry["reset_requests_at"] = round(ts + reset_req_s, 1)
    if lim_day is not None:
        entry["limit_day"] = lim_day
    if rem_day is not None:
        entry["remaining_day"] = rem_day
    if reset_day_s is not None:
        entry["reset_day_s"] = round(reset_day_s, 1)
        entry["reset_day_at"] = round(ts + reset_day_s, 1)
    if lim_tok is not None:
        entry["limit_tokens"] = lim_tok
    if is_monthly_tokens:
        entry["is_monthly_tokens"] = True
    if rem_tok is not None:
        entry["remaining_tokens"] = rem_tok
    if reset_tok_s is not None:
        entry["reset_tokens_s"] = round(reset_tok_s, 1)
        entry["reset_tokens_at"] = round(ts + reset_tok_s, 1)
    if budget_lim is not None:
        entry["budget_limit_usd"] = round(budget_lim, 4)
    if budget_used is not None:
        entry["budget_used_usd"] = round(budget_used, 4)
    if budget_rem is not None:
        entry["budget_remaining_usd"] = round(budget_rem, 4)
    if budget_reset_s is not None:
        entry["budget_reset_at"] = round(ts + budget_reset_s, 1)
    if retry_after_s is not None:
        entry["retry_after_s"] = round(retry_after_s, 1)
        entry["retry_after_at"] = round(ts + retry_after_s, 1)

    entry["error_body"] = (error_body or "")[:500]
    if prov == "vercel" and int(status_code) == 403:
        entry["account_wide_403"] = bool(vercel_403_account_wide)
    pacing = compute_header_pacing(entry, ts)
    entry["mode"] = pacing["mode"]
    entry["reason"] = pacing["reason"]

    with _locked_quota_state(state_path=state_path, lock_path=lock_path) as data:
        data.setdefault("headers", {})
        data.setdefault("credit_pools", {})
        data["headers"][prov] = entry
        # sync credit_pools when budget headers recorded
        if budget_lim is not None or budget_rem is not None:
            prev_cp = data["credit_pools"].get(prov)
            if not isinstance(prev_cp, dict):
                prev_cp = {}
            try:
                limit = float(budget_lim) if budget_lim is not None else float(prev_cp.get("limit_usd") or common.get_credit_pool_config(prov).get("credit_pool_usd") or 5.0)
            except (TypeError, ValueError):
                limit = float(common.get_credit_pool_config(prov).get("credit_pool_usd") or 5.0)
            if budget_rem is not None:
                try:
                    balance = float(budget_rem)
                except (TypeError, ValueError):
                    balance = limit
            else:
                balance = float(prev_cp.get("balance_usd")) if prev_cp.get("balance_usd") is not None else limit
            used = max(0.0, limit - balance)
            cycle_reset = float(entry.get("budget_reset_at") or 0.0)
            cycle_started = float(prev_cp.get("cycle_started_at") or 0.0)
            if cycle_started <= 0 and used > 0:
                cycle_started = ts
            if cycle_reset <= 0 and cycle_started > 0:
                cycle_reset = cycle_started + CREDIT_POOL_ROLLING_CYCLE_S
            cp_entry = {
                "provider": prov,
                "source": "headers",
                "limit_usd": limit,
                "balance_usd": balance,
                "used_usd": used,
                "cycle_started_at": cycle_started,
                "cycle_reset_at": cycle_reset,
                "fetched_at": float(entry.get("updated_at") or ts),
            }
            pol = common.get_credit_pool_config(prov)
            cp = compute_credit_pool_pacing(cp_entry, pol, ts)
            for k in ("mode", "rank", "hard_block", "pace_limited", "demote_primary", "lift_primary_rpd", "defer_until", "unlock_burn", "unlock_heavy", "used_pct", "remaining_pct", "elapsed_pct", "pace_cap_pct", "days_left", "hours_left", "daily_budget_usd", "reason", "is_credit_pool"):
                if k in cp:
                    cp_entry[k] = cp[k]
            data["credit_pools"][prov] = cp_entry
        data["updated_at"] = round(ts, 1)


def get_learned_provider_caps(
    *,
    state_path: Path = QUOTA_STATE_PATH,
    now: float | None = None,
    max_age_s: float = 86400.0,
) -> dict[str, dict[str, int]]:
    """Learn conservative provider caps from recently recorded x-ratelimit headers."""
    ts = time.time() if now is None else float(now)
    rpm: dict[str, int] = {}
    primary_rpd: dict[str, int] = {}
    hard_rpd: dict[str, int] = {}
    max_tpm: dict[str, int] = {}

    def _as_int(v: Any) -> int | None:
        if isinstance(v, bool):
            return None
        if isinstance(v, int):
            return v
        if isinstance(v, float) and v.is_integer():
            return int(v)
        return None

    try:
        headers = (_read_quota_unlocked(state_path).get("headers") or {})
    except Exception:
        headers = {}
    if not isinstance(headers, dict):
        headers = {}

    for prov, entry in headers.items():
        if not isinstance(entry, dict):
            continue
        updated_at = float(entry.get("updated_at") or 0.0)
        if updated_at <= 0.0:
            continue
        if (ts - updated_at) > float(max_age_s):
            continue
        p = str(prov).strip().lower()
        if not p:
            continue

        is_rpm_bucket = bool(entry.get("is_rpm_bucket"))
        reset_requests_s = entry.get("reset_requests_s")
        reset_tokens_s = entry.get("reset_tokens_s")
        limit_requests = _as_int(entry.get("limit_requests"))
        limit_day = _as_int(entry.get("limit_day"))
        limit_tokens = _as_int(entry.get("limit_tokens"))
        is_monthly = bool(entry.get("is_monthly_tokens"))

        # rpm
        if limit_requests is not None and limit_requests > 0:
            rpm_ok = is_rpm_bucket
            if not rpm_ok and reset_requests_s is not None:
                try:
                    if float(reset_requests_s) <= 300.0:
                        rpm_ok = True
                except (TypeError, ValueError):
                    pass
            if rpm_ok:
                rpm[p] = max(1, int(limit_requests * 0.85)) if limit_requests >= 2 else 1

        # hard_rpd / primary_rpd
        lim_day_val: int | None = None
        if limit_day is not None and limit_day > 0:
            lim_day_val = limit_day
        elif (
            limit_requests is not None
            and limit_requests > 0
            and not is_rpm_bucket
            and reset_requests_s is not None
        ):
            try:
                if float(reset_requests_s) >= 3600.0:
                    lim_day_val = limit_requests
            except (TypeError, ValueError):
                pass
        if lim_day_val is not None:
            hard_rpd[p] = max(1, int(lim_day_val * 0.95))
            primary_rpd[p] = max(1, int(lim_day_val * 0.85))

        # max_tpm
        if limit_tokens is not None and limit_tokens > 0 and not is_monthly:
            tok_ok = True
            if reset_tokens_s is not None:
                try:
                    if float(reset_tokens_s) > 300.0:
                        tok_ok = False
                except (TypeError, ValueError):
                    pass
            if tok_ok:
                max_tpm[p] = max(1000, int(limit_tokens * 0.85))

    return {"rpm": rpm, "primary_rpd": primary_rpd, "hard_rpd": hard_rpd, "max_tpm": max_tpm}


def is_opencode_go_off_quota(label: str) -> bool:
    if "/" not in label:
        return False
    prov, mid = label.split("/", 1)
    if prov.strip().lower() != "opencode-go":
        return False
    try:
        import opencode_catalog as _oc_cat
        off_quota = _oc_cat.get_go_off_quota_ids()
    except Exception:
        off_quota = OPENCODE_GO_OFF_QUOTA_MODELS
    return mid.strip().lower() in off_quota


def compute_credit_pool_pacing(pool_entry: dict[str, Any] | None, policy: dict[str, Any] | None, now: float) -> dict[str, Any]:
    """Unified linear pacing for any credit-pool provider (rolling_30d/monthly/daily/header)."""
    entry = pool_entry if isinstance(pool_entry, dict) else {}
    pol = policy if isinstance(policy, dict) else {}
    # If policy is an oc_provider-like dict with options, unwrap not needed; keys are read directly.
    provider = str(entry.get("provider") or "").strip().lower()

    floor = float(pol.get("budget_hard_floor_usd") or common.DEFAULT_CREDIT_POOL_FLOOR_USD)
    if "options" in pol and isinstance(pol.get("options"), dict):
        # try policy from common if credit_pool_usd missing
        pass

    limit_raw = entry.get("limit_usd")
    if limit_raw is None:
        limit_raw = pol.get("credit_pool_usd")
    try:
        limit = max(0.01, float(limit_raw if limit_raw is not None else 5.0))
    except (TypeError, ValueError):
        limit = 5.0

    balance_raw = entry.get("balance_usd")
    used_raw = entry.get("used_usd")
    try:
        balance = float(balance_raw) if balance_raw is not None else None
    except (TypeError, ValueError):
        balance = None
    try:
        used = float(used_raw) if used_raw is not None else None
    except (TypeError, ValueError):
        used = None
    if balance is None and used is not None:
        balance = max(0.0, limit - used)
    if balance is None:
        balance = limit
    if used is None:
        used = max(0.0, limit - balance)
    balance = float(balance)
    used = float(used)

    used_pct = round(min(100.0, max(0.0, (used / limit) * 100.0)), 2)
    remaining_pct = round(max(0.0, min(100.0, (balance / limit) * 100.0)), 2)

    reset_policy = str(pol.get("credit_reset_policy") or pol.get("reset_policy") or entry.get("reset_policy") or "monthly").strip().lower()
    if not reset_policy:
        reset_policy = "monthly"

    now = float(now)
    cycle_started_at = 0.0
    cycle_reset_at = 0.0
    cycle_s = CREDIT_POOL_ROLLING_CYCLE_S

    header_expired = False

    if reset_policy == "daily":
        cycle_s = CREDIT_POOL_DAILY_CYCLE_S
        entry_reset = float(entry.get("cycle_reset_at") or 0.0)
        if entry_reset > now:
            cycle_reset_at = entry_reset
        else:
            cycle_reset_at = _next_utc_midnight_ts(now)
        cycle_started_at = cycle_reset_at - cycle_s
    elif reset_policy == "monthly":
        cycle_reset_at = _next_month_start_ts(now)
        dt = _dt.datetime.fromtimestamp(now, tz=_dt.timezone.utc)
        cycle_started_at = _dt.datetime(dt.year, dt.month, 1, tzinfo=_dt.timezone.utc).timestamp()
        cycle_s = max(86400.0, cycle_reset_at - cycle_started_at)
    elif reset_policy == "rolling_30d":
        cycle_s = CREDIT_POOL_ROLLING_CYCLE_S
        cs = entry.get("cycle_started_at")
        if cs is not None and float(cs) > 0:
            cycle_started_at = float(cs)
            cycle_reset_at = float(entry.get("cycle_reset_at") or (cycle_started_at + cycle_s))
            if cycle_reset_at <= now and balance > floor:
                cycle_started_at = now
                cycle_reset_at = now + cycle_s
        else:
            if used == 0:
                cycle_started_at = 0.0
                cycle_reset_at = now + cycle_s
            else:
                cycle_started_at = now
                cycle_reset_at = now + cycle_s
    elif reset_policy == "header":
        cycle_reset_at = float(entry.get("cycle_reset_at") or 0.0)
        if cycle_reset_at > now:
            if (cycle_reset_at - now) <= 86400.0 and str(pol.get("reset_policy") or "") == "utc_midnight":
                cycle_s = 86400.0
            else:
                cycle_s = CREDIT_POOL_ROLLING_CYCLE_S
            cycle_started_at = float(entry.get("cycle_started_at") or (cycle_reset_at - cycle_s))
        else:
            if cycle_reset_at > 0 and cycle_reset_at <= now:
                header_expired = True
                balance = limit
                used = 0.0
                used_pct = 0.0
                remaining_pct = 100.0
                cycle_reset_at = 0.0
            if cycle_reset_at <= 0:
                cycle_reset_at = 0.0
                cycle_s = CREDIT_POOL_ROLLING_CYCLE_S
                cycle_started_at = 0.0

    if cycle_s is None:
        cycle_s = CREDIT_POOL_ROLLING_CYCLE_S
    if cycle_started_at is None:
        cycle_started_at = 0.0
    if cycle_reset_at is None:
        cycle_reset_at = now + cycle_s

    if cycle_reset_at > now:
        hours_left = max(0.0, (cycle_reset_at - now) / 3600.0)
    else:
        hours_left = cycle_s / 3600.0
    days_left = round(hours_left / 24.0, 2)
    cycle_hours = max(1.0, cycle_s / 3600.0)

    if reset_policy == "rolling_30d" and not cycle_started_at:
        elapsed_pct = 0.0
    else:
        if cycle_reset_at > now:
            elapsed_pct = round(max(0.0, min(100.0, (1.0 - hours_left / cycle_hours) * 100.0)), 2)
        else:
            elapsed_pct = 0.0

    if cycle_hours < 48.0:
        pace_margin_pct = 12.0
    elif remaining_pct >= 50.0:
        pace_margin_pct = round(
            max(5.0, min(15.0, 5.0 + 10.0 * (1.0 - elapsed_pct / 100.0))), 2
        )
    else:
        pace_margin_pct = 5.0
    pace_cap_pct = round(min(100.0, elapsed_pct + pace_margin_pct), 2)
    spendable_left = max(0.0, balance - floor)
    if cycle_hours < 48.0:
        daily_budget_usd = round(spendable_left, 4)
    else:
        daily_budget_usd = round(spendable_left / max(days_left, 0.25), 4)

    # mode rules
    mode = "normal"
    hard_block = False
    pace_limited = False
    demote_primary = False
    lift_primary_rpd = False
    defer_until = 0.0
    unlock_burn = False
    unlock_heavy = False
    rank = 0
    reason = ""

    if header_expired:
        mode = "normal"
        rank = 0
        reason = f"on pace (${balance:.2f}/${limit:.2f} left, ${daily_budget_usd:.2f}/d, {days_left:.1f}d left)"
    elif balance <= floor or used_pct >= 97.0:
        mode = "hard_block"
        hard_block = True
        demote_primary = True
        rank = 2
        defer_until = cycle_reset_at if cycle_reset_at > now else 0.0
        reason = f"credit pool exhausted (${balance:.2f}/${limit:.2f} <= ${floor:.2f} floor)"
    else:
        hard_reserve = False
        if cycle_hours >= 48.0:
            if used_pct >= 90.0 and hours_left > 48.0:
                hard_reserve = True
        else:
            if used_pct >= 88.0 and hours_left > 3.0:
                hard_reserve = True
        if hard_reserve:
            mode = "conserve"
            pace_limited = True
            demote_primary = True
            rank = 1
            reason = f"near reserve limit ({used_pct:.1f}% used, {days_left:.1f}d left)"
        elif used_pct > pace_cap_pct:
            mode = "conserve"
            pace_limited = True
            demote_primary = True
            rank = 1
            reason = f"ahead of linear pace ({used_pct:.1f}% used > {pace_cap_pct:.1f}% cap; ${daily_budget_usd:.2f}/d)"
        else:
            on_pace = used_pct <= elapsed_pct + 2.0
            burn_heavy_cond = False
            burn_cond = False
            if on_pace:
                daily = cycle_hours < 48.0
                if daily:
                    if hours_left <= 3.0 and remaining_pct >= 25.0:
                        burn_heavy_cond = True
                    if hours_left <= 6.0 and remaining_pct >= 35.0:
                        burn_cond = True
                else:
                    if (hours_left <= 36.0 and remaining_pct >= 15.0) or (hours_left <= 72.0 and remaining_pct >= 35.0):
                        burn_heavy_cond = True
                    if (hours_left <= 72.0 and remaining_pct >= 15.0) or (hours_left <= 168.0 and remaining_pct >= 45.0):
                        burn_cond = True
            if burn_heavy_cond:
                mode = "burn_heavy"
                unlock_burn = True
                unlock_heavy = True
                lift_primary_rpd = True
                rank = -1
                reason = f"end-of-cycle surplus (${balance:.2f} left, {days_left:.1f}d left)"
            elif burn_cond:
                mode = "burn"
                unlock_burn = True
                unlock_heavy = False
                lift_primary_rpd = True
                rank = -1
                reason = f"cycle surplus (${balance:.2f} left, {days_left:.1f}d left)"
            else:
                mode = "normal"
                rank = 0
                reason = f"on pace (${balance:.2f}/${limit:.2f} left, ${daily_budget_usd:.2f}/d, {days_left:.1f}d left)"

    max_conserve = float(
        pol.get("max_conserve_turn_usd") or common.DEFAULT_CREDIT_POOL_MAX_CONSERVE_TURN_USD
    )
    max_normal = float(
        pol.get("max_normal_turn_usd") or common.DEFAULT_CREDIT_POOL_MAX_NORMAL_TURN_USD
    )
    max_burn = float(
        pol.get("max_burn_turn_usd") or common.DEFAULT_CREDIT_POOL_MAX_BURN_TURN_USD
    )
    if mode == "hard_block":
        affordable_turn_usd = 0.0
    elif mode == "burn_heavy":
        affordable_turn_usd = round(max_burn * 1.25, 5)
    elif mode == "burn":
        affordable_turn_usd = round(max_burn, 5)
    elif mode == "conserve":
        if daily_budget_usd >= 0.03:
            affordable_turn_usd = round(
                min(max_normal, max(max_conserve, daily_budget_usd / 15.0)), 5
            )
        else:
            affordable_turn_usd = round(max_conserve, 5)
    else:
        affordable_turn_usd = round(max_normal, 5)

    return {
        "provider": provider,
        "mode": mode,
        "rank": rank,
        "hard_block": hard_block,
        "pace_limited": pace_limited,
        "demote_primary": demote_primary,
        "lift_primary_rpd": lift_primary_rpd,
        "defer_until": defer_until,
        "affordable_turn_usd": affordable_turn_usd,
        "unlock_burn": unlock_burn,
        "unlock_heavy": unlock_heavy,
        "balance_usd": balance,
        "limit_usd": limit,
        "used_usd": used,
        "floor_usd": floor,
        "used_pct": used_pct,
        "remaining_pct": remaining_pct,
        "elapsed_pct": elapsed_pct,
        "pace_cap_pct": pace_cap_pct,
        "cycle_started_at": cycle_started_at,
        "cycle_reset_at": cycle_reset_at,
        "reset_policy": reset_policy,
        "days_left": days_left,
        "hours_left": hours_left,
        "daily_budget_usd": daily_budget_usd,
        "reason": reason,
        "is_credit_pool": True,
    }


def get_provider_pacing(
    snapshot: dict[str, Any] | None,
    prov: str,
    label: str = "",
    *,
    now: float | None = None,
    cfg: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Resolve effective dynamic pacing directives for a provider/model label."""
    default = {
        "mode": "normal",
        "rank": 0,
        "lift_primary_rpd": False,
        "demote_primary": False,
        "hard_block": False,
        "defer_until": 0.0,
        "unlock_reviewer": False,
        "unlock_heavy": False,
        "reason": "",
    }
    if not snapshot or not isinstance(snapshot, dict):
        return default
    ts = time.time() if now is None else now

    # Off-quota $0 OpenCode Go models (beam-contributor, iceman-contributor-free)
    if prov == "opencode-go" and is_opencode_go_off_quota(label):
        return {**default, "mode": "normal", "rank": 0, "lift_primary_rpd": True, "reason": "off-quota $0"}

    if prov == "opencode-go":
        peak_factor = 1.0
        if label:
            try:
                import opencode_catalog as _oc_cat
                peak_factor = float(_oc_cat.get_go_peak_multiplier(label, now=ts) or 1.0)
            except Exception:
                peak_factor = 1.0

        def _apply_peak(res: dict[str, Any]) -> dict[str, Any]:
            if peak_factor <= 1.0:
                return res
            out = dict(res)
            out["peak_multiplier"] = peak_factor
            tag = f"peak x{peak_factor:g}"
            out["reason"] = f"{out['reason']} ({tag})" if out.get("reason") else tag
            if out["mode"] in ("burn", "burn_heavy"):
                out["rank"] = 0
            elif out["mode"] == "conserve":
                out["rank"] = 2
                out["demote_primary"] = True
            else:
                out["rank"] = 1
            return out

        go = snapshot.get("opencode_go") or {}
        fetched = float(go.get("fetched_at") or 0.0)
        if fetched > 0.0 and (ts - fetched) <= 7200.0:
            mode = str(go.get("mode") or "normal")
            reason = str(go.get("reason") or "")
            rate_limited = bool(go.get("rate_limited"))
            pace_limited = bool(go.get("pace_limited"))
            any_window_reset = any(
                isinstance(go.get(wname), dict)
                and float((go.get(wname) or {}).get("reset_ts") or 0.0) > 0.0
                and float((go.get(wname) or {}).get("reset_ts") or 0.0) <= ts
                for wname in ("rolling", "weekly", "monthly")
            )
            if mode in ("burn_heavy", "burn"):
                reason_l = reason.lower()
                if reason_l.startswith(("monthly", "last week")):
                    relevant_windows = ("monthly",)
                elif reason_l.startswith("weekly"):
                    relevant_windows = ("weekly", "monthly")
                elif reason_l.startswith("rolling"):
                    relevant_windows = ("rolling", "weekly", "monthly")
                else:
                    relevant_windows = ("weekly", "monthly")
                relevant_reset = any(
                    isinstance(go.get(wname), dict)
                    and float((go.get(wname) or {}).get("reset_ts") or 0.0) > 0.0
                    and float((go.get(wname) or {}).get("reset_ts") or 0.0) <= ts
                    for wname in relevant_windows
                )
                if relevant_reset:
                    return _apply_peak({**default, "reason": "window reset since snapshot"})
            if mode == "burn_heavy":
                return _apply_peak({
                    **default,
                    "mode": mode,
                    "rank": -1,
                    "lift_primary_rpd": True,
                    "unlock_reviewer": True,
                    "unlock_heavy": True,
                    "reason": reason,
                })
            if mode == "burn":
                return _apply_peak({
                    **default,
                    "mode": mode,
                    "rank": -1,
                    "lift_primary_rpd": True,
                    "unlock_reviewer": True,
                    "reason": reason,
                })
            if mode == "conserve":
                defer_until = 0.0
                still_rate_limited = rate_limited
                if rate_limited:
                    exhausted = []
                    had_known_reset = False
                    for wname in ("rolling", "weekly", "monthly"):
                        win = go.get(wname) if isinstance(go.get(wname), dict) else {}
                        reset_ts = float(win.get("reset_ts") or 0.0)
                        status = str(win.get("status") or "").lower()
                        pct = float(win.get("percent") or 0.0)
                        if status == "rate-limited" or pct >= 98.0:
                            if reset_ts > 0.0:
                                had_known_reset = True
                            if reset_ts > ts:
                                exhausted.append(reset_ts)
                    if exhausted:
                        defer_until = max(exhausted)
                    elif had_known_reset:
                        still_rate_limited = False
                if not still_rate_limited and not pace_limited and any_window_reset:
                    return _apply_peak({**default, "reason": "rate-limit window reset"})
                return _apply_peak({
                    **default,
                    "mode": mode,
                    "rank": 2 if (still_rate_limited or pace_limited) else 1,
                    "hard_block": still_rate_limited,
                    "demote_primary": still_rate_limited or pace_limited,
                    "defer_until": defer_until,
                    "reason": reason,
                })
            return _apply_peak({**default, "reason": reason})
        return _apply_peak(default)

    if prov == "openrouter_paid":
        orr = snapshot.get("openrouter") or {}
        fetched = float(orr.get("fetched_at") or 0.0)
        if fetched > 0.0 and (ts - fetched) <= 7200.0 and bool(orr.get("paid_blocked")):
            rem = orr.get("limit_remaining")
            return {
                **default,
                "mode": "conserve",
                "rank": 1,
                "hard_block": True,
                "reason": f"paid cap low (${rem:.2f})" if isinstance(rem, (int, float)) else "paid cap low",
            }
        return default

    if prov == "openrouter":
        orr = snapshot.get("openrouter") or {}
        fetched = float(orr.get("fetched_at") or 0.0)
        if fetched > 0.0 and (ts - fetched) <= 7200.0:
            if _utc_day_str(fetched) != _utc_day_str(ts):
                return {**default, "reason": "utc day rolled over since snapshot"}
            mode = str(orr.get("free_mode") or "normal")
            reason = str(orr.get("free_reason") or "")
            if mode == "burn":
                return {**default, "mode": "burn", "rank": -1, "lift_primary_rpd": True, "reason": reason}
            if mode == "conserve":
                remaining = orr.get("free_daily_remaining")
                defer_until = _next_utc_midnight_ts(ts) if remaining is not None and int(remaining) <= 0 else 0.0
                return {
                    **default,
                    "mode": "conserve",
                    "rank": 1,
                    "hard_block": defer_until > ts,
                    "demote_primary": True,
                    "defer_until": defer_until,
                    "reason": reason,
                }
            return {**default, "reason": reason}
        return default

    # Client-side token-window providers (e.g. Inferaft: 2M tok / 5h, 5M tok / UTC day)
    tw_entry = (snapshot.get("token_windows") or {}).get(prov)
    if prov in common.DEFAULT_PROVIDER_TOKEN_WINDOWS or isinstance(tw_entry, dict):
        twp = compute_token_window_pacing(prov, tw_entry if isinstance(tw_entry, dict) else None, ts, cfg=cfg)
        if twp["hard_block"]:
            return {
                **default,
                "mode": "conserve",
                "rank": 1,
                "hard_block": True,
                "demote_primary": True,
                "defer_until": float(twp.get("defer_until") or 0.0),
                "reason": twp["reason"],
            }
        if twp["mode"] == "conserve":
            return {
                **default,
                "mode": "conserve",
                "rank": 1,
                "demote_primary": bool(twp.get("demote_primary")),
                "reason": twp["reason"],
            }

    # Credit-pool providers (vercel, tokenlab, amd-radeon, ...)
    is_protected_non_cp = prov in ("infron", "openrouter", "openrouter_paid", "requesty") or (
        prov in common.ZERO_COST_FREE_ONLY_PROVIDERS
    )
    is_cp = (
        not is_protected_non_cp
        and (common.is_credit_pool_provider(prov) or prov in (snapshot.get("credit_pools") or {}))
        and str(common.get_credit_pool_config(prov).get("credit_reset_policy") or "").strip().lower()
        not in ("header",)
    )
    if is_cp:
        cp_entry = (snapshot.get("credit_pools") or {}).get(prov)
        if not isinstance(cp_entry, dict):
            hdrs0 = (snapshot.get("headers") or {}).get(prov)
            if isinstance(hdrs0, dict) and (hdrs0.get("budget_remaining_usd") is not None or hdrs0.get("budget_limit_usd") is not None):
                limit = float(hdrs0.get("budget_limit_usd") or common.get_credit_pool_config(prov).get("credit_pool_usd") or 5.0)
                balance = float(hdrs0.get("budget_remaining_usd")) if hdrs0.get("budget_remaining_usd") is not None else limit
                used = max(0.0, limit - balance)
                cycle_reset = float(hdrs0.get("budget_reset_at") or 0.0)
                cycle_started = 0.0
                if used > 0:
                    cycle_started = ts
                if cycle_reset <= 0 and cycle_started > 0:
                    cycle_reset = cycle_started + CREDIT_POOL_ROLLING_CYCLE_S
                cp_entry = {
                    "provider": prov,
                    "source": "headers",
                    "limit_usd": limit,
                    "balance_usd": balance,
                    "used_usd": used,
                    "cycle_started_at": cycle_started,
                    "cycle_reset_at": cycle_reset,
                    "fetched_at": float(hdrs0.get("updated_at") or ts),
                }
        pol = common.get_credit_pool_config(prov)
        if isinstance(cp_entry, dict) and cp_entry:
            cp = compute_credit_pool_pacing(cp_entry, pol, ts)
            hdr = (snapshot.get("headers") or {}).get(prov)
            hdr_defer = 0.0
            hdr_hard = False
            if isinstance(hdr, dict):
                hp0 = compute_header_pacing(hdr, ts)
                hdr_defer = float(hp0.get("defer_until") or 0.0)
                hdr_hard = bool(hp0.get("hard_block"))
            mode = str(cp.get("mode") or "normal")
            rank = int(cp.get("rank") or 0)
            demote = bool(cp.get("demote_primary"))
            pace_limited = bool(cp.get("pace_limited"))
            hard_block = bool(cp.get("hard_block")) or hdr_hard
            defer_until = float(cp.get("defer_until") or 0.0)
            lift = bool(cp.get("lift_primary_rpd"))
            unlock_burn = bool(cp.get("unlock_burn"))
            unlock_heavy = bool(cp.get("unlock_heavy"))
            if mode == "normal":
                if hdr_defer > ts:
                    defer_until = max(defer_until, hdr_defer)
            if mode == "hard_block":
                hard_block = True
                rank = 2
                demote = True
                defer_until = max(defer_until, hdr_defer)
            if mode == "conserve":
                rank = 1
                demote = True
                pace_limited = True
                if hdr_defer > ts:
                    defer_until = max(defer_until, hdr_defer)
            if mode in ("burn", "burn_heavy"):
                rank = -1
                lift = True
                unlock_burn = True
                unlock_heavy = (mode == "burn_heavy")
            if isinstance(hdr, dict):
                hp1 = compute_header_pacing(hdr, ts)
                if hp1.get("mode") == "conserve" and float(hp1.get("defer_until") or 0.0) > ts:
                    defer_until = max(defer_until, float(hp1.get("defer_until") or 0.0))
                if hp1.get("hard_block"):
                    hard_block = True
            result = {
                **default,
                "mode": mode,
                "rank": rank,
                "lift_primary_rpd": lift,
                "demote_primary": demote,
                "hard_block": hard_block,
                "defer_until": defer_until,
                "unlock_reviewer": False,
                "unlock_heavy": unlock_heavy,
                "unlock_burn": unlock_burn,
                "pace_limited": pace_limited,
                "reason": str(cp.get("reason") or ""),
                "balance_usd": cp.get("balance_usd"),
                "limit_usd": cp.get("limit_usd"),
                "used_usd": cp.get("used_usd"),
                "daily_budget_usd": cp.get("daily_budget_usd"),
                "days_left": cp.get("days_left"),
                "cycle_reset_at": cp.get("cycle_reset_at"),
                "affordable_turn_usd": cp.get("affordable_turn_usd"),
                "is_credit_pool": True,
            }
            return result

    # Header-driven providers (groq, infron, tokenlab, routeway, apinex, ...)
    hdrs = (snapshot.get("headers") or {}).get(prov)
    if isinstance(hdrs, dict):
        hp = compute_header_pacing(hdrs, ts)
        mode = hp["mode"]
        defer_until = float(hp.get("defer_until") or 0.0)
        if mode == "burn":
            return {**default, "mode": "burn", "rank": -1, "lift_primary_rpd": True, "reason": hp["reason"]}
        if mode == "conserve":
            return {
                **default,
                "mode": "conserve",
                "rank": 1,
                "hard_block": bool(hp.get("hard_block")),
                "demote_primary": bool(hp.get("demote_primary")),
                "defer_until": defer_until,
                "reason": hp["reason"],
            }
    return default


def check_maintenance_headroom(
    snapshot: dict[str, Any] | None,
    prov: str,
    label: str = "",
    *,
    reserve_frac: float = DEFAULT_MAINTENANCE_RESERVE_FRAC,
    est_tokens: int = 3500,
    cfg: dict[str, Any] | None = None,
    quota_path: Path = QUOTA_STATE_PATH,
    now: float | None = None,
) -> tuple[bool, str]:
    """Check whether a provider has sufficient headroom for maintenance traffic.

    Maintenance traffic is low-priority background work (auto-sync, critic reviews,
    status refreshes) that must NOT consume interactive quota or push providers into
    rate-limit territory. Returns (ok, reason) where ``ok`` is True only when every
    pacing / reserve check passes.
    """
    p = (prov or "").strip().lower()
    ts = time.time() if now is None else now

    # 1. Off-quota $0 OpenCode Go models never consume interactive quota.
    if p == "opencode-go" and is_opencode_go_off_quota(label):
        return True, "off_quota"

    # 2. Dynamic pacing: hard blocks, demotions, deferred windows, and conservative
    #    modes are all treated as insufficient headroom for maintenance.
    pacing = get_provider_pacing(snapshot, p, label, now=ts, cfg=cfg)
    defer_until = float(pacing.get("defer_until") or 0.0)
    if pacing.get("hard_block") or pacing.get("demote_primary") or defer_until > ts:
        return False, f"pacing:{pacing.get('mode') or 'blocked'}:{pacing.get('reason') or ''}"
    pace_mode = str(pacing.get("mode") or "normal").strip().lower()
    if pace_mode in ("conserve", "caution", "hard_stop", "rate_limited", "exhausted"):
        return False, f"pacing_mode:{pace_mode}"

    # 3. Snapshot remaining fractions — enforce a reserve on every provider type.
    reserve = max(0.05, min(0.90, float(reserve_frac)))
    if isinstance(snapshot, dict):
        # 3a. OpenCode Go rolling / weekly / monthly windows (percent 0..100).
        if p == "opencode-go":
            go = snapshot.get("opencode_go") or {}
            if go.get("rate_limited") or go.get("pace_limited"):
                return False, "go_limited"
            for wname in ("rolling", "weekly", "monthly"):
                win = go.get(wname)
                if not isinstance(win, dict):
                    continue
                used_pct: float | None = None
                for key in ("used_pct", "percent", "pct"):
                    val = win.get(key)
                    if isinstance(val, (int, float)):
                        used_pct = float(val)
                        break
                if used_pct is not None and (100.0 - used_pct) / 100.0 < reserve:
                    return False, f"go_{wname}_reserve"

        # 3b. OpenRouter free-daily and paid remaining.
        elif p in ("openrouter", "openrouter_paid"):
            or_info = snapshot.get("openrouter") or {}
            if p == "openrouter":
                fdl = or_info.get("free_daily_limit")
                fdu = or_info.get("free_daily_used")
                if fdl is not None and fdu is not None:
                    try:
                        fdl_f = float(fdl)
                        fdu_f = float(fdu)
                        if fdl_f > 0.0 and (fdl_f - fdu_f) / fdl_f < reserve:
                            return False, "openrouter_reserve"
                    except (TypeError, ValueError):
                        pass
            lim = or_info.get("limit")
            lim_rem = or_info.get("limit_remaining")
            used = or_info.get("usage")
            if lim is not None and used is not None:
                try:
                    lim_f = float(lim)
                    used_f = float(used)
                    if lim_f > 0.0 and (lim_f - used_f) / lim_f < reserve:
                        return False, "openrouter_reserve"
                except (TypeError, ValueError):
                    pass
            if lim is not None and lim_rem is not None:
                try:
                    lim_f = float(lim)
                    lim_rem_f = float(lim_rem)
                    if lim_f > 0.0 and lim_rem_f / lim_f < reserve:
                        return False, "openrouter_reserve"
                except (TypeError, ValueError):
                    pass

        # 3c. Header-tracked providers (groq, infron, tokenlab, ...).
        headers = (snapshot.get("headers") or {}).get(p)
        if isinstance(headers, dict):
            hp = compute_header_pacing(headers, ts)
            if hp.get("reason") != "stale":
                lim_req = headers.get("limit_requests")
                rem_req = headers.get("remaining_requests")
                if lim_req is not None and rem_req is not None:
                    try:
                        lim_r = float(lim_req)
                        rem_r = float(rem_req)
                        if lim_r > 0.0 and rem_r / lim_r < reserve:
                            return False, "header_req_reserve"
                    except (TypeError, ValueError):
                        pass
                lim_tok = headers.get("limit_tokens")
                rem_tok = headers.get("remaining_tokens")
                if lim_tok is not None and rem_tok is not None:
                    try:
                        lim_t = float(lim_tok)
                        rem_t = float(rem_tok)
                        if lim_t > 0.0 and rem_t / lim_t < reserve:
                            return False, "header_tok_reserve"
                    except (TypeError, ValueError):
                        pass

        # 3d. Credit-pool providers (vercel, tokenlab, amd-radeon, ...).
        credit_pools = (snapshot.get("credit_pools") or {}).get(p)
        if not isinstance(credit_pools, dict):
            credits_section = snapshot.get("credits") if isinstance(snapshot.get("credits"), dict) else None
            if isinstance(credits_section, dict):
                credit_pools = credits_section.get(p)
        if isinstance(credit_pools, dict):
            rr = credit_pools.get("remaining_ratio")
            if isinstance(rr, (int, float)):
                if float(rr) < reserve:
                    return False, "credit_pool_reserve"
            else:
                bal = credit_pools.get("balance_usd")
                lim = credit_pools.get("limit_usd")
                if bal is not None and lim is not None:
                    try:
                        b_f = float(bal)
                        l_f = float(lim)
                        if l_f > 0.0 and b_f / l_f < reserve:
                            return False, "credit_pool_reserve"
                    except (TypeError, ValueError):
                        pass
                rem = credit_pools.get("remaining")
                tot = credit_pools.get("total")
                if rem is not None and tot is not None:
                    try:
                        rem_f = float(rem)
                        tot_f = float(tot)
                        if tot_f > 0.0 and rem_f / tot_f < reserve:
                            return False, "credit_pool_reserve"
                    except (TypeError, ValueError):
                        pass

    # 4. Token-window providers (infron, inferaft, ...): maintenance must NOT
    #    enter the last ``reserve_frac`` (30%) of the 5h or daily token window.
    if p in common.DEFAULT_PROVIDER_TOKEN_WINDOWS:
        ok_tw, reason_tw = can_fit_token_window(
            p, est_tokens, cfg=cfg, state_path=quota_path, now=ts,
        )
        if not ok_tw:
            return False, f"token_window:{reason_tw}"
        tw_entry = (
            (snapshot.get("token_windows") or {}).get(p)
            if isinstance(snapshot, dict)
            else None
        )
        if not isinstance(tw_entry, dict):
            # Fall back to the persisted quota state so the reserve is enforced
            # even when the caller passed no (or a partial) snapshot.
            try:
                state_snap = _read_quota_unlocked(quota_path)
                cand = (state_snap.get("token_windows") or {}).get(p)
                if isinstance(cand, dict):
                    tw_entry = cand
            except Exception:
                tw_entry = None
        twp = compute_token_window_pacing(
            p, tw_entry if isinstance(tw_entry, dict) else None, ts, cfg=cfg,
        )
        lim_5h = int(twp.get("rolling_5h_limit") or 0)
        lim_day = int(twp.get("daily_limit") or 0)
        if lim_5h > 0:
            rem_5h = int(twp.get("rolling_5h_remaining") or 0)
            if rem_5h / lim_5h < reserve:
                return False, "token_window_5h_reserve"
        if lim_day > 0:
            rem_day = int(twp.get("daily_remaining") or 0)
            if rem_day / lim_day < reserve:
                return False, "token_window_daily_reserve"

    # 5. All checks passed — sufficient headroom for maintenance.
    return True, "ok"


def format_quota_lines(snapshot: dict[str, Any] | None, *, now: float | None = None) -> list[str]:
    """Format concise human-readable quota pacing lines for `free-router status` / `quota`."""
    if not snapshot:
        return ["  (no quota data cached yet)"]
    ts = time.time() if now is None else now
    lines: list[str] = []

    go = snapshot.get("opencode_go") or {}
    if go.get("fetched_at"):
        age_m = max(0, int((ts - float(go["fetched_at"])) // 60))
        r = go.get("rolling") or {}
        w = go.get("weekly") or {}
        m = go.get("monthly") or {}
        flags = []
        if go.get("unlock_reviewer"):
            flags.append("+reviewer")
        if go.get("unlock_heavy"):
            flags.append("+heavy")
        flag_s = f" [{' '.join(flags)}]" if flags else ""
        lines.append(
            f"  - opencode-go   mode={str(go.get('mode', 'normal')).upper():<10}{flag_s} "
            f"5h={r.get('percent', '?')}% ({r.get('hours_left', '?')}h) | "
            f"wk={w.get('percent', '?')}% ({w.get('hours_left', '?')}h) | "
            f"mo={m.get('percent', '?')}% ({m.get('hours_left', '?')}h)  "
            f"[{go.get('reason', '')}, {age_m}m ago]"
        )
    elif go.get("last_error"):
        lines.append(f"  - opencode-go   fetch_error={go['last_error']}")

    orr = snapshot.get("openrouter") or {}
    if orr.get("fetched_at"):
        age_m = max(0, int((ts - float(orr["fetched_at"])) // 60))
        parts = [f"free_mode={str(orr.get('free_mode', 'normal')).upper()}"]
        if orr.get("free_daily_remaining") is not None:
            parts.append(f"free_rem={orr['free_daily_remaining']}/{orr.get('free_daily_limit', '?')}")
        if orr.get("limit_remaining") is not None:
            parts.append(f"paid_rem=${float(orr['limit_remaining']):.2f}/${float(orr.get('limit') or 0.0):.2f}")
        if orr.get("paid_blocked"):
            parts.append("PAID_BLOCKED")
        lines.append(f"  - openrouter    {' | '.join(parts)}  [{age_m}m ago]")
    elif orr.get("last_error"):
        lines.append(f"  - openrouter    fetch_error={orr['last_error']}")

    tw_map = snapshot.get("token_windows") or {}
    for prov in sorted(tw_map.keys()):
        entry = tw_map[prov]
        if not isinstance(entry, dict):
            continue
        twp = compute_token_window_pacing(prov, entry, ts)
        if twp["rolling_5h_limit"] <= 0 and twp["daily_limit"] <= 0:
            continue
        parts = [f"mode={'BLOCKED' if twp['hard_block'] else twp['mode'].upper()}"]
        if twp["rolling_5h_limit"] > 0:
            parts.append(
                f"5h={_format_compact_tokens(twp['rolling_5h_used'])}/{_format_compact_tokens(twp['rolling_5h_limit'])} ({twp['rolling_5h_pct']:.1f}%)"
            )
        if twp["daily_limit"] > 0:
            parts.append(
                f"day={_format_compact_tokens(twp['daily_used'])}/{_format_compact_tokens(twp['daily_limit'])} ({twp['daily_pct']:.1f}%)"
            )
        lines.append(f"  - {prov:<13} {' | '.join(parts)}  [{twp['reason']}]")

    cp_map = snapshot.get("credit_pools") or {}
    hdrs = snapshot.get("headers") or {}
    for prov in sorted(hdrs.keys()):
        if isinstance(cp_map.get(prov), dict) and cp_map.get(prov):
            continue
        entry = hdrs[prov]
        if not isinstance(entry, dict):
            continue
        hp = compute_header_pacing(entry, ts)
        if hp["reason"] == "stale":
            continue
        metric_parts: list[str] = []
        rem_req = entry.get("remaining_requests")
        if rem_req is not None and (entry.get("limit_requests") is not None or int(rem_req or 0) != 0):
            lim = entry.get("limit_requests", "?")
            metric_parts.append(f"req={rem_req}/{lim}")
        if entry.get("remaining_day") is not None:
            lim = entry.get("limit_day", "?")
            metric_parts.append(f"day={entry['remaining_day']}/{lim}")
        if entry.get("remaining_tokens") is not None:
            lim = entry.get("limit_tokens", "?")
            metric_parts.append(f"tok={entry['remaining_tokens']}/{lim}")
        if entry.get("budget_remaining_usd") is not None:
            lim = float(entry.get("budget_limit_usd") or 0.0)
            metric_parts.append(f"budget=${float(entry['budget_remaining_usd']):.2f}/${lim:.2f}")
        if not metric_parts and hp["mode"] not in ("cooldown", "blocked"):
            continue
        parts = [f"mode={hp['mode'].upper()}"] + metric_parts
        lines.append(f"  - {prov:<13} {' | '.join(parts)}  [{hp['reason']}]")

    cp_map = snapshot.get("credit_pools") or {}
    for prov in sorted(cp_map.keys()):
        cp = cp_map.get(prov)
        if not isinstance(cp, dict):
            continue
        try:
            balance = float(cp.get("balance_usd")) if cp.get("balance_usd") is not None else 0.0
        except (TypeError, ValueError):
            balance = 0.0
        try:
            limit = float(cp.get("limit_usd")) if cp.get("limit_usd") is not None else 0.0
        except (TypeError, ValueError):
            limit = 0.0
        try:
            daily = float(cp.get("daily_budget_usd")) if cp.get("daily_budget_usd") is not None else 0.0
        except (TypeError, ValueError):
            daily = 0.0
        days = cp.get("days_left", "?")
        reason = cp.get("reason", "")
        mode = str(cp.get("mode", "normal")).upper()
        lines.append(
            f"  - {prov:<13} mode={mode:<10} ${balance:.2f}/${limit:.2f} daily=${daily:.4f}/d {days}d left [{reason}]"
        )

    if not lines:
        lines.append("  (no live quota snapshots yet — run `free-router quota --refresh`)")
    return lines
