"""Shared constants and atomic file helpers for free-router."""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Iterator

from policy import (
    ACCOUNT_WIDE_403_PATTERNS,
    ALL_FREE_PROVIDERS,
    BUCKET_GO_ECO,
    BUCKET_GO_PRO,
    BUCKET_PAID,
    BUCKET_RENEWING_FREE,
    BUCKET_SECONDARY_FREE,
    CAPPED_RPM_PROVIDERS,
    CONCURRENCY_429_PATTERNS,
    DAILY_QUOTA_429_PATTERNS,
    ROLLING_5H_429_PATTERNS,
    TRANSIENT_CAPACITY_429_PATTERNS,
    CREDIT_POOL_HOSTS,
    CREDIT_POOL_PROVIDERS,
    DEFAULT_CREDIT_POOL_FLOOR_USD,
    DEFAULT_CREDIT_POOL_MAX_BURN_TURN_USD,
    DEFAULT_CREDIT_POOL_MAX_CONSERVE_TURN_USD,
    DEFAULT_CREDIT_POOL_MAX_NORMAL_TURN_USD,
    DEFAULT_CREDIT_POOL_TURN_INPUT_TOKENS,
    DEFAULT_CREDIT_POOL_TURN_OUTPUT_TOKENS,
    DEFAULT_PROVIDER_CONCURRENCY_CAPS,
    DEFAULT_PROVIDER_HARD_RPD_CAPS,
    DEFAULT_PROVIDER_PRIMARY_RPD_CAPS,
    DEFAULT_PROVIDER_RPM_CAPS,
    DEFAULT_PROVIDER_TOKEN_WINDOWS,
    FINITE_OR_CAPPED_FREE_PROVIDERS,
    FREE_ALLOWLIST_PROVIDERS,
    FREE_TAG_PROVIDERS,
    FREE_TIER_PROVIDERS,
    LOCAL_FREE_PROVIDERS,
    MODEL_ONLY_403_PATTERNS,
    NON_CHAT_MODEL_RE,
    PROVIDER_POLICIES,
    ZERO_PRICE_DEFAULT_FREE_MODELS,
    ZERO_PRICE_FREE_HOSTS,
    ZERO_PRICE_FREE_PROVIDERS,
    GO_MONTHLY_CYCLE_HOURS,
    GO_MONTHLY_HARD_CONSERVE_PCT,
    GO_MONTHLY_PACE_MARGIN_PCT,
    GO_ROLLING_CONSERVE_PCT,
    GO_WEEKLY_CYCLE_HOURS,
    GO_WEEKLY_HARD_CONSERVE_PCT,
    GO_WEEKLY_PACE_MARGIN_PCT,
    INFERAFT_DEFAULT_FREE_MODELS,
    INFERAFT_HOSTS,
    OPENCODE_GO_DEFAULT_ALLOWLIST,
    OPENCODE_GO_OFF_QUOTA_DEFAULT,
    OPENROUTER_DEFAULT_PAID_ALLOWLIST,
    RELIABILITY_DEGRADED_ERR_RATE,
    RELIABILITY_LAPLACE_PRIOR,
    RELIABILITY_LATENCY_MIN_SAMPLES,
    RELIABILITY_MIN_SAMPLES,
    RELIABILITY_P95_SLOW_S,
    RELIABILITY_SEVERE_ERR_RATE,
    RELIABILITY_SLOW_OR_WASTEFUL_MULT,
    RELIABILITY_WASTED_TIME_MIN_CALLS,
    RELIABILITY_WASTED_TIME_MIN_ERRORS,
    RELIABILITY_WASTED_TIME_RATIO,
    RENEWING_FREE_PROVIDERS,
    ZERO_COST_FREE_ONLY_HOSTS,
    ZERO_COST_FREE_ONLY_PROVIDERS,
    classify_credit_pool_tier,
    estimate_turn_cost_usd,
    extract_model_cost_per_mtok,
    extract_raw_pricing_per_mtok,
    get_credit_pool_config,
    get_effective_provider_caps,
    get_managed_free_providers,
    get_provider_policy,
    get_provider_reset_policy,
    is_account_wide_403_reason,
    is_auto_managed_provider,
    is_catalog_entry_free,
    is_concurrency_429,
    is_daily_quota_429,
    is_rolling_5h_429,
    is_transient_capacity_429,
    is_credit_pool_provider,
    is_custom_free_provider,
    is_free_provider_model,
    is_go_off_quota,
    is_local_url,
    is_model_marked_free,
    is_model_only_403_reason,
    is_raw_entry_zero_price,
    is_runtime_unreliable,
    is_slow_or_wasteful,
    normalize_catalog_model_id,
    provider_cost_bucket,
    resolve_credit_pool_provider,
)

UPSTREAM_BANNER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "subscription_expired",
        re.compile(
            r"subscription\s+has\s+expired|available\s+only\s+with\s+a\s+subscription",
            re.IGNORECASE,
        ),
    ),
    (
        "api_key_expired",
        re.compile(
            r"\bapi\s*key\s*status\s*:\s*(?:expired|invalid|revoked|disabled)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "upstream_account_error",
        re.compile(
            r"^\s*(?:error\s*:\s*)?(?:your\s+)?(?:api\s*key|access\s*token|subscription|account)"
            r"\s+(?:has\s+)?(?:expired|been\s+suspended|is\s+invalid|is\s+disabled)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "upstream_quota_error",
        re.compile(
            r"insufficient[_\s]+quota|rate\s+limit\s+exceeded|"
            r"^\s*(?:error\s*:\s*)?(?:insufficient\s+balance|quota\s+exceeded|"
            r"account\s+suspended|billing\s+hard\s+limit)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "upstream_identity_stub",
        re.compile(
            r"^\s*(?:you(?:['’]re|\s+are)\s+talking\s+to\s+[\w .+-]{2,40},\s+from\s+[\w .+-]{2,40}\.?|"
            r"[\w .+-]{2,30}\s+here\.\s+[\w .+-]{2,40}\s+built\s+me\.?|"
            r"name['’]s\s+[\w .+-]{2,40}\.\s+i\s+come\s+from\s+[\w .+-]{2,40}\.?|"
            r"i(?:['’]m|\s+am)\s+[\w .+-]{2,40},\s+(?:an?\s+ai\s+)?(?:created|built|made|developed)\s+by\s+[\w .+-]{2,40}\.?)\s*$",
            re.IGNORECASE,
        ),
    ),
)

UPSTREAM_BANNER_RE = re.compile(
    "|".join(f"(?:{pat.pattern})" for _, pat in UPSTREAM_BANNER_PATTERNS),
    re.IGNORECASE,
)

# Shared HTTP 402 paywall / account-billing substrings used by router.py and optimize.py
# to immediately quarantine paywalled providers provider-wide.
PAYWALL_402_TOKENS: tuple[str, ...] = (
    "insufficient credits",
    "insufficient credit",
    "spending limit",
    "account balance",
    "out of credits",
    "credit balance",
    "top up",
    "top-up",
    "billing",
    "payment",
    "paid only",
    "needs credit",
    "requires credit",
)


def atomic_write_text(
    path: Path,
    text: str,
    *,
    mode: int = 0o600,
    backup: bool = False,
) -> Path | None:
    """Atomically write UTF-8 text via temp file + fsync + os.replace."""
    bak: Path | None = None
    if backup and path.exists():
        bak = path.with_name(f"{path.name}.bak")
        shutil.copy2(path, bak)
        os.chmod(bak, mode)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return bak


def atomic_write_json(
    path: Path,
    data: Any,
    *,
    mode: int = 0o600,
    sort_keys: bool = False,
    backup: bool = False,
) -> Path | None:
    """Atomically write formatted JSON via temp file + fsync + os.replace."""
    text = json.dumps(data, indent=2, ensure_ascii=False, sort_keys=sort_keys) + "\n"
    return atomic_write_text(path, text, mode=mode, backup=backup)


_atomic_write_text = atomic_write_text
_atomic_write_json = atomic_write_json

MAINTENANCE_LOCK_PATH = Path.home() / ".gemini" / "config" / "free-router" / ".maintenance.lock"
_MAINT_LOCK_GUARD = threading.Lock()
_MAINT_LOCKS: dict[str, list[Any]] = {}


@contextlib.contextmanager
def maintenance_lock(
    lock_path: Path = MAINTENANCE_LOCK_PATH,
    *,
    shared: bool = False,
) -> Iterator[None]:
    """Re-entrant cross-process advisory flock shared by maintenance, apply, and export-sync.

    Safe to nest within the same process (e.g. optimize -> autoconfig/symbiosis) without
    Linux flock self-deadlock. Use shared=True for readers (export-sync) and shared=False
    for config writers.
    """
    resolved = str(Path(lock_path).expanduser().resolve())
    p = Path(resolved)
    p.parent.mkdir(parents=True, exist_ok=True)
    need_fresh = False
    upgrade_fh = None
    with _MAINT_LOCK_GUARD:
        entry = _MAINT_LOCKS.get(resolved)
        if entry is not None:
            fh, refcount, is_ex = entry
            entry[1] = refcount + 1
            if not shared and not is_ex:
                upgrade_fh = fh
        else:
            need_fresh = True

    if upgrade_fh is not None:
        try:
            fcntl.flock(upgrade_fh.fileno(), fcntl.LOCK_EX)
        except BaseException:
            with _MAINT_LOCK_GUARD:
                entry = _MAINT_LOCKS.get(resolved)
                if entry is not None:
                    entry[1] -= 1
                    if entry[1] <= 0:
                        _MAINT_LOCKS.pop(resolved, None)
                        try:
                            fcntl.flock(entry[0].fileno(), fcntl.LOCK_UN)
                        finally:
                            entry[0].close()
            raise
        with _MAINT_LOCK_GUARD:
            entry = _MAINT_LOCKS.get(resolved)
            if entry is not None:
                entry[2] = True
    elif need_fresh:
        fd = os.open(resolved, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        fh = os.fdopen(fd, "r+")
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
        except BaseException:
            fh.close()
            raise
        with _MAINT_LOCK_GUARD:
            existing = _MAINT_LOCKS.get(resolved)
            if existing is not None:
                existing[1] += 1
                if not shared:
                    existing[2] = True
                try:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                finally:
                    fh.close()
            else:
                _MAINT_LOCKS[resolved] = [fh, 1, not shared]
    try:
        yield
    finally:
        with _MAINT_LOCK_GUARD:
            entry = _MAINT_LOCKS.get(resolved)
            if entry is not None:
                entry[1] -= 1
                if entry[1] <= 0:
                    _MAINT_LOCKS.pop(resolved, None)
                    fh = entry[0]
                    try:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                    finally:
                        fh.close()


@contextlib.contextmanager
def try_maintenance_lock(
    lock_path: Path = MAINTENANCE_LOCK_PATH,
    *,
    shared: bool = False,
    timeout_s: float = 15.0,
) -> Iterator[bool]:
    """Re-entrant bounded-wait variant of `maintenance_lock` yielding True if acquired."""
    resolved = str(Path(lock_path).expanduser().resolve())
    p = Path(resolved)
    p.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + max(0.0, float(timeout_s))
    op = fcntl.LOCK_SH if shared else fcntl.LOCK_EX
    acquired = False
    while True:
        with _MAINT_LOCK_GUARD:
            entry = _MAINT_LOCKS.get(resolved)
            if entry is not None:
                fh, refcount, is_ex = entry
                if not shared and not is_ex:
                    try:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                        entry[2] = True
                    except BlockingIOError:
                        entry = None
                if entry is not None:
                    entry[1] = refcount + 1
                    acquired = True
                    break
            else:
                fd = os.open(resolved, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
                fh = os.fdopen(fd, "r+")
                try:
                    fcntl.flock(fh.fileno(), op | fcntl.LOCK_NB)
                except BlockingIOError:
                    fh.close()
                except Exception:
                    fh.close()
                    raise
                else:
                    _MAINT_LOCKS[resolved] = [fh, 1, not shared]
                    acquired = True
                    break
        if time.monotonic() >= deadline:
            break
        time.sleep(0.25)
    try:
        yield acquired
    finally:
        if acquired:
            with _MAINT_LOCK_GUARD:
                entry = _MAINT_LOCKS.get(resolved)
                if entry is not None:
                    entry[1] -= 1
                    if entry[1] <= 0:
                        _MAINT_LOCKS.pop(resolved, None)
                        fh = entry[0]
                        try:
                            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                        finally:
                            fh.close()


def backup_corrupt_file(path: Path, exc: Exception | str, *, label: str = "") -> Path | None:
    """Preserve a corrupt state file as `<name>.corrupt` (0600) and warn on stderr."""
    tag = label or path.name
    corrupt_path: Path | None = None
    try:
        if path.is_file():
            corrupt_path = path.with_name(f"{path.name}.corrupt")
            shutil.copy2(path, corrupt_path)
            os.chmod(corrupt_path, 0o600)
    except OSError:
        corrupt_path = None
    note = f" (backed up to {corrupt_path})" if corrupt_path else ""
    print(f"[free-router] WARN: corrupt {tag} at {path}: {exc}{note}; resetting to empty state", file=sys.stderr)
    return corrupt_path
