"""Shared constants and atomic file helpers for free-router."""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any

from policy import (
    ALL_FREE_PROVIDERS,
    BUCKET_GO_ECO,
    BUCKET_GO_PRO,
    BUCKET_PAID,
    BUCKET_RENEWING_FREE,
    BUCKET_SECONDARY_FREE,
    CAPPED_RPM_PROVIDERS,
    CONCURRENCY_429_PATTERNS,
    DEFAULT_PROVIDER_CONCURRENCY_CAPS,
    DEFAULT_PROVIDER_HARD_RPD_CAPS,
    DEFAULT_PROVIDER_PRIMARY_RPD_CAPS,
    DEFAULT_PROVIDER_RPM_CAPS,
    DEFAULT_PROVIDER_TOKEN_WINDOWS,
    FINITE_OR_CAPPED_FREE_PROVIDERS,
    FREE_ALLOWLIST_PROVIDERS,
    FREE_TAG_PROVIDERS,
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
    RELIABILITY_MIN_SAMPLES,
    RELIABILITY_SEVERE_ERR_RATE,
    RENEWING_FREE_PROVIDERS,
    ZERO_COST_FREE_ONLY_HOSTS,
    ZERO_COST_FREE_ONLY_PROVIDERS,
    is_concurrency_429,
    is_free_provider_model,
    is_go_off_quota,
    is_runtime_unreliable,
    provider_cost_bucket,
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
