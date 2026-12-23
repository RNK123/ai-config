"""Shared constants and atomic file helpers for free-router."""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any

ALL_FREE_PROVIDERS: set[str] = {"apinex", "groq", "tokenlab", "cheapllm"}
FREE_TAG_PROVIDERS: set[str] = {"infron", "openrouter", "routeway"}

DEFAULT_PROVIDER_RPM_CAPS: dict[str, int] = {
    "anthropic": 15,
    "apinex": 4,
    "cerebras": 15,
    "cheapllm": 10,
    "deepseek": 20,
    "fireworks": 15,
    "gemini": 10,
    "github-models": 10,
    "groq": 12,
    "huggingface": 10,
    "inferaft": 15,
    "infron": 15,
    "lmstudio": 60,
    "mistral": 10,
    "moonshot": 15,
    "nvidia": 15,
    "ollama": 60,
    "openai": 20,
    "opencode": 15,
    "opencode-go": 25,
    "openrouter": 15,
    "openrouter_paid": 6,
    "perplexity": 10,
    "routeway": 4,
    "sambanova": 10,
    "together": 15,
    "tokenlab": 10,
    "xai": 15,
    "zai": 15,
}
DEFAULT_PROVIDER_PRIMARY_RPD_CAPS: dict[str, int] = {
    "groq": 180,
    "infron": 700,
    "opencode-go": 250,
    "openrouter": 700,
    "routeway": 180,
}
DEFAULT_PROVIDER_HARD_RPD_CAPS: dict[str, int] = {
    "openrouter_paid": 25,
}

# Client-side token-window budgets (providers that enforce rolling / daily token caps
# without returning x-ratelimit-* headers on HTTP 200).
DEFAULT_PROVIDER_TOKEN_WINDOWS: dict[str, dict[str, int]] = {
    "inferaft": {
        "rolling_5h_tokens": 2_000_000,
        "daily_tokens": 5_000_000,
    },
}

# Single source of truth for zero-cost guards and default allowlists
# (live OpenCode Go catalog in opencode_catalog.py extends/overrides Go sets at runtime).
ZERO_COST_FREE_ONLY_PROVIDERS: frozenset[str] = frozenset({"infron"})
ZERO_COST_FREE_ONLY_HOSTS: tuple[str, ...] = ("infron.ai",)
INFERAFT_DEFAULT_FREE_MODELS: frozenset[str] = frozenset({"deepseek-v4.1-flash"})
INFERAFT_HOSTS: tuple[str, ...] = ("inferaft.com", "inferaft.ai")
FREE_ALLOWLIST_PROVIDERS: dict[str, frozenset[str]] = {
    "inferaft": INFERAFT_DEFAULT_FREE_MODELS,
}


def is_free_provider_model(provider: str, model_id: str) -> bool:
    """Return True if (provider, model_id) is a $0 free model under zero-cost policy."""
    prov = (provider or "").strip().lower()
    mid = (model_id or "").strip().lower()
    if prov in FREE_TAG_PROVIDERS:
        return mid.endswith(":free") and mid != "openrouter/free" and not mid.startswith("~")
    if prov == "apinex":
        return mid.startswith("free/")
    if prov in FREE_ALLOWLIST_PROVIDERS:
        return mid in FREE_ALLOWLIST_PROVIDERS[prov]
    return prov in ALL_FREE_PROVIDERS

OPENROUTER_DEFAULT_PAID_ALLOWLIST: frozenset[str] = frozenset({
    "deepseek/deepseek-v4.1-flash-1214",
    "anthropic/claude-haiku-5.5",
    "openai/gpt-6-luna",
    "mistralai/mistral-5-flash",
})

OPENCODE_GO_OFF_QUOTA_DEFAULT: frozenset[str] = frozenset({
    "subq-savant-1.4-free",
    "beam-contributor",
    "iceman-contributor-free",
})

OPENCODE_GO_DEFAULT_ALLOWLIST: frozenset[str] = frozenset({
    # Off-quota free-on-Go
    "subq-savant-1.4-free",
    "beam-contributor",
    "iceman-contributor-free",
    # Go Eco (>= 1,000 turns / 5h)
    "hy4-flash",
    "muse-ember-1.1",
    "deepseek-v4.1-flash",
    "mimo-v2.6-flash",
    "glm-5.3-flash",
    "longcat-2.5",
    "qwen3.8-flash",
    "minimax-m3",
    "qwen3.7-plus",
    "claude-haiku-5-5",
    "gpt-6-luna",
    "minimax-m3.1-flash",
    "glm-5.3",
    "hy4",
    # Go Pro (~180-999 turns / 5h)
    "deepseek-v4.1-flash-fast",
    "mimo-v2.6-pro",
    "kimi-k3.2-flash",
    "gpt-5.6-luna",
    "deepseek-v4-pro",
    "kimi-k3.1-pro",
    "minimax-m4",
    "step-5",
})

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
