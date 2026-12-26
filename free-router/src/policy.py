"""Declarative policy for free-router provider selection and reliability."""

from __future__ import annotations

RENEWING_FREE_PROVIDERS: frozenset[str] = frozenset(
    {"inferaft", "infron", "opencode", "openrouter", "groq", "routeway"}
)
FINITE_OR_CAPPED_FREE_PROVIDERS: frozenset[str] = frozenset(
    {"apinex", "tokenlab", "cheapllm"}
)
LOCAL_FREE_PROVIDERS: frozenset[str] = frozenset({"ollama", "lmstudio"})
FREE_TIER_PROVIDERS: frozenset[str] = frozenset(
    {"gemini", "cerebras", "nvidia", "sambanova", "mistral", "huggingface", "github-models"}
)
ALL_FREE_PROVIDERS: set[str] = {"apinex", "groq", "tokenlab", "cheapllm"}
FREE_TAG_PROVIDERS: set[str] = {"infron", "openrouter", "routeway"}
CAPPED_RPM_PROVIDERS: frozenset[str] = frozenset({"apinex", "routeway", "cheapllm"})

# Lower values are cheaper and preferred first.
BUCKET_RENEWING_FREE = 0
BUCKET_SECONDARY_FREE = 1
BUCKET_GO_ECO = 2
BUCKET_GO_PRO = 3
BUCKET_PAID = 4

DEFAULT_PROVIDER_RPM_CAPS: dict[str, int] = {
    "anthropic": 15, "apinex": 4, "cerebras": 15, "cheapllm": 10,
    "deepseek": 20, "fireworks": 15, "gemini": 10, "github-models": 10,
    "groq": 9, "huggingface": 10, "inferaft": 15, "infron": 15,
    "lmstudio": 60, "mistral": 10, "moonshot": 15, "nvidia": 15,
    "ollama": 60, "openai": 20, "opencode": 15, "opencode-go": 25,
    "openrouter": 15, "openrouter_paid": 6, "perplexity": 10,
    "routeway": 4, "sambanova": 10, "together": 15, "tokenlab": 10,
    "xai": 15, "zai": 15,
}
DEFAULT_PROVIDER_PRIMARY_RPD_CAPS: dict[str, int] = {
    "groq": 90,
    "infron": 700,
    "opencode-go": 250,
    "openrouter": 700,
    "routeway": 180,
}
DEFAULT_PROVIDER_HARD_RPD_CAPS: dict[str, int] = {"openrouter_paid": 25}
DEFAULT_PROVIDER_TOKEN_WINDOWS: dict[str, dict[str, int]] = {
    "inferaft": {
        "rolling_5h_tokens": 2_000_000,
        "daily_tokens": 5_000_000,
    },
}
DEFAULT_PROVIDER_CONCURRENCY_CAPS: dict[str, int] = {
    "apinex": 1,
    "inferaft": 2,
    "tokenlab": 2,
}
CONCURRENCY_429_PATTERNS: tuple[str, ...] = (
    "at a time",
    "at most",
    "concurrent",
    "concurrency_limit",
    "in-flight",
    "too many concurrent",
)


def is_concurrency_429(err_text: str) -> bool:
    """Return whether an HTTP 429 error text indicates a transient concurrency cap."""
    low = (err_text or "").lower()
    return any(pat in low for pat in CONCURRENCY_429_PATTERNS)

ZERO_COST_FREE_ONLY_PROVIDERS: frozenset[str] = frozenset({"infron"})
ZERO_COST_FREE_ONLY_HOSTS: tuple[str, ...] = ("infron.ai",)
INFERAFT_DEFAULT_FREE_MODELS: frozenset[str] = frozenset({"deepseek-v4.1-flash"})
INFERAFT_HOSTS: tuple[str, ...] = ("inferaft.com", "inferaft.ai")
FREE_ALLOWLIST_PROVIDERS: dict[str, frozenset[str]] = {
    "inferaft": INFERAFT_DEFAULT_FREE_MODELS,
}

OPENROUTER_DEFAULT_PAID_ALLOWLIST: frozenset[str] = frozenset(
    {
        "deepseek/deepseek-v4.1-flash-1214",
        "anthropic/claude-haiku-5.5",
        "openai/gpt-6-luna",
        "mistralai/mistral-5-flash",
    }
)
OPENCODE_GO_OFF_QUOTA_DEFAULT: frozenset[str] = frozenset(
    {"beam-contributor", "iceman-contributor-free"}
)
OPENCODE_GO_DEFAULT_ALLOWLIST: frozenset[str] = frozenset(
    {
        "beam-contributor", "iceman-contributor-free",
        "hy4-flash", "muse-ember-1.1", "deepseek-v4.1-flash",
        "subq-savant-1.5",
        "mimo-v2.6-flash", "glm-5.3-flash", "longcat-2.5",
        "qwen3.8-flash", "minimax-m3", "qwen3.7-plus",
        "claude-haiku-5-5", "gpt-6-luna", "minimax-m3.1-flash",
        "glm-5.3", "hy4", "deepseek-v4.1-flash-fast", "mimo-v2.6-pro",
        "kimi-k3.2-flash", "gpt-5.6-luna", "deepseek-v4-pro",
        "kimi-k3.1-pro", "minimax-m4", "step-5",
    }
)

GO_MONTHLY_CYCLE_HOURS = 720.0
GO_WEEKLY_CYCLE_HOURS = 168.0
GO_MONTHLY_PACE_MARGIN_PCT = 2.5
GO_WEEKLY_PACE_MARGIN_PCT = 6.0
GO_ROLLING_CONSERVE_PCT = 80.0
GO_WEEKLY_HARD_CONSERVE_PCT = 88.0
GO_MONTHLY_HARD_CONSERVE_PCT = 92.0

RELIABILITY_MIN_SAMPLES = 3
RELIABILITY_DEGRADED_ERR_RATE = 0.25
RELIABILITY_SEVERE_ERR_RATE = 0.45
RELIABILITY_LAPLACE_PRIOR = 1.5


def is_free_provider_model(provider: str, model_id: str) -> bool:
    """Return whether the provider/model pair is free under zero-cost policy."""
    prov = (provider or "").strip().lower()
    mid = (model_id or "").strip().lower()
    if prov in FREE_TAG_PROVIDERS:
        return mid.endswith(":free") and mid != "openrouter/free" and not mid.startswith("~")
    if prov == "apinex":
        return mid.startswith("free/")
    if prov == "opencode":
        return mid.endswith("-free")
    if prov in FREE_ALLOWLIST_PROVIDERS:
        return mid in FREE_ALLOWLIST_PROVIDERS[prov]
    if prov in LOCAL_FREE_PROVIDERS or prov in FREE_TIER_PROVIDERS:
        return True
    return prov in ALL_FREE_PROVIDERS


def is_go_off_quota(
    label: str,
    off_quota_set: frozenset[str] | set[str] | None = None,
) -> bool:
    """Return whether a Go label or bare model ID is off-quota."""
    normalized = (label or "").strip().lower()
    if "/" in normalized:
        provider, _, model_id = normalized.partition("/")
        if provider != "opencode-go":
            return False
    else:
        model_id = normalized
    allowed = off_quota_set or OPENCODE_GO_OFF_QUOTA_DEFAULT
    return model_id in {item.strip().lower() for item in allowed}


def provider_cost_bucket(
    label: str,
    *,
    go_tier: str | None = None,
    off_quota_set: frozenset[str] | set[str] | None = None,
) -> int:
    """Return the routing cost bucket for a provider/model label."""
    normalized = (label or "").strip().lower()
    provider, separator, model_id = normalized.partition("/")
    if not separator:
        provider, model_id = "tokenlab", normalized
    tier = go_tier.strip().lower() if go_tier else None

    if provider == "opencode-go":
        if is_go_off_quota(normalized, off_quota_set) or tier == "off_quota":
            return BUCKET_RENEWING_FREE
        if tier in (None, "eco"):
            return BUCKET_GO_ECO
        return BUCKET_GO_PRO
    if provider == "openrouter":
        free = model_id.endswith(":free") and model_id != "openrouter/free"
        return BUCKET_RENEWING_FREE if free else BUCKET_PAID
    if provider == "openrouter_paid":
        return BUCKET_PAID
    if provider == "opencode":
        free = model_id.endswith("-free") or model_id == "big-pickle"
        return BUCKET_RENEWING_FREE if free else BUCKET_PAID
    if provider in RENEWING_FREE_PROVIDERS:
        return BUCKET_RENEWING_FREE if is_free_provider_model(provider, model_id) else BUCKET_PAID
    if provider in LOCAL_FREE_PROVIDERS:
        return BUCKET_RENEWING_FREE
    if provider in FINITE_OR_CAPPED_FREE_PROVIDERS:
        return BUCKET_SECONDARY_FREE if is_free_provider_model(provider, model_id) else BUCKET_PAID
    if provider in FREE_TIER_PROVIDERS:
        return BUCKET_SECONDARY_FREE
    return BUCKET_PAID


def is_runtime_unreliable(ok: int, err: int) -> tuple[bool, float]:
    """Return the degraded flag and observed error rate for runtime outcomes."""
    total = ok + err
    if total < RELIABILITY_MIN_SAMPLES:
        return False, 0.0
    rate = err / total
    return rate >= RELIABILITY_DEGRADED_ERR_RATE, round(rate, 3)
