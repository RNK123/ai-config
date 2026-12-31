"""Declarative policy & unified provider registry for free-router."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

RENEWING_FREE_PROVIDERS: frozenset[str] = frozenset(
    {"inferaft", "infron", "opencode", "openrouter", "groq", "routeway", "requesty"}
)
FINITE_OR_CAPPED_FREE_PROVIDERS: frozenset[str] = frozenset(
    {"apinex", "tokenlab", "cheapllm"}
)
LOCAL_FREE_PROVIDERS: frozenset[str] = frozenset({"ollama", "lmstudio"})
FREE_TIER_PROVIDERS: frozenset[str] = frozenset(
    {
        "gemini",
        "nvidia",
        "mistral",
        "modelscope",
        "amd-radeon",
        "llm7",
        "cloudflare",
        "cohere",
    }
)
ZERO_PRICE_FREE_PROVIDERS: frozenset[str] = frozenset({"requesty"})
ZERO_PRICE_FREE_HOSTS: dict[str, tuple[str, ...]] = {
    "requesty": ("requesty.ai",),
}
CREDIT_POOL_PROVIDERS: frozenset[str] = frozenset({"vercel", "tokenlab", "amd-radeon"})
CREDIT_POOL_HOSTS: dict[str, tuple[str, ...]] = {
    "vercel": ("ai-gateway.vercel.sh",),
    "tokenlab": ("tokenlab.amd.com",),
    "amd-radeon": ("radeon.amd.com", "tokenfactory.amd.com"),
}
DEFAULT_CREDIT_POOL_TURN_INPUT_TOKENS = 8000
DEFAULT_CREDIT_POOL_TURN_OUTPUT_TOKENS = 1500
DEFAULT_CREDIT_POOL_FLOOR_USD = 0.15
DEFAULT_CREDIT_POOL_MAX_CONSERVE_TURN_USD = 0.002
DEFAULT_CREDIT_POOL_MAX_NORMAL_TURN_USD = 0.015
DEFAULT_CREDIT_POOL_MAX_BURN_TURN_USD = 0.045
MODEL_ONLY_403_PATTERNS: tuple[str, ...] = (
    "no_providers",
    "requires an active pro",
    "requires an enterprise",
    "not available on your plan",
    "model is not available",
    "does not have access to model",
    "free tier users do not have access",
    "do not have access to this model",
    "access denied to model",
    "model access denied",
)
ACCOUNT_WIDE_403_PATTERNS: tuple[str, ...] = (
    "credit card",
    "valid card",
    "add a card",
    "payment method",
    "verify your account",
    "activate your account",
    "account suspended",
    "billing",
    "card/activation",
)
ZERO_PRICE_DEFAULT_FREE_MODELS: dict[str, frozenset[str]] = {
    "requesty": frozenset(
        {
            "nvidia/nemotron-3.5-lightning-30b-a3b",
            "nvidia/nemotron-3-ultra-550b-a55b",
            "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning",
            "google/gemma-4-31b-it",
        }
    ),
    "vercel": frozenset(
        {
            "nvidia/nemotron-3.5-lightning-free",
            "recursive/flint-v1.1",
            "reflection/beam-contributor",
            "scaledown/toolcall",
            "stealth/glyph-cluster",
        }
    ),
}
ALL_FREE_PROVIDERS: set[str] = {"apinex", "groq", "tokenlab", "cheapllm"}
FREE_TAG_PROVIDERS: set[str] = {"infron", "openrouter", "routeway"}
CAPPED_RPM_PROVIDERS: frozenset[str] = frozenset({"apinex", "routeway", "cheapllm"})

# Lower values are cheaper and preferred first.
BUCKET_RENEWING_FREE = 0
BUCKET_SECONDARY_FREE = 1
BUCKET_GO_ECO = 2
BUCKET_GO_PRO = 3
BUCKET_PAID = 4

# Unified declarative provider registry (single source of truth for quotas,
# reset windows, free-model filtering, qualification, live benchmarks, and UI).
PROVIDER_POLICIES: dict[str, dict[str, Any]] = {
    "groq": {
        "display_name": "Groq",
        "free_mode": "all",
        "rpm": 9,
        "primary_rpd": 90,
        "max_tpm": 7500,
        "reset_policy": "utc_midnight",
        "auto_qualify": True,
        "auto_bench": True,
        "auto_sync": True,
        "budget_note": "Groq free tier: 10 RPM / 100 RPD / 8K TPM published (9 RPM / 90 RPD / 7.5K TPM safe cap).",
    },
    "openrouter": {
        "display_name": "OpenRouter (:free)",
        "free_mode": "tag",
        "rpm": 15,
        "primary_rpd": 700,
        "reset_policy": "utc_midnight",
        "auto_qualify": True,
        "auto_bench": True,
        "auto_sync": True,
        "budget_note": "OpenRouter :free pool: 1000 RPD / 20 RPM shared (700 RPD / 15 RPM primary cap).",
    },
    "openrouter_paid": {
        "display_name": "OpenRouter (Fallback)",
        "free_mode": "paid",
        "rpm": 6,
        "hard_rpd": 25,
        "reset_policy": "utc_midnight",
        "auto_qualify": False,
        "auto_bench": False,
        "auto_sync": False,
        "budget_note": "OpenRouter paid safety net: allowlisted ultra-cheap models only, hard cap 25 RPD / $5 key cap.",
    },
    "infron": {
        "display_name": "Infron AI",
        "free_mode": "tag",
        "rpm": 15,
        "primary_rpd": 700,
        "reset_policy": "utc_midnight",
        "auto_qualify": True,
        "auto_bench": True,
        "auto_sync": True,
        "budget_note": "Infron AI :free models only ($0 guaranteed), 1000 RPD shared (700 RPD primary cap).",
    },
    "inferaft": {
        "display_name": "Inferaft",
        "free_mode": "allowlist",
        "rpm": 15,
        "concurrency": 2,
        "reset_policy": "rolling_5h",
        "auto_qualify": True,
        "auto_bench": True,
        "auto_sync": True,
        "budget_note": "Inferaft free allowlist (deepseek-v4.1-flash): 5M tokens/day UTC, 2M tokens/5h rolling.",
    },
    "tokenlab": {
        "display_name": "AMD TokenLab",
        "free_mode": "credit_pool",
        "cost_tier": "credit_pool",
        "credit_pool_usd": 5.0,
        "credit_reset_policy": "header",
        "credits_endpoint": "",
        "budget_hard_floor_usd": 0.15,
        "max_conserve_turn_usd": 0.002,
        "max_normal_turn_usd": 0.015,
        "max_burn_turn_usd": 0.045,
        "require_priced_catalog": False,
        "rpm": 10,
        "concurrency": 2,
        "reset_policy": "per_minute",
        "auto_qualify": True,
        "auto_bench": True,
        "auto_sync": True,
        "budget_note": "AMD TokenLab: $5/mo renewing credit pool tracked via response budget headers (10 RPM, max 2 concurrent).",
    },
    "apinex": {
        "display_name": "APInex",
        "free_mode": "prefix_free",
        "rpm": 4,
        "concurrency": 1,
        "reset_policy": "per_minute",
        "auto_qualify": True,
        "auto_bench": True,
        "auto_sync": True,
        "budget_note": "APInex free/ models (4 RPM, max 1 concurrent).",
    },
    "agentrouter": {
        "display_name": "AgentRouter",
        "free_mode": "all",
        "cost_tier": "free",
        "credit_pool_usd": 175.0,
        "credit_reset_policy": "header",
        "credits_endpoint": "",
        "budget_hard_floor_usd": 0.0,
        "max_conserve_turn_usd": 1000.0,
        "max_normal_turn_usd": 1000.0,
        "max_burn_turn_usd": 1000.0,
        "require_priced_catalog": False,
        "rpm": 100000,
        "concurrency": 1000,
        "reset_policy": "per_minute",
        "auto_qualify": False,
        "auto_bench": False,
        "auto_sync": False,
        "budget_note": "AgentRouter: $175 prepaid credits; local limits removed (no real rate limit observed at 15 concurrent requests).",
    },
    "routeway": {
        "display_name": "Routeway",
        "free_mode": "tag",
        "rpm": 4,
        "primary_rpd": 180,
        "reset_policy": "utc_midnight",
        "auto_qualify": True,
        "auto_bench": True,
        "auto_sync": True,
        "budget_note": "Routeway :free pool (4 RPM, 180 primary RPD, resets UTC midnight).",
    },
    "cheapllm": {
        "display_name": "CheapLLM",
        "free_mode": "all",
        "rpm": 10,
        "reset_policy": "per_minute",
        "auto_qualify": True,
        "auto_bench": True,
        "auto_sync": True,
        "budget_note": "CheapLLM free pool (10 RPM).",
    },
    "opencode": {
        "display_name": "OpenCode Zen",
        "free_mode": "suffix_free",
        "rpm": 15,
        "reset_policy": "per_minute",
        "auto_qualify": True,
        "auto_bench": True,
        "auto_sync": True,
        "budget_note": "OpenCode Zen curated *-free models.",
    },
    "opencode-go": {
        "display_name": "OpenCode Go",
        "free_mode": "paid",
        "rpm": 25,
        "primary_rpd": 250,
        "reset_policy": "rolling_5h",
        "auto_qualify": True,
        "auto_bench": False,
        "auto_sync": True,
        "budget_note": "OpenCode Go subscription + off-quota free contributor models.",
    },
    "nvidia": {
        "display_name": "NVIDIA NIM",
        "free_mode": "all",
        "rpm": 30,
        "concurrency": 3,
        "reset_policy": "per_minute",
        "auto_qualify": True,
        "auto_bench": True,
        "auto_sync": True,
        "budget_note": "NVIDIA NIM evaluation tier: 40 RPM published (30 RPM / 3 concurrent safe cap), no published daily cap.",
    },
    "gemini": {
        "display_name": "Google AI Studio",
        "free_mode": "gemini_free",
        "rpm": 12,
        "primary_rpd": 1200,
        "hard_rpd": 1450,
        "concurrency": 2,
        "reset_policy": "pacific_midnight",
        "auto_qualify": True,
        "auto_bench": True,
        "auto_sync": True,
        "budget_note": "Google AI Studio free tier: 15 RPM / 1500 RPD (12 RPM / 1200 primary / 1450 hard cap), resets midnight Pacific.",
    },
    "requesty": {
        "display_name": "Requesty",
        "free_mode": "zero_price",
        "rpm": 15,
        "primary_rpd": 180,
        "hard_rpd": 195,
        "concurrency": 2,
        "reset_policy": "utc_midnight",
        "auto_qualify": True,
        "auto_bench": True,
        "auto_sync": True,
        "zero_cost_only": True,
        "budget_note": "Requesty free $0 models only: 20 RPM / 200 RPD shared (15 RPM / 180 primary / 195 hard cap), resets UTC midnight.",
    },
    "mistral": {
        "display_name": "Mistral AI",
        "free_mode": "all",
        "rpm": 10,
        "primary_rpd": 400,
        "concurrency": 1,
        "reset_policy": "utc_midnight",
        "auto_qualify": True,
        "auto_bench": True,
        "auto_sync": True,
        "budget_note": "Mistral AI free Experiment tier: per-org RPM/TPM headers auto-enforced (10 RPM / 1 concurrent default).",
    },
    "vercel": {
        "display_name": "Vercel AI Gateway",
        "free_mode": "credit_pool",
        "cost_tier": "credit_pool",
        "credit_pool_usd": 5.0,
        "credit_reset_policy": "rolling_30d",
        "credits_endpoint": "/credits",
        "budget_hard_floor_usd": 0.15,
        "max_conserve_turn_usd": 0.002,
        "max_normal_turn_usd": 0.015,
        "max_burn_turn_usd": 0.045,
        "require_priced_catalog": True,
        "rpm": 15,
        "primary_rpd": 150,
        "concurrency": 2,
        "reset_policy": "rolling_30d",
        "auto_qualify": True,
        "auto_bench": True,
        "auto_sync": True,
        "zero_cost_only": False,
        "budget_note": "Vercel AI Gateway: $5/mo rolling 30d free credits (paced like Go; $0 + value/dollar models auto-selected).",
    },
    "ollama-cloud": {
        "display_name": "Ollama Cloud",
        "free_mode": "paid",
        "rpm": 10,
        "reset_policy": "monthly",
        "auto_qualify": False,
        "auto_bench": False,
        "auto_sync": False,
        "budget_note": "Ollama Cloud: Pay-As-You-Go ($0/mo base, billed per token, no free credits) or Pro $20/mo.",
    },
    "modelscope": {
        "display_name": "ModelScope",
        "free_mode": "all",
        "rpm": 20,
        "primary_rpd": 1600,
        "hard_rpd": 1950,
        "concurrency": 2,
        "reset_policy": "utc_midnight",
        "auto_qualify": True,
        "auto_bench": True,
        "auto_sync": True,
        "budget_note": "ModelScope free tier: 2000 RPD (200/model/day), requires Alibaba Cloud account + KYC.",
    },
    "amd-radeon": {
        "display_name": "AMD Radeon Cloud",
        "free_mode": "credit_pool",
        "cost_tier": "credit_pool",
        "credit_pool_usd": 10.0,
        "credit_reset_policy": "daily",
        "credits_endpoint": "",
        "budget_hard_floor_usd": 0.25,
        "max_conserve_turn_usd": 0.004,
        "max_normal_turn_usd": 0.03,
        "max_burn_turn_usd": 0.10,
        "require_priced_catalog": False,
        "rpm": 15,
        "concurrency": 2,
        "reset_policy": "utc_midnight",
        "auto_qualify": True,
        "auto_bench": True,
        "auto_sync": True,
        "budget_note": "AMD Radeon Cloud Token Factory: ~$10/day renewing pool (no card, GitHub/Google login on CN portal).",
    },
    "llm7": {
        "display_name": "LLM7.io",
        "free_mode": "all",
        "rpm": 8,
        "concurrency": 2,
        "reset_policy": "per_minute",
        "auto_qualify": True,
        "auto_bench": True,
        "auto_sync": True,
        "budget_note": "LLM7.io free gateway: 10 RPM anonymous / 30 RPM with free token (lightweight open-weights models).",
    },
    "cloudflare": {
        "display_name": "Cloudflare Workers AI",
        "free_mode": "all",
        "rpm": 10,
        "primary_rpd": 150,
        "reset_policy": "utc_midnight",
        "auto_qualify": True,
        "auto_bench": True,
        "auto_sync": True,
        "budget_note": "Cloudflare Workers AI: 10,000 neurons/day free forever (Workers Free, no card).",
    },
    "cohere": {
        "display_name": "Cohere",
        "free_mode": "all",
        "rpm": 15,
        "primary_rpd": 30,
        "hard_rpd": 35,
        "reset_policy": "monthly",
        "auto_qualify": True,
        "auto_bench": True,
        "auto_sync": True,
        "budget_note": "Cohere trial key (no card): 20 RPM / 1000 requests/month, non-commercial evaluation only.",
    },
    "sambanova": {
        "display_name": "SambaNova",
        "free_mode": "paid",
        "rpm": 10,
        "reset_policy": "utc_midnight",
        "auto_qualify": False,
        "auto_bench": False,
        "auto_sync": False,
        "budget_note": "SambaNova Cloud: Developer Tier Pay-As-You-Go (payment method required; $5 starter credits).",
    },
    "ovhcloud": {
        "display_name": "OVHcloud AI",
        "free_mode": "paid",
        "rpm": 15,
        "reset_policy": "per_minute",
        "auto_qualify": False,
        "auto_bench": False,
        "auto_sync": False,
        "budget_note": "OVHcloud AI Endpoints: Pay-As-You-Go with API key (anonymous 2 RPM free only on tiny Olala models).",
    },
    "cerebras": {
        "display_name": "Cerebras",
        "free_mode": "paid",
        "rpm": 15,
        "reset_policy": "utc_midnight",
        "auto_qualify": False,
        "auto_bench": False,
        "auto_sync": False,
        "budget_note": "Cerebras Cloud: $5 30-day promo (card required), then Pay-As-You-Go ($10 min deposit).",
    },
    "huggingface": {
        "display_name": "Hugging Face",
        "free_mode": "paid",
        "rpm": 10,
        "reset_policy": "monthly",
        "auto_qualify": False,
        "auto_bench": False,
        "auto_sync": False,
        "budget_note": "Hugging Face Inference Providers: $0 free credits (prepaid credits or PRO $9/mo required).",
    },
    "ollama": {
        "display_name": "Ollama (Local)",
        "free_mode": "local",
        "rpm": 60,
        "reset_policy": "per_minute",
        "auto_qualify": True,
        "auto_bench": True,
        "auto_sync": True,
        "budget_note": "Local Ollama server ($0, unlimited).",
    },
    "lmstudio": {
        "display_name": "LM Studio (Local)",
        "free_mode": "local",
        "rpm": 60,
        "reset_policy": "per_minute",
        "auto_qualify": True,
        "auto_bench": True,
        "auto_sync": True,
        "budget_note": "Local LM Studio server ($0, unlimited).",
    },
}

DEFAULT_PROVIDER_RPM_CAPS: dict[str, int] = {
    "anthropic": 15, "agentrouter": 100000, "apinex": 4, "cerebras": 15, "cheapllm": 10,
    "cloudflare": 10, "cohere": 15, "deepseek": 20, "fireworks": 15,
    "gemini": 12, "groq": 9, "huggingface": 10,
    "inferaft": 15, "infron": 15, "llm7": 8, "lmstudio": 60,
    "mistral": 10, "modelscope": 20, "moonshot": 15, "nvidia": 30,
    "ollama": 60, "ollama-cloud": 10, "openai": 20, "opencode": 15,
    "opencode-go": 25, "openrouter": 15, "openrouter_paid": 6,
    "ovhcloud": 15, "perplexity": 10, "requesty": 15, "routeway": 4,
    "sambanova": 10, "together": 15, "tokenlab": 10, "vercel": 10,
    "amd-radeon": 15, "xai": 15, "zai": 15,
}
DEFAULT_PROVIDER_PRIMARY_RPD_CAPS: dict[str, int] = {
    "cloudflare": 150,
    "cohere": 30,
    "gemini": 1200,
    "groq": 90,
    "infron": 700,
    "mistral": 400,
    "modelscope": 1600,
    "opencode-go": 250,
    "openrouter": 700,
    "requesty": 180,
    "routeway": 180,
    "vercel": 100,
}
DEFAULT_PROVIDER_HARD_RPD_CAPS: dict[str, int] = {
    "cohere": 35,
    "gemini": 1450,
    "modelscope": 1950,
    "openrouter_paid": 25,
    "requesty": 195,
}
DEFAULT_PROVIDER_TOKEN_WINDOWS: dict[str, dict[str, int]] = {
    "inferaft": {
        "rolling_5h_tokens": 2_000_000,
        "daily_tokens": 5_000_000,
    },
}
DEFAULT_PROVIDER_CONCURRENCY_CAPS: dict[str, int] = {
    "amd-radeon": 2,
    "agentrouter": 1000,
    "apinex": 1,
    "gemini": 2,
    "inferaft": 2,
    "llm7": 2,
    "mistral": 1,
    "modelscope": 2,
    "nvidia": 3,
    "requesty": 2,
    "tokenlab": 2,
    "vercel": 2,
}
CONCURRENCY_429_PATTERNS: tuple[str, ...] = (
    "at a time",
    "at most",
    "concurrent",
    "concurrency_limit",
    "in-flight",
    "too many concurrent",
)
TRANSIENT_CAPACITY_429_PATTERNS = ("free_daily_busy", "at capacity right now", "free requests are at capacity", "temporarily at capacity", "servers are at capacity", "server is at capacity", "retry in a few seconds", "try again in a few seconds")
DAILY_QUOTA_429_PATTERNS = ("daily limit", "daily quota", "daily token", "daily rpd", "daily cap", "daily usage", "daily budget", "requests per day", "per day", "free-models-per-day", "tokens a day", "tokens per day", "rpd limit", "5m tokens", "free usage limit reached", "daily token limit reached")
ROLLING_5H_429_PATTERNS = ("5-hour", "5 hour", "5h window", "5h token", "5h limit", "5h cap", "5h quota", "5h usage", "per 5 hours", "2m tokens")
_DAILY_QUOTA_WORD_RE = re.compile(r"\b(?:rpd|tpd)\b", re.IGNORECASE)

GEMINI_NON_CHAT_RE = re.compile(
    r"(?:^models/)?(?:aqa$|lyria|genie|nano-banana|gemini-2\.5-|gemini-2\.0-|"
    r".*(?:tts|image|embed|live|transcribe|robotics|computer-use|deep-research|"
    r"antigravity|decision|pro-preview|pro-latest|customtools))",
    re.IGNORECASE,
)

NON_CHAT_MODEL_RE = re.compile(
    r"(?:embed|rerank|nvclip|gliner|video-detector|nemoguard|safety-guard|"
    r"prompt-guard|calibration|translate|decision|ocr|voxtral|whisper|"
    r"moderation|safeguard|orpheus|playai|deplot|neva|vila|kosmos|fuyu|"
    r"cosmos-reason|starcoder2|^clef(?:$|:))",
    re.IGNORECASE,
)


def is_concurrency_429(err_text: str) -> bool:
    """Return whether an HTTP 429 error text indicates a transient concurrency cap."""
    low = (err_text or "").lower()
    return any(pat in low for pat in CONCURRENCY_429_PATTERNS)


def is_transient_capacity_429(err_text: str) -> bool:
    low = (err_text or "").lower()
    return any(pat in low for pat in TRANSIENT_CAPACITY_429_PATTERNS)


def is_daily_quota_429(err_text: str) -> bool:
    low = (err_text or "").lower()
    if not low or is_concurrency_429(low) or is_transient_capacity_429(low):
        return False
    return any(pat in low for pat in DAILY_QUOTA_429_PATTERNS) or bool(_DAILY_QUOTA_WORD_RE.search(low))


def is_rolling_5h_429(err_text: str) -> bool:
    low = (err_text or "").lower()
    if not low or is_concurrency_429(low) or is_transient_capacity_429(low):
        return False
    return any(pat in low for pat in ROLLING_5H_429_PATTERNS)


def is_local_url(url: str) -> bool:
    """Return True if *url* targets localhost / loopback."""
    if not url:
        return False
    try:
        host = (urlparse(url).hostname or "").lower()
    except Exception:
        return False
    return host in ("localhost", "127.0.0.1", "::1", "0.0.0.0") or host.endswith(".local")


def _extract_custom_policy(oc_provider: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(oc_provider, dict):
        return {}
    opts = oc_provider.get("options") if isinstance(oc_provider.get("options"), dict) else {}
    top_raw = oc_provider.get("freeRouter") if isinstance(oc_provider.get("freeRouter"), dict) else {}
    opt_raw = opts.get("freeRouter") if isinstance(opts.get("freeRouter"), dict) else {}
    out = {**top_raw, **opt_raw}
    if (oc_provider.get("free") is True or opts.get("free") is True) and "cost_tier" not in out:
        out["cost_tier"] = "free"
    for field in (
        "rpm",
        "primary_rpd",
        "hard_rpd",
        "concurrency",
        "max_tpm",
        "reset_policy",
        "free_mode",
        "credit_pool_usd",
        "credit_reset_policy",
        "credits_endpoint",
        "budget_hard_floor_usd",
        "max_conserve_turn_usd",
        "max_normal_turn_usd",
        "max_burn_turn_usd",
        "require_priced_catalog",
    ):
        if field not in out and field in opts and opts[field] is not None:
            out[field] = opts[field]
    return out


def get_provider_policy(
    provider: str,
    oc_provider: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return merged declarative policy for *provider* (built-in + opencode.json overrides)."""
    prov = (provider or "").strip().lower()
    merged = dict(PROVIDER_POLICIES.get(prov) or {})
    custom = _extract_custom_policy(oc_provider)
    if custom:
        merged.update(custom)
    if isinstance(oc_provider, dict):
        opts = oc_provider.get("options") if isinstance(oc_provider.get("options"), dict) else {}
        base_url = str(opts.get("baseURL") or opts.get("baseUrl") or "")
        if is_local_url(base_url):
            merged.setdefault("free_mode", "local")
            merged.setdefault("rpm", 60)
            merged.setdefault("auto_qualify", True)
            merged.setdefault("auto_bench", True)
            merged.setdefault("auto_sync", True)
        if custom.get("cost_tier") in ("free", "free_renewing", "free_tier", "free_tag", "zero_price", "credit_pool", "local"):
            merged.setdefault("auto_qualify", True)
            merged.setdefault("auto_bench", True)
            merged.setdefault("auto_sync", True)
            if custom.get("cost_tier") == "free_tag":
                merged.setdefault("free_mode", "tag")
            elif custom.get("cost_tier") == "zero_price":
                merged.setdefault("free_mode", "zero_price")
            elif custom.get("cost_tier") == "credit_pool":
                merged.setdefault("free_mode", "credit_pool")
            elif custom.get("cost_tier") == "local":
                merged.setdefault("free_mode", "local")
            else:
                merged.setdefault("free_mode", "all")
        if str(merged.get("free_mode") or "").strip().lower() == "credit_pool":
            merged.setdefault("cost_tier", "credit_pool")
            merged.setdefault("auto_qualify", True)
            merged.setdefault("auto_bench", True)
            merged.setdefault("auto_sync", True)
            merged.setdefault("credit_pool_usd", 5.0)
            merged.setdefault("credit_reset_policy", "monthly")
            merged.setdefault("budget_hard_floor_usd", DEFAULT_CREDIT_POOL_FLOOR_USD)
            merged.setdefault("max_conserve_turn_usd", DEFAULT_CREDIT_POOL_MAX_CONSERVE_TURN_USD)
            merged.setdefault("max_normal_turn_usd", DEFAULT_CREDIT_POOL_MAX_NORMAL_TURN_USD)
            merged.setdefault("max_burn_turn_usd", DEFAULT_CREDIT_POOL_MAX_BURN_TURN_USD)
            merged.setdefault("require_priced_catalog", False)
    return merged


def get_provider_reset_policy(
    provider: str,
    oc_provider: dict[str, Any] | None = None,
) -> str:
    """Return the quota reset schedule ('utc_midnight', 'pacific_midnight', 'monthly', ...)."""
    return str(get_provider_policy(provider, oc_provider).get("reset_policy") or "").strip().lower()


def is_custom_free_provider(
    provider: str,
    oc_provider: dict[str, Any] | None = None,
) -> bool:
    """Return True if *oc_provider* explicitly opts into free-tier handling or is local."""
    if not isinstance(oc_provider, dict):
        return False
    opts = oc_provider.get("options") if isinstance(oc_provider.get("options"), dict) else {}
    base_url = str(opts.get("baseURL") or opts.get("baseUrl") or "")
    if is_local_url(base_url):
        return True
    custom = _extract_custom_policy(oc_provider)
    tier = str(custom.get("cost_tier") or "").strip().lower()
    if tier in ("free", "free_renewing", "free_tier", "free_tag", "zero_price", "credit_pool", "local"):
        return True
    if custom.get("free_mode") in ("all", "tag", "zero_price", "credit_pool", "local"):
        return True
    return False


def is_model_only_403_reason(text: str) -> bool:
    """Return True when an HTTP 403 reason/body indicates model-only access denial, not account block."""
    low = (text or "").strip().lower()
    if not low:
        return False
    return any(tok in low for tok in MODEL_ONLY_403_PATTERNS)


def is_account_wide_403_reason(text: str) -> bool:
    """Return True when an HTTP 403 reason/body explicitly indicates account/card/billing activation block."""
    low = (text or "").strip().lower()
    if not low:
        return False
    return any(tok in low for tok in ACCOUNT_WIDE_403_PATTERNS)


def normalize_provider_id(provider: str) -> str:
    """Normalize host/domain provider aliases (e.g. 'infron.ai' / '*.infron.ai' -> 'infron')."""
    prov = (provider or "").strip().lower()
    if prov == "infron.ai" or prov.endswith(".infron.ai"):
        return "infron"
    return prov


def is_credit_pool_provider(
    provider: str,
    oc_provider: dict[str, Any] | None = None,
) -> bool:
    """Return True if *provider* uses renewing credit_pool budget pacing."""
    prov = normalize_provider_id(provider)
    if not prov or prov in ("infron", "infron_paid", "openrouter", "openrouter_paid", "requesty"):
        return False
    pol = get_provider_policy(prov, oc_provider)
    return str(pol.get("free_mode") or "").strip().lower() == "credit_pool" or prov in CREDIT_POOL_PROVIDERS


def resolve_credit_pool_provider(
    prov_or_base: str,
    oc_providers: dict[str, Any] | None = None,
) -> str | None:
    """Resolve a provider name or base URL to a credit_pool provider ID, or None."""
    target = normalize_provider_id(prov_or_base)
    if not target:
        return None
    oc_map = oc_providers if isinstance(oc_providers, dict) else {}
    if target in ("infron", "infron_paid", "openrouter", "openrouter_paid", "requesty"):
        return None
    if is_credit_pool_provider(target, oc_map.get(target)):
        return target
    for cp, hosts in CREDIT_POOL_HOSTS.items():
        if any(h in target for h in hosts):
            return cp
    for pname, pdata in oc_map.items():
        if not isinstance(pdata, dict):
            continue
        pnorm = normalize_provider_id(str(pname))
        if pnorm in ("infron", "infron_paid", "openrouter", "openrouter_paid", "requesty"):
            continue
        opts = pdata.get("options") if isinstance(pdata.get("options"), dict) else {}
        base = str(opts.get("baseURL") or opts.get("baseUrl") or "").strip().lower().rstrip("/")
        if base and (target == base or base in target or target in base) and is_credit_pool_provider(pnorm, pdata):
            return pnorm
    return None


def get_credit_pool_config(
    provider: str,
    oc_provider: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return normalized credit-pool budget parameters for *provider*."""
    pol = get_provider_policy(provider, oc_provider)
    pool_usd = float(pol.get("credit_pool_usd") or 5.0)
    floor_usd = float(pol.get("budget_hard_floor_usd") or DEFAULT_CREDIT_POOL_FLOOR_USD)
    max_conserve = float(pol.get("max_conserve_turn_usd") or DEFAULT_CREDIT_POOL_MAX_CONSERVE_TURN_USD)
    max_normal = float(pol.get("max_normal_turn_usd") or DEFAULT_CREDIT_POOL_MAX_NORMAL_TURN_USD)
    max_burn = float(pol.get("max_burn_turn_usd") or DEFAULT_CREDIT_POOL_MAX_BURN_TURN_USD)
    return {
        "credit_pool_usd": max(0.01, pool_usd),
        "credit_reset_policy": str(pol.get("credit_reset_policy") or pol.get("reset_policy") or "monthly").strip().lower(),
        "credits_endpoint": str(pol.get("credits_endpoint") or "").strip(),
        "budget_hard_floor_usd": max(0.0, floor_usd),
        "max_conserve_turn_usd": max(0.0, max_conserve),
        "max_normal_turn_usd": max(max_conserve, max_normal),
        "max_burn_turn_usd": max(max_normal, max_burn),
        "require_priced_catalog": bool(pol.get("require_priced_catalog", False)),
    }


def _scale_price_to_per_mtok(val: float) -> float:
    if val <= 0.0:
        return 0.0
    return val * 1_000_000.0 if val < 0.005 else val


def extract_raw_pricing_per_mtok(raw: dict[str, Any] | None) -> tuple[float, float] | None:
    """Extract (input_usd_per_1M, output_usd_per_1M) from a live /models JSON entry."""
    if not isinstance(raw, dict):
        return None
    ip_raw: Any = None
    op_raw: Any = None
    if "input_price" in raw or "output_price" in raw:
        ip_raw = raw.get("input_price")
        op_raw = raw.get("output_price")
    pricing = raw.get("pricing")
    if isinstance(pricing, list) and pricing:
        p0 = pricing[0] if isinstance(pricing[0], dict) else {}
        if ip_raw is None:
            ip_raw = p0.get("input_price", p0.get("prompt", p0.get("input")))
        if op_raw is None:
            op_raw = p0.get("output_price", p0.get("completion", p0.get("output")))
    elif isinstance(pricing, dict):
        if ip_raw is None and "prompt" in pricing:
            ip_raw = pricing.get("prompt")
        if op_raw is None and "completion" in pricing:
            op_raw = pricing.get("completion")
        if ip_raw is None and "input" in pricing:
            ip_raw = pricing.get("input")
        if op_raw is None and "output" in pricing:
            op_raw = pricing.get("output")
    cost = raw.get("cost")
    if ip_raw is None and op_raw is None and isinstance(cost, dict) and ("input" in cost or "output" in cost):
        ip_raw = cost.get("input")
        op_raw = cost.get("output")
    if ip_raw is None and op_raw is None:
        return None
    try:
        pin_f = float(ip_raw if ip_raw is not None else 0.0)
        pout_f = float(op_raw if op_raw is not None else 0.0)
    except (TypeError, ValueError):
        return None
    if pin_f < 0.0 or pout_f < 0.0:
        return None
    return round(_scale_price_to_per_mtok(pin_f), 6), round(_scale_price_to_per_mtok(pout_f), 6)


def extract_model_cost_per_mtok(model_meta: dict[str, Any] | None) -> tuple[float, float] | None:
    """Extract (input_usd_per_1M, output_usd_per_1M) from an opencode.json model entry."""
    if not isinstance(model_meta, dict):
        return None
    cost = model_meta.get("cost")
    if not isinstance(cost, dict) or ("input" not in cost and "output" not in cost):
        return None
    try:
        pin = float(cost.get("input", 0.0) or 0.0)
        pout = float(cost.get("output", 0.0) or 0.0)
    except (TypeError, ValueError):
        return None
    if pin < 0.0 or pout < 0.0:
        return None
    return round(pin, 6), round(pout, 6)


def estimate_turn_cost_usd(
    pin_per_mtok: float,
    pout_per_mtok: float,
    *,
    input_tokens: int = DEFAULT_CREDIT_POOL_TURN_INPUT_TOKENS,
    output_tokens: int = DEFAULT_CREDIT_POOL_TURN_OUTPUT_TOKENS,
) -> float:
    """Estimate USD cost for a reference turn (default 8K input + 1.5K output tokens)."""
    pin = max(0.0, float(pin_per_mtok))
    pout = max(0.0, float(pout_per_mtok))
    return round((input_tokens / 1_000_000.0) * pin + (output_tokens / 1_000_000.0) * pout, 6)


def classify_credit_pool_tier(turn_cost_usd: float | None, pool_cfg: dict[str, Any]) -> str:
    """Classify a model's turn cost into 'zero', 'ultra_cheap', 'normal', 'burn', 'too_expensive', or 'unknown'."""
    if turn_cost_usd is None:
        return "unknown"
    tc = float(turn_cost_usd)
    if tc <= 0.0:
        return "zero"
    if tc <= float(pool_cfg.get("max_conserve_turn_usd", DEFAULT_CREDIT_POOL_MAX_CONSERVE_TURN_USD)):
        return "ultra_cheap"
    if tc <= float(pool_cfg.get("max_normal_turn_usd", DEFAULT_CREDIT_POOL_MAX_NORMAL_TURN_USD)):
        return "normal"
    if tc <= float(pool_cfg.get("max_burn_turn_usd", DEFAULT_CREDIT_POOL_MAX_BURN_TURN_USD)):
        return "burn"
    return "too_expensive"


def is_model_marked_free(mdata: dict[str, Any] | None) -> bool:
    """Return True if an opencode.json model entry is explicitly marked free / $0."""
    if not isinstance(mdata, dict):
        return False
    if mdata.get("free") is True:
        return True
    cost = mdata.get("cost")
    if isinstance(cost, dict) and ("input" in cost or "output" in cost):
        try:
            return float(cost.get("input", 0) or 0) == 0.0 and float(cost.get("output", 0) or 0) == 0.0
        except (TypeError, ValueError):
            return False
    return False


def is_raw_entry_zero_price(raw: dict[str, Any] | None) -> bool:
    """Return True if a live /models JSON entry explicitly declares $0 input & output pricing."""
    if not isinstance(raw, dict):
        return False
    # Requesty shape: top-level input_price / output_price
    if "input_price" in raw and "output_price" in raw:
        ip, op = raw.get("input_price"), raw.get("output_price")
        if ip is not None and op is not None:
            try:
                return float(ip) == 0.0 and float(op) == 0.0
            except (TypeError, ValueError):
                pass
    pricing = raw.get("pricing")
    if isinstance(pricing, dict):
        if "prompt" in pricing or "completion" in pricing:
            try:
                return (
                    float(pricing.get("prompt", 0) or 0) == 0.0
                    and float(pricing.get("completion", 0) or 0) == 0.0
                )
            except (TypeError, ValueError):
                pass
        if "input" in pricing or "output" in pricing:
            try:
                return (
                    float(pricing.get("input", 0) or 0) == 0.0
                    and float(pricing.get("output", 0) or 0) == 0.0
                )
            except (TypeError, ValueError):
                pass
    elif isinstance(pricing, list) and pricing:
        first = pricing[0] if isinstance(pricing[0], dict) else {}
        if "input_price" in first and "output_price" in first:
            try:
                return float(first["input_price"]) == 0.0 and float(first["output_price"]) == 0.0
            except (TypeError, ValueError):
                pass
    return False


def normalize_catalog_model_id(provider: str, model_id: str) -> str:
    """Normalize provider-quirk model IDs (e.g., Google AI Studio 'models/...' prefix)."""
    prov = (provider or "").strip().lower()
    mid = (model_id or "").strip()
    if prov == "gemini" and mid.startswith("models/"):
        return mid[len("models/"):]
    return mid


def is_auto_managed_provider(
    provider: str,
    oc_provider: dict[str, Any] | None = None,
) -> bool:
    """Return True if *provider* participates in automatic sync/qualification/bench."""
    prov = normalize_provider_id(provider)
    if not prov or prov in ("openrouter_paid", "infron_paid"):
        return False
    pol = get_provider_policy(prov, oc_provider)
    if pol.get("auto_sync") or pol.get("auto_qualify") or pol.get("auto_bench"):
        return True
    if prov in (
        RENEWING_FREE_PROVIDERS
        | FINITE_OR_CAPPED_FREE_PROVIDERS
        | LOCAL_FREE_PROVIDERS
        | FREE_TIER_PROVIDERS
        | ZERO_PRICE_FREE_PROVIDERS
        | CREDIT_POOL_PROVIDERS
        | {"opencode", "opencode-go"}
    ):
        return True
    return is_custom_free_provider(prov, oc_provider)


def get_managed_free_providers(
    opencode_data: dict[str, Any] | None,
) -> list[str]:
    """Return ordered list of all configured free/free-tier/zero-price/local providers."""
    providers = (opencode_data or {}).get("provider") if isinstance(opencode_data, dict) else {}
    if not isinstance(providers, dict):
        return []
    priority_order = [
        "infron",
        "inferaft",
        "openrouter",
        "requesty",
        "tokenlab",
        "agentrouter",
        "apinex",
        "groq",
        "routeway",
        "cheapllm",
        "nvidia",
        "gemini",
        "mistral",
        "vercel",
        "modelscope",
        "amd-radeon",
        "llm7",
        "cloudflare",
        "cohere",
        "ollama",
        "lmstudio",
    ]
    rank = {p: i for i, p in enumerate(priority_order)}
    eligible: list[str] = []
    for pname, pdata in providers.items():
        if not isinstance(pdata, dict):
            continue
        prov = str(pname).strip().lower()
        if prov in ("opencode", "opencode-go", "openrouter_paid", "artificial-analysis"):
            continue
        pol = get_provider_policy(prov, pdata)
        if pol.get("free_mode") == "paid" and not is_custom_free_provider(prov, pdata):
            continue
        has_free_models = any(
            isinstance(md, dict)
            and md.get("status") != "deprecated"
            and (mid.lower().endswith(":free") or is_model_marked_free(md))
            for mid, md in (pdata.get("models") or {}).items()
        )
        if (
            prov in RENEWING_FREE_PROVIDERS
            or prov in FINITE_OR_CAPPED_FREE_PROVIDERS
            or prov in LOCAL_FREE_PROVIDERS
            or prov in FREE_TIER_PROVIDERS
            or prov in ZERO_PRICE_FREE_PROVIDERS
            or prov in CREDIT_POOL_PROVIDERS
            or is_credit_pool_provider(prov, pdata)
            or is_custom_free_provider(prov, pdata)
            or has_free_models
        ):
            eligible.append(pname)
    eligible.sort(key=lambda p: (rank.get(p.lower(), 1000), p.lower()))
    return eligible


def is_catalog_entry_free(
    provider: str,
    model_id: str,
    raw: dict[str, Any] | None,
    *,
    oc_provider: dict[str, Any] | None = None,
    include_burn: bool = False,
) -> bool:
    """Return True if a live /models catalog entry is eligible as a free chat LLM."""
    prov = normalize_provider_id(provider)
    mid = normalize_catalog_model_id(prov, model_id)
    mid_low = mid.lower()
    entry = raw if isinstance(raw, dict) else {}
    pol = get_provider_policy(prov, oc_provider)
    free_mode = str(pol.get("free_mode") or "").strip().lower()

    # Common non-chat / deprecated exclusions across catalogs
    if entry.get("deprecation") or entry.get("deprecated_at"):
        return False
    mtype = str(entry.get("type") or "").strip().lower()
    if mtype and mtype not in ("language", "chat", "text", "model"):
        return False
    api_kind = str(entry.get("api") or "").strip().lower()
    if api_kind and api_kind not in ("chat", "completions", "responses"):
        return False
    caps = entry.get("capabilities")
    if isinstance(caps, dict) and caps.get("completion_chat") is False:
        return False

    # User explicit allowlist in opencode.json options.freeRouter.free_models
    custom_allow = pol.get("free_models")
    if isinstance(custom_allow, list) and custom_allow:
        allowed_set = {str(x).strip().lower() for x in custom_allow if str(x).strip()}
        return mid_low in allowed_set

    if prov in FREE_TAG_PROVIDERS or free_mode == "tag":
        if (
            not mid_low.endswith(":free")
            or mid_low in ("openrouter/free", "infron/free", "infron.ai/free", "free", ":free")
            or mid_low.startswith((":free", "~"))
            or mid_low.rsplit("/", 1)[-1] in ("free", ":free")
        ):
            return False
        pricing = entry.get("pricing") or {}
        if isinstance(pricing, dict) and pricing:
            try:
                if float(pricing.get("prompt", 0) or 0) > 0 or float(pricing.get("completion", 0) or 0) > 0:
                    return False
            except (TypeError, ValueError):
                pass
        raw_pr = extract_raw_pricing_per_mtok(entry)
        if raw_pr is not None and (raw_pr[0] > 0.0 or raw_pr[1] > 0.0):
            return False
        return True
    if prov == "apinex" or free_mode == "prefix_free":
        return mid_low.startswith("free/")
    if prov == "opencode" or free_mode == "suffix_free":
        return mid_low.endswith("-free")
    if prov in FREE_ALLOWLIST_PROVIDERS:
        return mid_low in FREE_ALLOWLIST_PROVIDERS[prov]
    if prov in ZERO_PRICE_FREE_PROVIDERS or free_mode == "zero_price":
        if mid_low.endswith(":free"):
            return is_raw_entry_zero_price(entry) if (entry.get("pricing") or "input_price" in entry) else True
        return is_raw_entry_zero_price(entry)
    if is_credit_pool_provider(prov, oc_provider) or free_mode == "credit_pool":
        if NON_CHAT_MODEL_RE.search(mid) or NON_CHAT_MODEL_RE.search(mid.split("/")[-1]):
            return False
        if mid_low.endswith(":free") or is_raw_entry_zero_price(entry):
            return is_raw_entry_zero_price(entry) if (entry.get("pricing") or "input_price" in entry) else True
        pool_cfg = get_credit_pool_config(prov, oc_provider)
        pr = extract_raw_pricing_per_mtok(entry)
        if pr is None:
            return not bool(pool_cfg.get("require_priced_catalog"))
        tc = estimate_turn_cost_usd(pr[0], pr[1])
        cap = float(pool_cfg["max_burn_turn_usd"]) if include_burn else float(pool_cfg["max_normal_turn_usd"])
        return tc <= cap
    if prov == "gemini" or free_mode == "gemini_free":
        if GEMINI_NON_CHAT_RE.search(mid):
            return False
        return bool(re.match(r"^(?:gemini-(?:3|4)|gemma-4|gemini-flash-latest)", mid_low))
    if (
        prov in ALL_FREE_PROVIDERS
        or prov in FREE_TIER_PROVIDERS
        or prov in LOCAL_FREE_PROVIDERS
        or free_mode in ("all", "local")
    ):
        if NON_CHAT_MODEL_RE.search(mid) or NON_CHAT_MODEL_RE.search(mid.split("/")[-1]):
            return False
        return True
    # Unknown provider without explicit free opt-in: only accept explicit :free + $0 pricing.
    if mid_low.endswith(":free") and mid_low != "openrouter/free":
        if entry.get("pricing") or "input_price" in entry:
            return is_raw_entry_zero_price(entry)
        return True
    return False


def get_effective_provider_caps(
    cfg: dict[str, Any] | None = None,
    opencode_data: dict[str, Any] | None = None,
) -> dict[str, dict[str, int]]:
    """Merge built-in, opencode.json, and generic DEEPSEEK_<PROV>_* env quota caps."""
    rpm = dict(DEFAULT_PROVIDER_RPM_CAPS)
    primary_rpd = dict(DEFAULT_PROVIDER_PRIMARY_RPD_CAPS)
    hard_rpd = dict(DEFAULT_PROVIDER_HARD_RPD_CAPS)
    concurrency = dict(DEFAULT_PROVIDER_CONCURRENCY_CAPS)
    max_tpm: dict[str, int] = {"groq": 7500, "cerebras": 25000}

    for prov, pol in PROVIDER_POLICIES.items():
        if isinstance(pol.get("rpm"), int) and pol["rpm"] > 0:
            rpm.setdefault(prov, int(pol["rpm"]))
        if isinstance(pol.get("primary_rpd"), int) and pol["primary_rpd"] > 0:
            primary_rpd.setdefault(prov, int(pol["primary_rpd"]))
        if isinstance(pol.get("hard_rpd"), int) and pol["hard_rpd"] > 0:
            hard_rpd.setdefault(prov, int(pol["hard_rpd"]))
        if isinstance(pol.get("concurrency"), int) and pol["concurrency"] > 0:
            concurrency.setdefault(prov, int(pol["concurrency"]))
        if isinstance(pol.get("max_tpm"), int) and pol["max_tpm"] > 0:
            max_tpm.setdefault(prov, int(pol["max_tpm"]))

    # Per-provider overrides in opencode.json (options.freeRouter or options.*)
    providers = (opencode_data or {}).get("provider") if isinstance(opencode_data, dict) else {}
    if isinstance(providers, dict):
        for pname, pdata in providers.items():
            prov = str(pname).strip().lower()
            pol = get_provider_policy(prov, pdata if isinstance(pdata, dict) else None)
            custom = _extract_custom_policy(pdata if isinstance(pdata, dict) else None)
            for field, target in (
                ("rpm", rpm),
                ("primary_rpd", primary_rpd),
                ("hard_rpd", hard_rpd),
                ("concurrency", concurrency),
                ("max_tpm", max_tpm),
            ):
                val = custom.get(field)
                if val is None and prov not in target:
                    val = pol.get(field)
                if val is not None:
                    try:
                        target[prov] = max(0, int(val))
                    except (TypeError, ValueError):
                        pass

    # Generic env var overrides: DEEPSEEK_<PROV>_RPM / _PRIMARY_RPD / _HARD_RPD / _RPD / _CONCURRENCY / _MAX_TPM
    if isinstance(cfg, dict):
        known_provs = (
            set(rpm) | set(primary_rpd) | set(hard_rpd) | set(concurrency) | set(max_tpm)
            | ({str(p).strip().lower() for p in providers} if isinstance(providers, dict) else set())
        )
        norm_map = {p.upper().replace("-", "_"): p for p in known_provs}
        norm_map["OPENCODE_GO"] = "opencode-go"
        norm_map["OPENROUTER_PAID"] = "openrouter_paid"
        norm_map["OLLAMA_CLOUD"] = "ollama-cloud"
        norm_map["AMD_RADEON"] = "amd-radeon"

        suffix_targets = (
            ("_PRIMARY_RPD", primary_rpd),
            ("_HARD_RPD", hard_rpd),
            ("_CONCURRENCY", concurrency),
            ("_MAX_TPM", max_tpm),
            ("_RPM", rpm),
            ("_RPD", hard_rpd),
        )
        for key, raw_val in cfg.items():
            k = str(key or "").strip().upper()
            if not k.startswith("DEEPSEEK_"):
                continue
            val_s = str(raw_val or "").strip()
            if not val_s.isdigit():
                continue
            rest = k[len("DEEPSEEK_"):]
            for suffix, target in suffix_targets:
                if rest.endswith(suffix):
                    token = rest[: -len(suffix)]
                    if not token:
                        break
                    # Preserve legacy DEEPSEEK_OPENROUTER_PAID_RPD / DEEPSEEK_OPENCODE_GO_RPD
                    prov = norm_map.get(token) or token.lower().replace("_", "-")
                    target[prov] = max(0, int(val_s))
                    break

    return {
        "rpm": rpm,
        "primary_rpd": primary_rpd,
        "hard_rpd": hard_rpd,
        "concurrency": concurrency,
        "max_tpm": max_tpm,
    }


ZERO_COST_FREE_ONLY_PROVIDERS: frozenset[str] = frozenset({"infron"})
ZERO_COST_FREE_ONLY_HOSTS: tuple[str, ...] = ("infron.ai",)
INFRON_ALLOW_PAID: bool = False
INFERAFT_DEFAULT_FREE_MODELS: frozenset[str] = frozenset({"deepseek-v4.1-flash"})
INFERAFT_HOSTS: tuple[str, ...] = ("inferaft.com", "inferaft.ai")
FREE_ALLOWLIST_PROVIDERS: dict[str, frozenset[str]] = {
    "inferaft": INFERAFT_DEFAULT_FREE_MODELS,
}

OPENROUTER_DEFAULT_PAID_ALLOWLIST: frozenset[str] = frozenset(
    {
        "reflection/beam-1.0-501b-a23b",
        "mistralai/mistral-5-flash",
        "mistralai/mistral-5-nano",
        "deepseek/deepseek-v4.1-flash-1214",
        "anthropic/claude-haiku-5.5",
        "openai/gpt-6-luna",
        "meta/muse-ember-1.1",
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
        "kimi-k3.2-flash", "deepseek-v4-pro",
        "kimi-k3.1-pro", "minimax-m4", "step-5",
    }
)

GO_MONTHLY_CYCLE_HOURS = 720.0
GO_WEEKLY_CYCLE_HOURS = 168.0
GO_MONTHLY_PACE_MARGIN_PCT = 8.0
GO_WEEKLY_PACE_MARGIN_PCT = 10.0
GO_ROLLING_CONSERVE_PCT = 80.0
GO_WEEKLY_HARD_CONSERVE_PCT = 93.0
GO_MONTHLY_HARD_CONSERVE_PCT = 95.0

RELIABILITY_MIN_SAMPLES = 3
RELIABILITY_DEGRADED_ERR_RATE = 0.25
RELIABILITY_SEVERE_ERR_RATE = 0.45
RELIABILITY_LAPLACE_PRIOR = 1.5
RELIABILITY_LATENCY_MIN_SAMPLES = 5
RELIABILITY_P95_SLOW_S = 120.0
RELIABILITY_WASTED_TIME_MIN_CALLS = 4
RELIABILITY_WASTED_TIME_MIN_ERRORS = 2
RELIABILITY_WASTED_TIME_RATIO = 0.55
RELIABILITY_SLOW_OR_WASTEFUL_MULT = 0.72


def is_slow_or_wasteful(
    *,
    total: int,
    err: int,
    p95_s: float,
    lat_sample_count: int,
    wasted_time_ratio: float,
) -> bool:
    slow = lat_sample_count >= RELIABILITY_LATENCY_MIN_SAMPLES and p95_s >= RELIABILITY_P95_SLOW_S
    wasteful = (
        total >= RELIABILITY_WASTED_TIME_MIN_CALLS
        and err >= RELIABILITY_WASTED_TIME_MIN_ERRORS
        and wasted_time_ratio >= RELIABILITY_WASTED_TIME_RATIO
    )
    return slow or wasteful


def is_free_provider_model(
    provider: str,
    model_id: str,
    *,
    oc_provider: dict[str, Any] | None = None,
    model_meta: dict[str, Any] | None = None,
) -> bool:
    """Return whether the provider/model pair is free under zero-cost policy."""
    prov = normalize_provider_id(provider)
    mid = normalize_catalog_model_id(prov, model_id).lower()
    if prov == "openrouter" and mid in ("free", "openrouter/free"):
        return True
    if prov == "infron" and (
        mid in ("free", "infron/free", "infron.ai/free", ":free")
        or mid.startswith((":free", "~"))
        or mid.rsplit("/", 1)[-1] in ("free", ":free")
    ):
        return False
    if prov in FREE_TAG_PROVIDERS:
        if not (
            mid.endswith(":free")
            and mid not in ("openrouter/free", "infron/free", "infron.ai/free", "free", ":free")
            and not mid.startswith((":free", "~"))
            and mid.rsplit("/", 1)[-1] not in ("free", ":free")
        ):
            return False
        cost = extract_model_cost_per_mtok(model_meta)
        if cost is not None and (cost[0] > 0.0 or cost[1] > 0.0):
            return False
        return True
    if prov == "apinex":
        return mid.startswith("free/")
    if prov == "opencode":
        return mid.endswith("-free")
    if prov in FREE_ALLOWLIST_PROVIDERS:
        return mid in FREE_ALLOWLIST_PROVIDERS[prov]
    if prov in ZERO_PRICE_FREE_PROVIDERS:
        if mid.endswith(":free") or is_model_marked_free(model_meta):
            return True
        return mid in ZERO_PRICE_DEFAULT_FREE_MODELS.get(prov, frozenset())
    if is_credit_pool_provider(prov, oc_provider):
        if mid.endswith(":free") or is_model_marked_free(model_meta) or mid in ZERO_PRICE_DEFAULT_FREE_MODELS.get(prov, frozenset()):
            return True
        pool_cfg = get_credit_pool_config(prov, oc_provider)
        cost = extract_model_cost_per_mtok(model_meta)
        if cost is not None:
            return estimate_turn_cost_usd(cost[0], cost[1]) <= float(pool_cfg["max_burn_turn_usd"])
        return not bool(pool_cfg.get("require_priced_catalog"))
    if prov in LOCAL_FREE_PROVIDERS or prov in FREE_TIER_PROVIDERS:
        return True
    if prov in ALL_FREE_PROVIDERS:
        return True
    if is_custom_free_provider(prov, oc_provider):
        pol = get_provider_policy(prov, oc_provider)
        fmode = str(pol.get("free_mode") or "all").lower()
        if fmode == "tag":
            return mid.endswith(":free") and mid != "openrouter/free"
        if fmode == "zero_price":
            return mid.endswith(":free") or is_model_marked_free(model_meta)
        return True
    if is_model_marked_free(model_meta):
        return True
    return False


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
    oc_provider: dict[str, Any] | None = None,
    model_meta: dict[str, Any] | None = None,
) -> int:
    """Return the routing cost bucket for a provider/model label."""
    normalized = (label or "").strip().lower()
    provider, separator, model_id = normalized.partition("/")
    if not separator:
        provider, model_id = "tokenlab", normalized
    provider = normalize_provider_id(provider)
    tier = go_tier.strip().lower() if go_tier else None

    if provider == "opencode-go":
        if is_go_off_quota(normalized, off_quota_set) or tier == "off_quota":
            return BUCKET_RENEWING_FREE
        if tier in (None, "eco"):
            return BUCKET_GO_ECO
        return BUCKET_GO_PRO
    if provider == "openrouter":
        free = model_id in ("free", "openrouter/free") or model_id.endswith(":free")
        return BUCKET_RENEWING_FREE if free else BUCKET_PAID
    if provider in ("openrouter_paid", "infron_paid"):
        return BUCKET_PAID
    if provider == "opencode":
        free = model_id.endswith("-free") or model_id == "big-pickle"
        return BUCKET_RENEWING_FREE if free else BUCKET_PAID
    if provider in ZERO_PRICE_FREE_PROVIDERS:
        if is_free_provider_model(provider, model_id, oc_provider=oc_provider, model_meta=model_meta):
            return BUCKET_RENEWING_FREE if provider in RENEWING_FREE_PROVIDERS else BUCKET_SECONDARY_FREE
        return BUCKET_PAID
    if is_credit_pool_provider(provider, oc_provider):
        if is_free_provider_model(provider, model_id, oc_provider=oc_provider, model_meta=model_meta):
            return BUCKET_SECONDARY_FREE
        return BUCKET_PAID
    if provider in RENEWING_FREE_PROVIDERS:
        return BUCKET_RENEWING_FREE if is_free_provider_model(provider, model_id, oc_provider=oc_provider, model_meta=model_meta) else BUCKET_PAID
    if provider in LOCAL_FREE_PROVIDERS:
        return BUCKET_RENEWING_FREE
    if provider in FINITE_OR_CAPPED_FREE_PROVIDERS:
        return BUCKET_SECONDARY_FREE if is_free_provider_model(provider, model_id, oc_provider=oc_provider, model_meta=model_meta) else BUCKET_PAID
    if provider in FREE_TIER_PROVIDERS:
        return BUCKET_SECONDARY_FREE
    if is_custom_free_provider(provider, oc_provider):
        if is_free_provider_model(provider, model_id, oc_provider=oc_provider, model_meta=model_meta):
            pol = get_provider_policy(provider, oc_provider)
            if pol.get("free_mode") == "local" or pol.get("cost_tier") == "free_renewing":
                return BUCKET_RENEWING_FREE
            return BUCKET_SECONDARY_FREE
        return BUCKET_PAID
    if is_model_marked_free(model_meta):
        return BUCKET_SECONDARY_FREE
    return BUCKET_PAID


def is_runtime_unreliable(ok: int, err: int) -> tuple[bool, float]:
    """Return the degraded flag and observed error rate for runtime outcomes."""
    total = ok + err
    if total < RELIABILITY_MIN_SAMPLES:
        return False, 0.0
    rate = err / total
    return rate >= RELIABILITY_DEGRADED_ERR_RATE, round(rate, 3)
