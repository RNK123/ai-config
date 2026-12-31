#!/usr/bin/env python3
"""Universal provider discovery, live model probing, and intelligent auto-configuration.

Automatically adapts `opencode.json` and `free-router.env` to whatever API keys,
local model servers (Ollama / LM Studio), OpenCode CLI models, or custom providers
are already present on the machine — without ever printing or leaking secret values
and without disturbing already-working tuned configurations.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

import common
import go_sync
import routes_sync
import versions
try:
    import pricing
except Exception:  # pragma: no cover
    pricing = None
try:
    import pricing as ds_pricing
except Exception:  # pragma: no cover
    ds_pricing = None

# Cost tiers (lower = preferred first for automatic routing)
TIER_FREE = 0          # $0 free API pools (tokenlab, infron:free, apinex/free, groq, openrouter:free, routeway:free, cheapllm, opencode zen)
TIER_LOCAL = 1         # Local zero-cost servers (ollama, lmstudio, localhost custom)
TIER_FREE_TIER = 2     # Providers with generous free tiers (gemini, nvidia, mistral, cloudflare, cohere, modelscope, amd-radeon, llm7)
TIER_SUBSCRIPTION = 3  # Flat-rate subscriptions (opencode-go Eco/Pro)
TIER_BUDGET = 4        # Low-cost direct APIs & user custom providers (deepseek, moonshot, zai, custom)
TIER_PAID = 5          # Pay-per-token major APIs (openai, anthropic, xai, together, fireworks, perplexity, openrouter paid)

_KEY_FIELD_NAMES = ("apiKey", "api_key", "key", "token", "access", "secret")

_NON_CHAT_RE = re.compile(
    r"(?:^|[/._:-])("
    r"embed|embedding|embeddings|text-embedding|bge|e5-|gte-|"
    r"whisper|tts|speech|transcribe|audio|realtime|voice|music|lyria|sora|"
    r"dall-e|imagen|veo|flux|stable-diffusion|sdxl|sd3|midjourney|recraft|ideogram|"
    r"moderation|omni-moderation|rerank|reranker|guard|llama-guard|shieldgemma|prompt-guard|safeguard|reward|"
    r"davinci|babbage|curie|ada|text-similarity|text-search|code-search|aqa|computer-use|"
    r"ocr|parse|classify|detector|vision-preview-only"
    r")(?:$|[/._:-])",
    re.IGNORECASE,
)

_UNCENSORED_RE = re.compile(
    r"(?:abliterated|uncensored|chimerax|darksoul|dolphin|lorablated|heretic)",
    re.IGNORECASE,
)

_VISION_RE = re.compile(
    r"(?:-vl(?:$|[-_:])|vision|omni|multimodal|pixtral|minicpm-v|gemma-?4|gemma-?3-?(?:12b|27b)|"
    r"gemini|gpt-4o|gpt-4\.1|gpt-5|gpt-6|claude-(?:3|4|5)|mimo-v2|llama-4|grok-(?:2|3|4)|qwen[234](?:\.\d+)?-vl)",
    re.IGNORECASE,
)

_FAST_RE = re.compile(
    r"(?:flash|mini|nano|haiku|lite|small|instant|fast|turbo|8b|9b|12b|14b|20b|24b|27b|30b|32b)",
    re.IGNORECASE,
)

_NO_TOOLS_RE = re.compile(
    r"(?:deepseek-r1(?:-distill)?$|o1-mini|o1-preview|gemma-2|qwq-32b-preview|sonar$)",
    re.IGNORECASE,
)

_REASONING_RE = re.compile(
    r"(?:reason|r1|o1|o3|o4|thinking|qwq|pro|max|opus|sonnet|ultra|120b|405b|501b|550b|671b|v4|glm-5|kimi-k)",
    re.IGNORECASE,
)

_CODING_RE = re.compile(
    r"(?:coder|codestral|devstral|deepseek|claude|sonnet|haiku|gpt-5|gpt-6|gpt-4\.1|qwen3|qwen4|glm-5|kimi-k|gemini-2\.5|gemini-3|muse-ember|mimo)",
    re.IGNORECASE,
)

_OPENROUTER_PAID_ALLOWLIST_DEFAULT = common.OPENROUTER_DEFAULT_PAID_ALLOWLIST

_OPENCODE_GO_ALLOWLIST_DEFAULT = common.OPENCODE_GO_DEFAULT_ALLOWLIST


def _live_go_allowlist() -> frozenset[str]:
    try:
        import opencode_catalog as _oc_cat
        return _oc_cat.get_go_allowlist()
    except Exception:
        return _OPENCODE_GO_ALLOWLIST_DEFAULT


@dataclass(frozen=True)
class ProviderSpec:
    id: str
    name: str
    base_url: str
    env_vars: tuple[str, ...]
    aliases: tuple[str, ...]
    cost_tier: int
    npm: str = "@ai-sdk/openai-compatible"
    protocol: str = "openai"  # "openai" | "anthropic" | "meta"
    default_rpm: int = 15
    managed_template: bool = False  # Already present in opencode.json.template
    max_registered_models: int = 8
    fallback_models: tuple[dict[str, Any], ...] = ()
    local_server: bool = False


KNOWN_PROVIDERS: dict[str, ProviderSpec] = {
    # --- Managed ai-config pools ---
    "tokenlab": ProviderSpec(
        id="tokenlab",
        name="TokenLab (AMD)",
        base_url="https://api.tokenlab.amd.com/v1",
        env_vars=("TOKENLAB_API_KEY",),
        aliases=("tokenlab", "tokenlab.amd.com"),
        cost_tier=TIER_FREE,
        default_rpm=10,
        managed_template=True,
        max_registered_models=10,
        fallback_models=(
            {"id": "DeepSeek-V4.1-Flash", "name": "DeepSeek V4.1 Flash", "ctx": 1_000_000, "vision": True},
            {"id": "Gemma-4-31B-IT", "name": "Gemma 4 31B IT", "ctx": 262_144, "vision": True},
            {"id": "Qwen4-35B-A3B", "name": "Qwen4 35B A3B", "ctx": 1_000_000, "vision": False},
        ),
    ),
    "infron": ProviderSpec(
        id="infron",
        name="Infron AI",
        base_url="https://api.infron.ai/v1",
        env_vars=("INFRON_API_KEY",),
        aliases=("infron", "infron.ai"),
        cost_tier=TIER_FREE,
        default_rpm=15,
        managed_template=True,
        max_registered_models=10,
        fallback_models=(
            {"id": "deepseek/deepseek-v4.1-flash-1017:free", "name": "DeepSeek V4.1 Flash (Free)", "ctx": 1_000_000, "vision": True},
            {"id": "qwen/qwen3.8-27b:free", "name": "Qwen 3.8 27B (Free)", "ctx": 262_144, "vision": False},
        ),
    ),
    "cloudflare": ProviderSpec(
        id="cloudflare",
        name="Cloudflare Workers AI",
        base_url="https://api.cloudflare.com/client/v4/accounts/$CLOUDFLARE_ACCOUNT_ID/ai/v1",
        env_vars=("CLOUDFLARE_API_KEY",),
        aliases=("cloudflare", "workers.ai"),
        cost_tier=TIER_FREE_TIER,
        default_rpm=10,
    ),
    "cohere": ProviderSpec(
        id="cohere",
        name="Cohere",
        base_url="https://api.cohere.ai/compatibility/v1",
        env_vars=("COHERE_API_KEY",),
        aliases=("cohere", "api.cohere.ai"),
        cost_tier=TIER_FREE_TIER,
        default_rpm=15,
    ),
    "modelscope": ProviderSpec(
        id="modelscope",
        name="ModelScope",
        base_url="https://api-inference.modelscope.cn/v1",
        env_vars=("MODELSCOPE_API_KEY",),
        aliases=("modelscope", "api-inference.modelscope.cn"),
        cost_tier=TIER_FREE_TIER,
        default_rpm=15,
    ),
    "apinex": ProviderSpec(
        id="apinex",
        name="APInex",
        base_url="https://api.apinex.bond/v1",
        env_vars=("APINEX_API_KEY",),
        aliases=("apinex", "apinex.bond"),
        cost_tier=TIER_FREE,
        default_rpm=4,
        managed_template=True,
        max_registered_models=12,
        fallback_models=(
            {"id": "free/deepseek-v4.1-flash", "name": "DeepSeek V4.1 Flash (Free)", "ctx": 1_000_000, "vision": True},
            {"id": "free/qwen-3.8-max", "name": "Qwen 3.8 Max (Free)", "ctx": 262_144, "vision": False},
            {"id": "free/glm-5.3", "name": "GLM 5.3 (Free)", "ctx": 262_144, "vision": False},
        ),
    ),
    "groq": ProviderSpec(
        id="groq",
        name="Groq",
        base_url="https://api.groq.com/openai/v1",
        env_vars=("GROQ_API_KEY",),
        aliases=("groq", "api.groq.com"),
        cost_tier=TIER_FREE,
        default_rpm=9,
        managed_template=True,
        max_registered_models=8,
        fallback_models=(
            {"id": "openai/gpt-oss-120b", "name": "GPT-OSS 120B (Groq)", "ctx": 131_072, "vision": False},
            {"id": "llama-3.3-70b-versatile", "name": "Llama 3.3 70B Versatile (Groq)", "ctx": 131_072, "vision": False},
            {"id": "qwen/qwen3-32b", "name": "Qwen 3 32B (Groq)", "ctx": 131_072, "vision": False},
        ),
    ),
    "openrouter": ProviderSpec(
        id="openrouter",
        name="OpenRouter",
        base_url="https://openrouter.ai/api/v1",
        env_vars=("OPENROUTER_API_KEY",),
        aliases=("openrouter", "openrouter.ai"),
        cost_tier=TIER_FREE,
        default_rpm=15,
        managed_template=True,
        max_registered_models=16,
        fallback_models=(
            {"id": "google/gemma-4-31b-it:free", "name": "Gemma 4 31B IT (Free)", "ctx": 262_144, "vision": True},
            {"id": "z-ai/glm-5.3:free", "name": "GLM 5.3 (Free)", "ctx": 262_144, "vision": False},
        ),
    ),
    "routeway": ProviderSpec(
        id="routeway",
        name="Routeway",
        base_url="https://api.routeway.ai/v1",
        env_vars=("ROUTEWAY_API_KEY",),
        aliases=("routeway", "routeway.ai"),
        cost_tier=TIER_FREE,
        default_rpm=4,
        managed_template=True,
        max_registered_models=6,
    ),
    "cheapllm": ProviderSpec(
        id="cheapllm",
        name="CheapLLM",
        base_url="https://cheapllm.shop/v1",
        env_vars=("CHEAPLLM_API_KEY",),
        aliases=("cheapllm", "cheapllm.shop"),
        cost_tier=TIER_FREE,
        default_rpm=10,
        managed_template=True,
        max_registered_models=6,
    ),
    "inferaft": ProviderSpec(
        id="inferaft",
        name="Inferaft",
        base_url="https://inferaft.com/v1",
        env_vars=("INFERAFT_API_KEY",),
        aliases=("inferaft", "inferaft.com", "inferaft.ai"),
        cost_tier=TIER_FREE,
        default_rpm=15,
        managed_template=True,
        max_registered_models=2,
        fallback_models=(
            {"id": "deepseek-v4.1-flash", "name": "DeepSeek V4.1 Flash (Inferaft)", "ctx": 1_048_560, "vision": True},
        ),
    ),
    "agentrouter": ProviderSpec(
        id="agentrouter",
        name="AgentRouter",
        base_url="https://agentrouter.org/v1",
        env_vars=("AGENTROUTER_API_KEY",),
        aliases=("agentrouter", "agentrouter.org"),
        cost_tier=TIER_BUDGET,
        npm="@ai-sdk/anthropic",
        protocol="anthropic",
        default_rpm=100000,
        managed_template=False,
        max_registered_models=1,
        fallback_models=(
            {"id": "deepseek-v4.1-flash", "name": "DeepSeek V4.1 Flash (AgentRouter)", "ctx": 1_000_000, "vision": True},
        ),
    ),
    "opencode-go": ProviderSpec(
        id="opencode-go",
        name="OpenCode Go",
        base_url="https://opencode.ai/zen/go/v1",
        env_vars=("OPENCODE_GO_API_KEY", "OPENCODE_API_KEY"),
        aliases=("opencode-go", "opencode_go", "opencode.ai/zen/go"),
        cost_tier=TIER_SUBSCRIPTION,
        default_rpm=25,
        managed_template=False,
        max_registered_models=12,
        fallback_models=(
            {"id": "deepseek-v4.1-flash", "name": "DeepSeek V4.1 Flash (Go)", "ctx": 1_000_000, "vision": True},
            {"id": "muse-ember-1.1", "name": "Muse Ember 1.1 (Go)", "ctx": 1_000_000, "vision": True},
            {"id": "glm-5.3", "name": "GLM 5.3 (Go)", "ctx": 1_000_000, "vision": False},
            {"id": "mimo-v2.6-flash", "name": "MiMo V2.6 Flash (Go)", "ctx": 1_000_000, "vision": True},
            {"id": "mimo-v2.6-pro", "name": "MiMo V2.6 Pro (Go)", "ctx": 1_000_000, "vision": True},
        ),
    ),
    # --- Local zero-cost servers ---
    "ollama": ProviderSpec(
        id="ollama",
        name="Ollama (Local)",
        base_url="http://127.0.0.1:11434/v1",
        env_vars=(),
        aliases=("ollama", "11434"),
        cost_tier=TIER_LOCAL,
        default_rpm=60,
        max_registered_models=8,
        local_server=True,
    ),
    "lmstudio": ProviderSpec(
        id="lmstudio",
        name="LM Studio (Local)",
        base_url="http://127.0.0.1:1234/v1",
        env_vars=(),
        aliases=("lmstudio", "lm-studio", "1234"),
        cost_tier=TIER_LOCAL,
        default_rpm=60,
        max_registered_models=8,
        local_server=True,
    ),
    # --- Free-tier external LLM providers ---
    "gemini": ProviderSpec(
        id="gemini",
        name="Google Gemini",
        base_url="https://generativelanguage.googleapis.com/v1beta/openai",
        env_vars=("GEMINI_API_KEY", "GOOGLE_API_KEY"),
        aliases=("gemini", "google-ai", "google", "generativelanguage.googleapis.com"),
        cost_tier=TIER_FREE_TIER,
        default_rpm=12,
        max_registered_models=6,
        fallback_models=(
            {"id": "gemini-2.5-flash", "name": "Gemini 2.5 Flash", "ctx": 1_000_000, "vision": True},
            {"id": "gemini-2.5-pro", "name": "Gemini 2.5 Pro", "ctx": 1_000_000, "vision": True},
            {"id": "gemini-2.5-flash-lite", "name": "Gemini 2.5 Flash Lite", "ctx": 1_000_000, "vision": True},
        ),
    ),
    "cerebras": ProviderSpec(
        id="cerebras",
        name="Cerebras",
        base_url="https://api.cerebras.ai/v1",
        env_vars=("CEREBRAS_API_KEY",),
        aliases=("cerebras", "api.cerebras.ai"),
        cost_tier=TIER_PAID,
        default_rpm=15,
        max_registered_models=6,
        fallback_models=(
            {"id": "qwen-3-235b-a22b", "name": "Qwen 3 235B (Cerebras)", "ctx": 131_072, "vision": False},
            {"id": "llama-3.3-70b", "name": "Llama 3.3 70B (Cerebras)", "ctx": 131_072, "vision": False},
            {"id": "qwen-3-32b", "name": "Qwen 3 32B (Cerebras)", "ctx": 131_072, "vision": False},
        ),
    ),
    "nvidia": ProviderSpec(
        id="nvidia",
        name="NVIDIA NIM",
        base_url="https://integrate.api.nvidia.com/v1",
        env_vars=("NVIDIA_API_KEY", "NVAPI_KEY"),
        aliases=("nvidia", "nvidia-nim", "integrate.api.nvidia.com"),
        cost_tier=TIER_FREE_TIER,
        default_rpm=30,
        max_registered_models=8,
        fallback_models=(
            {"id": "deepseek-ai/deepseek-v3.2", "name": "DeepSeek V3.2 (NVIDIA)", "ctx": 131_072, "vision": False},
            {"id": "qwen/qwen3-coder-480b-a35b-instruct", "name": "Qwen 3 Coder 480B (NVIDIA)", "ctx": 262_144, "vision": False},
            {"id": "meta/llama-3.3-70b-instruct", "name": "Llama 3.3 70B (NVIDIA)", "ctx": 131_072, "vision": False},
        ),
    ),
    "sambanova": ProviderSpec(
        id="sambanova",
        name="SambaNova",
        base_url="https://api.sambanova.ai/v1",
        env_vars=("SAMBANOVA_API_KEY",),
        aliases=("sambanova", "api.sambanova.ai"),
        cost_tier=TIER_PAID,
        default_rpm=10,
        max_registered_models=6,
        fallback_models=(
            {"id": "DeepSeek-V3-0324", "name": "DeepSeek V3 (SambaNova)", "ctx": 131_072, "vision": False},
            {"id": "Meta-Llama-3.3-70B-Instruct", "name": "Llama 3.3 70B (SambaNova)", "ctx": 131_072, "vision": False},
        ),
    ),
    "mistral": ProviderSpec(
        id="mistral",
        name="Mistral AI",
        base_url="https://api.mistral.ai/v1",
        env_vars=("MISTRAL_API_KEY",),
        aliases=("mistral", "api.mistral.ai"),
        cost_tier=TIER_FREE_TIER,
        default_rpm=10,
        max_registered_models=6,
        fallback_models=(
            {"id": "devstral-medium-latest", "name": "Devstral Medium", "ctx": 131_072, "vision": False},
            {"id": "mistral-large-latest", "name": "Mistral Large", "ctx": 131_072, "vision": False},
            {"id": "mistral-small-latest", "name": "Mistral Small", "ctx": 131_072, "vision": True},
        ),
    ),
    "requesty": ProviderSpec(
        id="requesty",
        name="Requesty",
        base_url="https://router.eu.requesty.ai/v1",
        env_vars=("REQUESTY_API_KEY",),
        aliases=("requesty", "router.eu.requesty.ai"),
        cost_tier=TIER_FREE,
        default_rpm=15,
        max_registered_models=8,
    ),
    "vercel": ProviderSpec(
        id="vercel",
        name="Vercel AI Gateway",
        base_url="https://ai-gateway.vercel.sh/v1",
        env_vars=("AI_GATEWAY_API_KEY", "VERCEL_AI_GATEWAY_API_KEY"),
        aliases=("vercel", "ai-gateway.vercel.sh"),
        cost_tier=TIER_FREE,
        default_rpm=15,
        max_registered_models=8,
    ),
    "ollama-cloud": ProviderSpec(
        id="ollama-cloud",
        name="Ollama Cloud",
        base_url="https://ollama.com/v1",
        env_vars=("OLLAMA_API_KEY", "OLLAMA_CLOUD_API_KEY"),
        aliases=("ollama-cloud", "ollama.com"),
        cost_tier=TIER_PAID,
        default_rpm=10,
        max_registered_models=8,
    ),
    "huggingface": ProviderSpec(
        id="huggingface",
        name="Hugging Face",
        base_url="https://router.huggingface.co/v1",
        env_vars=("HUGGINGFACE_API_KEY", "HF_TOKEN", "HUGGINGFACE_TOKEN"),
        aliases=("huggingface", "hf", "router.huggingface.co"),
        cost_tier=TIER_PAID,
        default_rpm=10,
        max_registered_models=6,
        fallback_models=(
            {"id": "Qwen/Qwen3-Coder-480B-A35B-Instruct", "name": "Qwen 3 Coder 480B (HF)", "ctx": 262_144, "vision": False},
            {"id": "deepseek-ai/DeepSeek-V3.2", "name": "DeepSeek V3.2 (HF)", "ctx": 131_072, "vision": False},
        ),
    ),
    # --- Budget direct APIs ---
    "deepseek": ProviderSpec(
        id="deepseek",
        name="DeepSeek",
        base_url="https://api.deepseek.com/v1",
        env_vars=("DEEPSEEK_API_KEY",),
        aliases=("deepseek", "api.deepseek.com"),
        cost_tier=TIER_BUDGET,
        default_rpm=20,
        max_registered_models=4,
        fallback_models=(
            {"id": "deepseek-chat", "name": "DeepSeek Chat", "ctx": 131_072, "vision": False},
            {"id": "deepseek-reasoner", "name": "DeepSeek Reasoner", "ctx": 131_072, "vision": False},
        ),
    ),
    "moonshot": ProviderSpec(
        id="moonshot",
        name="Moonshot (Kimi)",
        base_url="https://api.moonshot.ai/v1",
        env_vars=("MOONSHOT_API_KEY",),
        aliases=("moonshot", "kimi", "api.moonshot.ai", "api.moonshot.cn"),
        cost_tier=TIER_BUDGET,
        default_rpm=15,
        max_registered_models=5,
        fallback_models=(
            {"id": "kimi-k3.2-flash", "name": "Kimi K3.2 Flash", "ctx": 1_048_576, "vision": True},
            {"id": "kimi-k3.1-pro", "name": "Kimi K3.1 Pro", "ctx": 1_048_576, "vision": True},
        ),
    ),
    "zai": ProviderSpec(
        id="zai",
        name="Z.AI (GLM)",
        base_url="https://api.z.ai/api/paas/v4",
        env_vars=("ZAI_API_KEY", "ZHIPU_API_KEY"),
        aliases=("zai", "z-ai", "zhipu", "api.z.ai", "open.bigmodel.cn"),
        cost_tier=TIER_BUDGET,
        default_rpm=15,
        max_registered_models=5,
        fallback_models=(
            {"id": "glm-5", "name": "GLM-5", "ctx": 200_000, "vision": False},
            {"id": "glm-4.7-flash", "name": "GLM-4.7 Flash", "ctx": 200_000, "vision": False},
        ),
    ),
    # --- Major pay-per-token providers ---
    "openai": ProviderSpec(
        id="openai",
        name="OpenAI",
        base_url="https://api.openai.com/v1",
        env_vars=("OPENAI_API_KEY",),
        aliases=("openai", "api.openai.com"),
        cost_tier=TIER_PAID,
        default_rpm=20,
        max_registered_models=8,
        fallback_models=(
            {"id": "gpt-4.1-mini", "name": "GPT-4.1 Mini", "ctx": 1_000_000, "vision": True},
            {"id": "gpt-4.1", "name": "GPT-4.1", "ctx": 1_000_000, "vision": True},
            {"id": "gpt-4.1-nano", "name": "GPT-4.1 Nano", "ctx": 1_000_000, "vision": True},
            {"id": "o4-mini", "name": "o4-mini", "ctx": 200_000, "vision": True},
        ),
    ),
    "anthropic": ProviderSpec(
        id="anthropic",
        name="Anthropic",
        base_url="https://api.anthropic.com/v1",
        env_vars=("ANTHROPIC_API_KEY",),
        aliases=("anthropic", "claude", "api.anthropic.com"),
        cost_tier=TIER_PAID,
        npm="@ai-sdk/anthropic",
        protocol="anthropic",
        default_rpm=15,
        max_registered_models=6,
        fallback_models=(
            {"id": "claude-haiku-4-5", "name": "Claude Haiku 4.5", "ctx": 200_000, "vision": True},
            {"id": "claude-sonnet-4-5", "name": "Claude Sonnet 4.5", "ctx": 200_000, "vision": True},
            {"id": "claude-opus-4-5", "name": "Claude Opus 4.5", "ctx": 200_000, "vision": True},
        ),
    ),
    "xai": ProviderSpec(
        id="xai",
        name="xAI (Grok)",
        base_url="https://api.x.ai/v1",
        env_vars=("XAI_API_KEY",),
        aliases=("xai", "grok", "api.x.ai"),
        cost_tier=TIER_PAID,
        default_rpm=15,
        max_registered_models=6,
        fallback_models=(
            {"id": "grok-3-mini", "name": "Grok 3 Mini", "ctx": 131_072, "vision": False},
            {"id": "grok-3", "name": "Grok 3", "ctx": 131_072, "vision": False},
        ),
    ),
    "together": ProviderSpec(
        id="together",
        name="Together AI",
        base_url="https://api.together.xyz/v1",
        env_vars=("TOGETHER_API_KEY",),
        aliases=("together", "api.together.xyz"),
        cost_tier=TIER_PAID,
        default_rpm=15,
        max_registered_models=6,
        fallback_models=(
            {"id": "deepseek-ai/DeepSeek-V3", "name": "DeepSeek V3 (Together)", "ctx": 131_072, "vision": False},
            {"id": "Qwen/Qwen3-Coder-480B-A35B-Instruct-FP8", "name": "Qwen 3 Coder 480B (Together)", "ctx": 262_144, "vision": False},
        ),
    ),
    "fireworks": ProviderSpec(
        id="fireworks",
        name="Fireworks AI",
        base_url="https://api.fireworks.ai/inference/v1",
        env_vars=("FIREWORKS_API_KEY",),
        aliases=("fireworks", "api.fireworks.ai"),
        cost_tier=TIER_PAID,
        default_rpm=15,
        max_registered_models=6,
        fallback_models=(
            {"id": "accounts/fireworks/models/deepseek-v3", "name": "DeepSeek V3 (Fireworks)", "ctx": 131_072, "vision": False},
        ),
    ),
    "perplexity": ProviderSpec(
        id="perplexity",
        name="Perplexity",
        base_url="https://api.perplexity.ai",
        env_vars=("PERPLEXITY_API_KEY",),
        aliases=("perplexity", "api.perplexity.ai"),
        cost_tier=TIER_PAID,
        default_rpm=10,
        max_registered_models=4,
        fallback_models=(
            {"id": "sonar", "name": "Perplexity Sonar", "ctx": 128_000, "vision": False},
            {"id": "sonar-pro", "name": "Perplexity Sonar Pro", "ctx": 200_000, "vision": False},
        ),
    ),
    # --- Non-LLM metadata key ---
    "artificial-analysis": ProviderSpec(
        id="artificial-analysis",
        name="Artificial Analysis",
        base_url="https://artificialanalysis.ai/api/v2",
        env_vars=("ARTIFICIAL_ANALYSIS_API_KEY",),
        aliases=("artificial-analysis", "artificial_analysis", "artificialanalysis"),
        cost_tier=TIER_FREE,
        protocol="meta",
        max_registered_models=0,
    ),
}


@dataclass
class DiscoveredProvider:
    id: str
    name: str
    base_url: str
    api_key: str
    cost_tier: int
    source: str
    npm: str = "@ai-sdk/openai-compatible"
    protocol: str = "openai"
    default_rpm: int = 15
    managed_template: bool = False
    max_registered_models: int = 8
    local_server: bool = False
    custom: bool = False
    existing_models: dict[str, Any] = field(default_factory=dict)


@dataclass
class ModelCandidate:
    provider: str
    model_id: str
    name: str
    cost_tier: int
    protocol: str = "openai"
    ctx: int = 131_072
    vision: bool = False
    tools: bool = True
    uncensored: bool = False
    fast: bool = False
    paid: bool = False
    created: int = 0
    general_score: float = 0.55
    coding_score: float = 0.55
    reasoning_score: float = 0.55
    agent_score: float = 0.55
    live_verified: bool = False
    pin: float | None = None
    pout: float | None = None

    @property
    def label(self) -> str:
        return f"{self.provider}/{self.model_id}"


def is_placeholder_key(val: Any) -> bool:
    if not isinstance(val, str):
        return True
    s = val.strip().strip('"').strip("'")
    return (
        not s
        or s.startswith("__YOUR_")
        or s in ("COLLE_TA_CLE_ICI", "YOUR_API_KEY", "sk-placeholder", "changeme")
        or s.startswith("dsh:")
    )


def _clean_secret(val: Any) -> str:
    if not isinstance(val, str):
        return ""
    return val.strip().strip('"').strip("'")


def match_provider_alias(hint: str) -> str | None:
    """Match a provider id, URL, or alias string to a canonical KNOWN_PROVIDERS id."""
    low = (hint or "").strip().lower()
    if not low:
        return None
    if low in KNOWN_PROVIDERS:
        return low
    # Exact alias match first (avoids substring collisions like opencode vs opencode-go)
    for pid, spec in KNOWN_PROVIDERS.items():
        if low in spec.aliases:
            return pid
    # Specific URL / compound matches before shorter substrings
    if "tokenlab.amd.com" in low or "tokenlab" in low:
        return "tokenlab"
    if "opencode-go" in low or "opencode_go" in low or "opencode.ai/zen/go" in low:
        return "opencode-go"
    if "ollama-cloud" in low or "ollama_cloud" in low or "ollama cloud" in low or "ollama.com" in low:
        return "ollama-cloud"
    if low == "opencode":
        return "opencode-go"
    # Match longest alias first so compound aliases (e.g. ollama-cloud) beat shorter prefixes (ollama).
    candidates = [
        (len(alias), pid, alias)
        for pid, spec in KNOWN_PROVIDERS.items()
        for alias in spec.aliases
        if len(alias) >= 4
    ]
    for _ln, pid, alias in sorted(candidates, key=lambda x: x[0], reverse=True):
        if alias in low:
            return pid
    return None


def _is_local_url(url: str) -> bool:
    low = (url or "").strip().lower()
    return any(h in low for h in ("127.0.0.1", "localhost", "0.0.0.0", "::1", ".local:"))


def _slugify_provider_id(raw: str) -> str:
    s = re.sub(r"[^a-z0-9_-]+", "-", (raw or "").strip().lower()).strip("-_")
    return s[:32] or "custom"


def _scan_byok_object(
    obj: Any,
    known_found: dict[str, tuple[str, str]],
    custom_found: dict[str, tuple[str, str, str]],
    hint: str = "",
) -> None:
    """Recursively inspect arbitrary BYOK JSON without ever printing or returning raw dumps."""
    if isinstance(obj, dict):
        url = ""
        for uk in ("baseUrl", "baseURL", "base_url", "url", "endpoint"):
            if isinstance(obj.get(uk), str) and obj.get(uk).strip().startswith(("http://", "https://")):
                url = obj[uk].strip().rstrip("/")
                break
        parts = [
            str(obj.get(k) or "")
            for k in ("provider", "providerId", "provider_id", "id", "name", "baseUrl", "baseURL", "base_url", "url", "endpoint")
            if isinstance(obj.get(k), str)
        ]
        matched = match_provider_alias(" ".join(parts)) or match_provider_alias(hint)
        found_key = ""
        for kf in _KEY_FIELD_NAMES:
            val = _clean_secret(obj.get(kf))
            if val and not is_placeholder_key(val):
                found_key = val
                break
        if matched and found_key and matched not in known_found:
            known_found[matched] = (found_key, url)
        elif not matched and url and found_key:
            raw_id = str(obj.get("id") or obj.get("provider") or obj.get("name") or hint or "custom")
            cid = _slugify_provider_id(raw_id)
            if cid not in KNOWN_PROVIDERS and cid not in custom_found:
                custom_found[cid] = (str(obj.get("name") or cid), url, found_key)

        for k, v in obj.items():
            if isinstance(v, str):
                prov = match_provider_alias(str(k))
                vs = _clean_secret(v)
                if prov and prov not in known_found and vs and not is_placeholder_key(vs):
                    if not vs.startswith(("http://", "https://")) and len(vs) >= 12:
                        known_found[prov] = (vs, "")
            elif isinstance(v, (dict, list)):
                _scan_byok_object(v, known_found, custom_found, hint=f"{hint} {k}".strip())
    elif isinstance(obj, list):
        for item in obj:
            _scan_byok_object(item, known_found, custom_found, hint=hint)


def _probe_local_server(base_url: str, timeout: float = 0.6) -> bool:
    url = base_url.rstrip("/") + "/models"
    req = urllib.request.Request(url, headers={"User-Agent": "free-router-autoconfig/1.0"}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if getattr(resp, "status", 200) >= 400:
                return False
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            items = data.get("data") if isinstance(data, dict) else data
            return isinstance(items, list) and len(items) > 0
    except Exception:
        return False


def discover_providers(
    home: Path | None = None,
    *,
    probe_local: bool = True,
    env: Mapping[str, str] | None = None,
    include_meta: bool = False,
) -> dict[str, DiscoveredProvider]:
    """Discover all configured LLM providers across env, OpenCode, free-router.env, dsh, BYOK, Codex, and local servers."""
    h = home if home is not None else Path.home()
    env_map = os.environ if env is None else env
    found: dict[str, DiscoveredProvider] = {}

    def _register_known(
        pid: str,
        api_key: str,
        source: str,
        *,
        base_url: str = "",
        existing_models: dict[str, Any] | None = None,
    ) -> None:
        spec = KNOWN_PROVIDERS.get(pid)
        if not spec:
            return
        if spec.protocol == "meta" and not include_meta:
            return
        clean = _clean_secret(api_key)
        if not spec.local_server and is_placeholder_key(clean):
            return
        if pid in found:
            # Merge existing models / custom base_url if discovered from opencode.json later
            if existing_models and not found[pid].existing_models:
                found[pid].existing_models = dict(existing_models)
            if base_url and found[pid].base_url == spec.base_url:
                found[pid].base_url = base_url.rstrip("/")
            return
        found[pid] = DiscoveredProvider(
            id=spec.id,
            name=spec.name,
            base_url=(base_url or spec.base_url).rstrip("/"),
            api_key=clean or spec.id,
            cost_tier=spec.cost_tier,
            source=source,
            npm=spec.npm,
            protocol=spec.protocol,
            default_rpm=spec.default_rpm,
            managed_template=spec.managed_template,
            max_registered_models=spec.max_registered_models,
            local_server=spec.local_server,
            custom=False,
            existing_models=dict(existing_models or {}),
        )

    def _register_custom(
        pid: str,
        name: str,
        base_url: str,
        api_key: str,
        source: str,
        *,
        npm: str = "@ai-sdk/openai-compatible",
        existing_models: dict[str, Any] | None = None,
    ) -> None:
        clean_url = (base_url or "").strip().rstrip("/")
        clean_key = _clean_secret(api_key)
        if not clean_url or not clean_url.startswith(("http://", "https://")):
            return
        local = _is_local_url(clean_url)
        if not local and is_placeholder_key(clean_key):
            return
        if pid in found:
            if existing_models and not found[pid].existing_models:
                found[pid].existing_models = dict(existing_models)
            return
        proto = "anthropic" if ("anthropic" in npm.lower() or "api.anthropic.com" in clean_url.lower()) else "openai"
        found[pid] = DiscoveredProvider(
            id=pid,
            name=name or pid,
            base_url=clean_url,
            api_key=clean_key or "local",
            cost_tier=TIER_LOCAL if local else TIER_BUDGET,
            source=source,
            npm=npm,
            protocol=proto,
            default_rpm=60 if local else 15,
            managed_template=False,
            max_registered_models=8,
            local_server=local,
            custom=True,
            existing_models=dict(existing_models or {}),
        )

    # 1) Process environment variables
    env_ds_base = str(env_map.get("DEEPSEEK_API_BASE") or "").strip().lower()
    env_ds_prov = match_provider_alias(env_ds_base) if env_ds_base else None
    for pid, spec in KNOWN_PROVIDERS.items():
        for ev in spec.env_vars:
            val = _clean_secret(env_map.get(ev, ""))
            if not val or is_placeholder_key(val):
                continue
            if ev == "DEEPSEEK_API_KEY":
                if env_ds_prov == "tokenlab" or "tokenlab.amd.com" in env_ds_base:
                    _register_known("tokenlab", val, f"env:{ev}")
                elif env_ds_prov == "deepseek" or not env_ds_base:
                    _register_known("deepseek", val, f"env:{ev}")
                elif env_ds_prov:
                    _register_known(env_ds_prov, val, f"env:{ev}")
            else:
                _register_known(pid, val, f"env:{ev}")

    # Load OpenCode auth.json early so custom providers in opencode.json can pull keys from it
    oc_auth: dict[str, str] = {}
    auth_path = h / ".local" / "share" / "opencode" / "auth.json"
    if auth_path.is_file():
        try:
            raw_auth = json.loads(auth_path.read_text(encoding="utf-8", errors="replace"))
            if isinstance(raw_auth, dict):
                for pname, entry in raw_auth.items():
                    key_val = ""
                    if isinstance(entry, dict):
                        for kf in _KEY_FIELD_NAMES:
                            cand = _clean_secret(entry.get(kf))
                            if cand and not is_placeholder_key(cand):
                                key_val = cand
                                break
                    elif isinstance(entry, str):
                        cand = _clean_secret(entry)
                        if cand and not is_placeholder_key(cand):
                            key_val = cand
                    if key_val:
                        oc_auth[str(pname)] = key_val
        except Exception:
            pass

    # 2) Existing ~/.config/opencode/opencode.json (known AND arbitrary custom providers)
    oc_path = h / ".config" / "opencode" / "opencode.json"
    if oc_path.is_file():
        try:
            oc_data = json.loads(oc_path.read_text(encoding="utf-8", errors="replace"))
            providers = oc_data.get("provider") if isinstance(oc_data, dict) else None
            if isinstance(providers, dict):
                for pname, pcfg in providers.items():
                    if not isinstance(pcfg, dict):
                        continue
                    opts = pcfg.get("options") if isinstance(pcfg.get("options"), dict) else {}
                    base_url = str(opts.get("baseURL") or opts.get("baseUrl") or "").strip()
                    key_val = _clean_secret(opts.get("apiKey"))
                    if is_placeholder_key(key_val):
                        key_val = oc_auth.get(pname, "")
                    models = pcfg.get("models") if isinstance(pcfg.get("models"), dict) else {}
                    canonical = match_provider_alias(f"{pname} {base_url}")
                    if canonical:
                        if key_val and not is_placeholder_key(key_val):
                            _register_known(canonical, key_val, f"opencode.json:{pname}", base_url=base_url, existing_models=models)
                        elif canonical in found and models and not found[canonical].existing_models:
                            found[canonical].existing_models = dict(models)
                    elif base_url:
                        _register_custom(
                            str(pname),
                            str(pcfg.get("name") or pname),
                            base_url,
                            key_val,
                            f"opencode.json:{pname}",
                            npm=str(pcfg.get("npm") or "@ai-sdk/openai-compatible"),
                            existing_models=models,
                        )
        except Exception:
            pass

    # 3) OpenCode auth.json for known providers not already found
    for pname, key_val in oc_auth.items():
        canonical = match_provider_alias(pname)
        if canonical:
            _register_known(canonical, key_val, f"opencode-auth:{pname}")

    # 4) Existing ~/.gemini/config/free-router.env (respecting DEEPSEEK_API_BASE)
    fr_env = h / ".gemini" / "config" / "free-router.env"
    if fr_env.is_file():
        try:
            kv: dict[str, str] = {}
            for raw in fr_env.read_text(encoding="utf-8", errors="replace").splitlines():
                s = raw.strip()
                if not s or s.startswith("#") or "=" not in s:
                    continue
                k, v = s.split("=", 1)
                kv[k.strip()] = _clean_secret(v)
            fr_ds_base = kv.get("DEEPSEEK_API_BASE", "").lower()
            fr_ds_prov = match_provider_alias(fr_ds_base) if fr_ds_base else None
            for pid, spec in KNOWN_PROVIDERS.items():
                for ev in spec.env_vars:
                    val = kv.get(ev, "")
                    if not val or is_placeholder_key(val):
                        continue
                    if ev == "DEEPSEEK_API_KEY":
                        if fr_ds_prov == "tokenlab" or "tokenlab.amd.com" in fr_ds_base or not fr_ds_base:
                            _register_known("tokenlab", val, f"free-router.env:{ev}")
                        elif fr_ds_prov == "deepseek":
                            _register_known("deepseek", val, f"free-router.env:{ev}")
                        elif fr_ds_prov:
                            _register_known(fr_ds_prov, val, f"free-router.env:{ev}")
                    else:
                        _register_known(pid, val, f"free-router.env:{ev}")
        except Exception:
            pass

    # 5) ~/.dsh/.credentials.yaml
    dsh_path = h / ".dsh" / ".credentials.yaml"
    if dsh_path.is_file():
        try:
            dsh_kv: dict[str, str] = {}
            for raw in dsh_path.read_text(encoding="utf-8", errors="replace").splitlines():
                s = raw.strip()
                if not s or s.startswith("#") or ":" not in s:
                    continue
                k, v = s.split(":", 1)
                dsh_kv[k.strip()] = _clean_secret(v)
            for pid, spec in KNOWN_PROVIDERS.items():
                for ev in spec.env_vars:
                    val = dsh_kv.get(ev, "")
                    if val and not is_placeholder_key(val):
                        _register_known(pid, val, f"dsh:{ev}")
        except Exception:
            pass

    # 6) ~/.config/antigravity/byok-secrets.json
    byok_path = h / ".config" / "antigravity" / "byok-secrets.json"
    if byok_path.is_file():
        try:
            known_byok: dict[str, tuple[str, str]] = {}
            custom_byok: dict[str, tuple[str, str, str]] = {}
            _scan_byok_object(json.loads(byok_path.read_text(encoding="utf-8", errors="replace")), known_byok, custom_byok)
            for pid, (kval, uval) in known_byok.items():
                _register_known(pid, kval, "byok-secrets.json", base_url=uval)
            for cid, (cname, curl, ckey) in custom_byok.items():
                _register_custom(cid, cname, curl, ckey, "byok-secrets.json")
        except Exception:
            pass

    # 7) ~/.codex/auth.json (e.g. OPENAI_API_KEY)
    codex_auth = h / ".codex" / "auth.json"
    if codex_auth.is_file():
        try:
            cdata = json.loads(codex_auth.read_text(encoding="utf-8", errors="replace"))
            if isinstance(cdata, dict):
                oai = _clean_secret(cdata.get("OPENAI_API_KEY") or cdata.get("api_key"))
                if oai and not is_placeholder_key(oai):
                    _register_known("openai", oai, "codex:auth.json")
        except Exception:
            pass

    # 8) Local model servers (Ollama / LM Studio)
    if probe_local:
        ollama_host = str(env_map.get("OLLAMA_HOST") or "http://127.0.0.1:11434").strip().rstrip("/")
        if not ollama_host.startswith(("http://", "https://")):
            ollama_host = f"http://{ollama_host}"
        ollama_base = ollama_host if ollama_host.endswith("/v1") else f"{ollama_host}/v1"
        if "ollama" not in found and _probe_local_server(ollama_base):
            _register_known("ollama", "ollama", "local-probe", base_url=ollama_base)

        lms_host = str(env_map.get("LMSTUDIO_HOST") or "http://127.0.0.1:1234").strip().rstrip("/")
        if not lms_host.startswith(("http://", "https://")):
            lms_host = f"http://{lms_host}"
        lms_base = lms_host if lms_host.endswith("/v1") else f"{lms_host}/v1"
        if "lmstudio" not in found and _probe_local_server(lms_base):
            _register_known("lmstudio", "lm-studio", "local-probe", base_url=lms_base)

    return found


def discover_local_api_keys(
    home: Path | None = None,
    *,
    include_meta: bool = True,
    probe_local: bool = False,
    env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Convenience wrapper returning {canonical_provider_id: api_key}."""
    provs = discover_providers(home=home, probe_local=probe_local, env=env, include_meta=include_meta)
    return {pid: p.api_key for pid, p in provs.items() if p.api_key and not is_placeholder_key(p.api_key)}


# ---------------------------------------------------------------------------
# Live model discovery & intelligent scoring
# ---------------------------------------------------------------------------


def _http_get_models(prov: DiscoveredProvider, timeout: float = 7.0) -> list[dict[str, Any]]:
    url = prov.base_url.rstrip("/") + "/models"
    headers: dict[str, str] = {
        "Accept": "application/json",
        "User-Agent": "free-router-autoconfig/1.0",
    }
    if prov.protocol == "anthropic":
        headers["x-api-key"] = prov.api_key
        headers["anthropic-version"] = "2023-06-01"
    elif prov.api_key and not prov.local_server:
        headers["Authorization"] = f"Bearer {prov.api_key}"
    elif prov.api_key:
        headers["Authorization"] = f"Bearer {prov.api_key}"
    if prov.id == "openrouter" or "openrouter.ai" in prov.base_url:
        headers["HTTP-Referer"] = "https://antigravity.google"
        headers["X-Title"] = "Antigravity free-router"

    req = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = json.loads(resp.read().decode("utf-8", errors="replace"))
    if isinstance(raw, dict):
        items = raw.get("data") or raw.get("models") or []
    elif isinstance(raw, list):
        items = raw
    else:
        items = []
    return [x for x in items if isinstance(x, dict)]


def _normalize_model_id(provider_id: str, raw_id: str) -> str:
    mid = (raw_id or "").strip()
    if provider_id == "gemini" and mid.startswith("models/"):
        mid = mid[len("models/"):]
    try:
        mid = common.normalize_catalog_model_id(provider_id, mid)
    except Exception:
        pass
    return mid


def _parse_price(raw: dict[str, Any]) -> tuple[float, float]:
    pricing = raw.get("pricing")
    if not isinstance(pricing, dict):
        return 0.0, 0.0
    try:
        pin = float(pricing.get("prompt") or pricing.get("input") or 0.0)
        pout = float(pricing.get("completion") or pricing.get("output") or 0.0)
        return pin, pout
    except (TypeError, ValueError):
        return 0.0, 0.0


def _infer_context_window(provider_id: str, model_id: str, raw: dict[str, Any]) -> int:
    for k in ("context_length", "context_window", "max_model_len", "input_token_limit", "max_context_length"):
        val = raw.get(k)
        if isinstance(val, (int, float)) and val >= 4096:
            return int(val)
    top = raw.get("top_provider")
    if isinstance(top, dict) and isinstance(top.get("context_length"), (int, float)) and top["context_length"] >= 4096:
        return int(top["context_length"])
    limit = raw.get("limit")
    if isinstance(limit, dict) and isinstance(limit.get("context"), (int, float)) and limit["context"] >= 4096:
        return int(limit["context"])

    low = model_id.lower()
    if any(t in low for t in ("gemini-2.5", "gemini-2.0", "gemini-3", "gemini-1.5", "gpt-4.1", "deepseek-v4", "muse-ember", "mimo-v2", "qwen4")):
        return 1_000_000
    if any(t in low for t in ("claude-", "o3", "o4", "gpt-5", "gpt-6", "glm-5", "kimi-k", "gemma-4", "qwen3.8", "qwen-3.8", "qwen3-coder")):
        return 200_000
    if provider_id == "routeway":
        return 65_536
    if provider_id == "apinex":
        return 262_144
    return 131_072


def _infer_vision(model_id: str, raw: dict[str, Any]) -> bool:
    arch = raw.get("architecture")
    if isinstance(arch, dict):
        mods = arch.get("input_modalities") or []
        if isinstance(mods, list) and "image" in [str(m).lower() for m in mods]:
            return True
        mod_str = str(arch.get("modality") or "").lower()
        if "image" in mod_str:
            return True
    modalities = raw.get("modalities")
    if isinstance(modalities, dict):
        inp = modalities.get("input") or []
        if isinstance(inp, list) and "image" in [str(m).lower() for m in inp]:
            return True
    return bool(_VISION_RE.search(model_id))


def _is_chat_model(provider_id: str, model_id: str, raw: dict[str, Any]) -> bool:
    if not model_id or len(model_id) > 160:
        return False
    low = model_id.lower()
    if _NON_CHAT_RE.search(low):
        return False
    if raw.get("status") == "deprecated":
        return False
    # Provider-specific filtering
    prov_low = (provider_id or "").strip().lower()
    prov_norm = "infron" if (prov_low == "infron.ai" or prov_low.endswith(".infron.ai")) else prov_low
    if prov_norm == "infron":
        pin, pout = _parse_price(raw)
        return (
            low.endswith(":free")
            and low not in ("free", "infron/free", "infron.ai/free", ":free")
            and not low.startswith((":free", "~"))
            and low.rsplit("/", 1)[-1] not in ("free", ":free")
            and pin == 0.0
            and pout == 0.0
        )
    if provider_id == "routeway":
        return low.endswith(":free")
    if provider_id == "apinex":
        return low.startswith("free/")
    if provider_id == "inferaft":
        return low in common.INFERAFT_DEFAULT_FREE_MODELS
    if provider_id == "openrouter":
        if low.endswith(":free") and low != "openrouter/free" and not low.startswith("~"):
            pin, pout = _parse_price(raw)
            return pin == 0.0 and pout == 0.0
        return low in _OPENROUTER_PAID_ALLOWLIST_DEFAULT
    if provider_id == "opencode-go":
        return low in _live_go_allowlist()
    if provider_id == "gemini":
        return ("gemini" in low or "gemma" in low) and "embedding" not in low and "aqa" not in low
    if provider_id == "openai":
        return any(low.startswith(p) for p in ("gpt-4", "gpt-5", "gpt-6", "o3", "o4", "chatgpt-4o")) and "audio" not in low and "realtime" not in low and "search" not in low
    if provider_id == "anthropic":
        return "claude" in low
    return True


def _heuristic_family_scores(provider_id: str, model_id: str, ctx: int) -> tuple[float, float, float, float]:
    """Return (general, coding, reasoning, agent) scores in [0.30, 0.96] for cold-start ranking."""
    low = model_id.lower()
    gen, cod, rea, agt = 0.56, 0.55, 0.54, 0.54

    # High-strength modern families
    if any(k in low for k in ("deepseek-v4", "claude-opus-4", "claude-opus-5", "claude-sonnet-4", "claude-sonnet-5", "gpt-5", "gpt-6", "gemini-3", "gemini-2.5-pro", "o3", "qwen4-max")):
        gen, cod, rea, agt = 0.88, 0.90, 0.90, 0.88
    elif any(k in low for k in ("deepseek-v3", "deepseek-chat", "deepseek-reasoner", "claude-3-7", "claude-3-5-sonnet", "gpt-4.1", "o4-mini", "gemini-2.5-flash", "glm-5", "kimi-k3", "kimi-k2", "qwen3-coder", "qwen3.8", "qwen-3.8", "qwen4", "muse-ember", "mimo-v2", "devstral", "grok-3", "grok-4")):
        gen, cod, rea, agt = 0.82, 0.84, 0.80, 0.82
    elif any(k in low for k in ("claude-haiku", "claude-3-5-haiku", "gpt-4o", "gemma-4-31b", "gpt-oss-120b", "qwen3-235b", "qwen-3-235b", "mistral-large", "minimax-m3", "minimax-m4", "llama-4", "llama-3.3-70b", "nemotron-3-ultra", "nemotron-3.5-super")):
        gen, cod, rea, agt = 0.77, 0.77, 0.76, 0.75
    elif any(k in low for k in ("qwen3", "qwen-3", "gemma-4", "gemma-3-27b", "glm-4", "mistral-small", "mistral-medium", "codestral", "gpt-oss-20b", "llama-3.1-70b", "nemotron")):
        gen, cod, rea, agt = 0.70, 0.71, 0.68, 0.69

    # Role adjustments
    if "coder" in low or "codestral" in low or "devstral" in low:
        cod = min(0.95, cod + 0.08)
        agt = min(0.93, agt + 0.05)
    if any(k in low for k in ("reasoner", "-r1", "o3", "o4", "thinking", "pro", "max", "opus")):
        rea = min(0.96, rea + 0.07)
    if any(k in low for k in ("nano", "lite", "mini", "8b", "7b", "3b", "1b")):
        gen -= 0.06
        cod -= 0.06
        rea -= 0.07
    if _NO_TOOLS_RE.search(low):
        agt -= 0.25
    if ctx >= 900_000:
        gen = min(0.96, gen + 0.03)
        agt = min(0.95, agt + 0.03)
    if provider_id in ("groq", "cerebras", "sambanova"):
        # Very fast inference, great for ask/analyze/draft; Groq has tight TPM for heavy agent loops
        gen = min(0.94, gen + 0.02)
        if provider_id == "groq":
            agt -= 0.15

    return (
        max(0.25, min(0.96, gen)),
        max(0.25, min(0.96, cod)),
        max(0.25, min(0.96, rea)),
        max(0.20, min(0.96, agt)),
    )


def _build_candidate(
    prov: DiscoveredProvider,
    model_id: str,
    raw: dict[str, Any],
    *,
    live_verified: bool,
    pub_scores: dict[str, dict[str, Any]],
    bench_profiles: dict[str, dict[str, Any]],
) -> ModelCandidate:
    ctx = _infer_context_window(prov.id, model_id, raw)
    vision = _infer_vision(model_id, raw)
    uncensored = bool(_UNCENSORED_RE.search(model_id))
    fast = bool(_FAST_RE.search(model_id)) or prov.id in ("groq", "cerebras", "sambanova")
    tools = not bool(_NO_TOOLS_RE.search(model_id))
    low_id = model_id.lower()

    is_or_paid = prov.id == "openrouter" and not (low_id.endswith(":free") or low_id == "openrouter/free")
    eff_tier = TIER_PAID if is_or_paid else prov.cost_tier
    paid = eff_tier >= TIER_BUDGET

    gen, cod, rea, agt = _heuristic_family_scores(prov.id, model_id, ctx)
    lbl = f"{prov.id}/{model_id}"

    ps = pub_scores.get(lbl) or {}
    if ps.get("matched"):
        gen = 0.45 * gen + 0.55 * float(ps.get("pub_general", gen))
        cod = 0.45 * cod + 0.55 * float(ps.get("pub_coding", cod))
        agt = 0.45 * agt + 0.55 * float(ps.get("pub_agent", agt))

    bp = bench_profiles.get(lbl)
    if bp:
        if bp.get("status") in ("hard_dead", "unhealthy"):
            gen *= 0.25
            cod *= 0.25
            rea *= 0.25
            agt *= 0.25
        else:
            gen = 0.65 * float(bp.get("overall", gen)) + 0.35 * gen
            cod = 0.65 * float(bp.get("coding", cod)) + 0.35 * cod
            rea = 0.65 * float(bp.get("reasoning", rea)) + 0.35 * rea
            agt = 0.65 * float(bp.get("agent", agt)) + 0.35 * agt

    name = str(raw.get("name") or raw.get("display_name") or model_id)
    created = 0
    if isinstance(raw.get("created"), (int, float)):
        created = int(raw["created"])

    pin_val = None
    pout_val = None
    try:
        _pr = common.extract_raw_pricing_per_mtok(raw)
        if _pr is not None:
            pin_val, pout_val = _pr
    except Exception:
        pin_val, pout_val = None, None

    return ModelCandidate(
        provider=prov.id,
        model_id=model_id,
        name=name,
        cost_tier=eff_tier,
        protocol=prov.protocol,
        ctx=ctx,
        vision=vision,
        tools=tools,
        uncensored=uncensored,
        fast=fast,
        paid=paid,
        created=created,
        general_score=gen,
        coding_score=cod,
        reasoning_score=rea,
        agent_score=agt,
        live_verified=live_verified,
        pin=pin_val,
        pout=pout_val,
    )


def _discover_zen_models(opencode_bin: str) -> list[ModelCandidate]:
    """Query `opencode models` for $0 OpenCode Zen free models (if binary is installed)."""
    bin_path = opencode_bin if Path(opencode_bin).is_file() else (shutil.which("opencode") or "")
    if not bin_path:
        return []
    try:
        proc = subprocess.run([bin_path, "models"], capture_output=True, text=True, timeout=12, check=False)
        if proc.returncode != 0:
            return []
    except Exception:
        return []
    zen_prov = DiscoveredProvider(
        id="opencode",
        name="OpenCode Zen",
        base_url="",
        api_key="zen",
        cost_tier=TIER_FREE,
        source="opencode-cli",
        protocol="cli",
    )
    out: list[ModelCandidate] = []
    for raw_line in proc.stdout.splitlines():
        lbl = raw_line.strip()
        if not lbl.startswith("opencode/"):
            continue
        mid = lbl.split("/", 1)[1]
        if not mid.endswith("-free") and mid != "big-pickle":
            continue
        out.append(
            _build_candidate(
                zen_prov,
                mid,
                {"id": mid, "name": mid},
                live_verified=True,
                pub_scores={},
                bench_profiles={},
            )
        )
    return out


def discover_all_models(
    providers: dict[str, DiscoveredProvider],
    *,
    probe_live: bool = True,
    timeout: float = 7.0,
    opencode_bin: str = "",
    home: Path | None = None,
    bench_profiles: dict[str, dict[str, Any]] | None = None,
) -> tuple[list[ModelCandidate], dict[str, str]]:
    """Fetch & normalize live models across all discovered providers in parallel.

    Falls back cleanly to existing opencode.json models or curated provider defaults when offline.
    """
    pub_cache: dict[str, Any] = {}
    if bench_profiles is None:
        bench_profiles = _load_bench_profiles(home)
    try:
        import benchmarks as ds_benchmarks
        if ds_benchmarks.CACHE_PATH.is_file():
            pub_cache = json.loads(ds_benchmarks.CACHE_PATH.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        pass

    raw_by_prov: dict[str, tuple[list[dict[str, Any]], bool]] = {}
    probe_errors: dict[str, str] = {}

    http_provs = [p for p in providers.values() if p.protocol in ("openai", "anthropic") and p.base_url]
    if probe_live and http_provs:
        with ThreadPoolExecutor(max_workers=min(10, len(http_provs))) as pool:
            futs = {pool.submit(_http_get_models, p, timeout): p for p in http_provs}
            for fut in as_completed(futs):
                p = futs[fut]
                try:
                    items = fut.result()
                    if items:
                        raw_by_prov[p.id] = (items, True)
                    else:
                        probe_errors[p.id] = "empty /models response"
                except Exception as exc:
                    probe_errors[p.id] = str(exc)[:120]

    # Collect raw candidate ids first for a single batch public-benchmark lookup
    prelim: list[tuple[DiscoveredProvider, str, dict[str, Any], bool]] = []
    cp_selection_limits: dict[str, int] = {}
    for p in http_provs:
        items, live = raw_by_prov.get(p.id, ([], False))
        seen_ids: set[str] = set()

        # Credit-pool priced providers (e.g. vercel) use quality-per-dollar selection
        # instead of strict zero_price filtering.
        is_cp_priced = False
        selected_ids: set[str] | None = None
        try:
            pol = common.get_provider_policy(p.id, None)
            is_cp_priced = common.is_credit_pool_provider(p.id, None) and bool(pol.get("require_priced_catalog"))
        except Exception:
            is_cp_priced = False
        if is_cp_priced and items:
            raw_map = {}
            for item in items:
                raw_id = str(item.get("id") or item.get("name") or "")
                if raw_id:
                    raw_map[raw_id] = item
            _pricing_mod = pricing if pricing is not None else ds_pricing
            if _pricing_mod is not None:
                try:
                    selection_limit = max(12, p.max_registered_models * 2)
                    selected = _pricing_mod.select_credit_pool_candidates(
                        p.id,
                        raw_map,
                        oc_provider=None,
                        public_cache=pub_cache,
                        max_candidates=selection_limit,
                    )
                    selected_ids = set()
                    for c in (selected or []):
                        if not isinstance(c, dict):
                            continue
                        sid = c.get("model_id")
                        if sid:
                            selected_ids.add(_normalize_model_id(p.id, str(sid)))
                            selected_ids.add(str(sid))
                    if selected_ids:
                        cp_selection_limits[p.id] = selection_limit
                except Exception:
                    selected_ids = None

        if items:
            for item in items:
                mid = _normalize_model_id(p.id, str(item.get("id") or item.get("name") or ""))
                if not mid or mid in seen_ids:
                    continue
                if not _is_chat_model(p.id, mid, item):
                    continue
                if is_cp_priced and selected_ids is not None and mid not in selected_ids:
                    continue
                # Respect free/zero-price/custom provider filtering so paid models
                # on requesty/vercel (and custom free providers) are never picked up.
                try:
                    pol = common.get_provider_policy(p.id, None)
                    free_mode = str(pol.get("free_mode") or "").strip().lower()
                except Exception:
                    free_mode = ""
                if (
                    free_mode == "zero_price"
                    or p.id in getattr(common, "ZERO_PRICE_FREE_PROVIDERS", ())
                    or common.is_custom_free_provider(p.id, None)
                ):
                    try:
                        if not common.is_catalog_entry_free(p.id, mid, item):
                            continue
                    except Exception:
                        pass
                seen_ids.add(mid)
                prelim.append((p, mid, item, True))
        # Fall back to existing models in opencode.json, or curated defaults, if live probe yielded nothing
        if not seen_ids and p.existing_models:
            for mid, mcfg in p.existing_models.items():
                if not isinstance(mcfg, dict) or mcfg.get("status") == "deprecated":
                    continue
                if not _is_chat_model(p.id, mid, mcfg):
                    continue
                try:
                    pol = common.get_provider_policy(p.id, None)
                    free_mode = str(pol.get("free_mode") or "").strip().lower()
                except Exception:
                    free_mode = ""
                if (
                    free_mode == "zero_price"
                    or p.id in getattr(common, "ZERO_PRICE_FREE_PROVIDERS", ())
                    or common.is_custom_free_provider(p.id, None)
                ):
                    try:
                        if not common.is_catalog_entry_free(p.id, mid, mcfg):
                            continue
                    except Exception:
                        pass
                seen_ids.add(mid)
                prelim.append((p, mid, mcfg, False))
        if not seen_ids:
            spec = KNOWN_PROVIDERS.get(p.id)
            if spec and spec.fallback_models:
                for fb in spec.fallback_models:
                    mid = str(fb["id"])
                    if mid not in seen_ids:
                        seen_ids.add(mid)
                        prelim.append((p, mid, dict(fb), False))

    pub_scores: dict[str, dict[str, Any]] = {}
    if pub_cache and prelim:
        try:
            import benchmarks as ds_benchmarks
            pub_scores = ds_benchmarks.lookup_public_scores([f"{p.id}/{mid}" for p, mid, _, _ in prelim], cache=pub_cache)
        except Exception:
            pub_scores = {}

    candidates: list[ModelCandidate] = []
    # Cap per-provider candidates to the strongest models so huge catalogs (NVIDIA/OpenAI/Together) stay crisp
    per_prov_buckets: dict[str, list[ModelCandidate]] = {}
    for p, mid, raw, live in prelim:
        cand = _build_candidate(p, mid, raw, live_verified=live, pub_scores=pub_scores, bench_profiles=bench_profiles)
        per_prov_buckets.setdefault(p.id, []).append(cand)

    for pid, bucket in per_prov_buckets.items():
        p = providers[pid]
        bucket.sort(
            key=lambda c: (
                c.cost_tier,
                c.uncensored,
                -(0.45 * c.coding_score + 0.35 * c.general_score + 0.20 * c.reasoning_score),
                -c.ctx,
                -c.created,
            )
        )
        # Keep existing registered models + top N newly discovered models
        keep_limit = max(p.max_registered_models, len(p.existing_models))
        if pid in cp_selection_limits:
            keep_limit = max(keep_limit, cp_selection_limits[pid])
        kept = bucket[:keep_limit]
        # Ensure at least one fast/cheap & one vision model from this provider if available
        kept_ids = {c.model_id for c in kept}
        for pred in (lambda c: c.fast and not c.uncensored, lambda c: c.vision and not c.uncensored):
            for c in bucket:
                if pred(c) and c.model_id not in kept_ids:
                    kept.append(c)
                    kept_ids.add(c.model_id)
                    break
        candidates.extend(kept)

    if probe_live and (opencode_bin or shutil.which("opencode")):
        candidates.extend(_discover_zen_models(opencode_bin))

    go_models_live = go_sync.load_go_models(refresh=bool(probe_live))
    if go_models_live and "opencode-go" in providers:
        existing_go = {c.model_id for c in candidates if c.provider == "opencode-go"}
        go_prov = providers["opencode-go"]
        for mid, meta in sorted(go_models_live.items()):
            if mid in existing_go or not isinstance(meta, dict):
                continue
            if not go_sync.go_is_sync_eligible(str(mid), meta):
                continue
            raw = {
                "id": mid,
                "name": meta.get("name") or mid,
                "limit": {"context": int(meta.get("ctx") or 0), "output": int(meta.get("max_out") or 16384)},
                "vision": bool(meta.get("vision")),
                "tools": bool(meta.get("tools")),
            }
            candidates.append(
                _build_candidate(
                    go_prov,
                    str(mid),
                    raw,
                    live_verified=True,
                    pub_scores=pub_scores,
                    bench_profiles=bench_profiles,
                )
            )

    oc_data_for_peers: dict[str, Any] | None = None
    if home is not None:
        oc_peer_path = home / ".config" / "opencode" / "opencode.json"
        if oc_peer_path.is_file():
            try:
                oc_data_for_peers = json.loads(oc_peer_path.read_text(encoding="utf-8"))
            except Exception:
                oc_data_for_peers = None
    cand_meta, cand_peers = versions.build_supersede_bundle(
        opencode_data=oc_data_for_peers,
        go_models=go_models_live if isinstance(go_models_live, dict) else None,
        candidates=candidates,
        extra_labels=[c.label for c in candidates],
    )
    kept_labels = set(
        versions.drop_superseded_versions(
            [c.label for c in candidates],
            profiles=bench_profiles,
            metadata=cand_meta,
            peers=cand_peers,
        )
    )
    candidates = [c for c in candidates if c.label in kept_labels]

    return candidates, probe_errors


# ---------------------------------------------------------------------------
# Ranking, chain synthesis, and config integration
# ---------------------------------------------------------------------------


def _rank_for_task(
    cands: list[ModelCandidate],
    task: str,
    *,
    prefer_cheap_paid: bool = True,
) -> list[ModelCandidate]:
    """Rank candidates by cost tier first (free/local/free-tier/sub > budget > paid), then task fit + diversity."""
    def _task_score(c: ModelCandidate) -> float:
        if task == "ask":
            return 0.45 * c.reasoning_score + 0.35 * c.general_score + 0.20 * c.coding_score
        if task == "draft":
            return 0.60 * c.coding_score + 0.25 * c.general_score + 0.15 * c.reasoning_score
        if task == "analyze":
            return 0.50 * c.general_score + 0.30 * c.coding_score + (0.12 if c.fast else 0.0)
        if task == "mega":
            ctx_bonus = 0.20 if c.ctx >= 900_000 else (0.10 if c.ctx >= 200_000 else 0.0)
            return 0.50 * c.general_score + 0.30 * c.coding_score + ctx_bonus
        if task == "agent":
            return 0.50 * c.agent_score + 0.35 * c.coding_score + 0.15 * c.general_score
        if task == "architect":
            return 0.50 * c.reasoning_score + 0.40 * c.coding_score + 0.10 * c.general_score
        if task == "vision":
            return (0.35 if c.vision else 0.0) + 0.40 * c.coding_score + 0.25 * c.general_score
        if task == "fast":
            return (0.25 if c.fast else 0.0) + 0.45 * c.general_score + 0.30 * c.coding_score
        return 0.50 * c.general_score + 0.50 * c.coding_score

    def _tier_bucket(c: ModelCandidate) -> int:
        # Group all zero-cost options (free, local, free_tier) together so best quality wins across them
        if c.cost_tier <= TIER_FREE_TIER:
            return 0
        if c.provider == "opencode-go" and common.is_go_off_quota(c.label):
            return 0
        if c.cost_tier == TIER_SUBSCRIPTION:
            return 1
        if c.cost_tier == TIER_BUDGET:
            return 2
        return 3

    def _cheap_bonus(c: ModelCandidate) -> float:
        if not prefer_cheap_paid or c.cost_tier < TIER_BUDGET:
            return 0.0
        # For automatic free-router chains when only paid keys exist, prefer mini/flash/haiku/chat over expensive opus/o3
        low = c.model_id.lower()
        if any(k in low for k in ("mini", "nano", "flash", "haiku", "lite", "small", "deepseek-chat")):
            return 0.14
        if any(k in low for k in ("opus", "o1-pro", "gpt-5-pro")):
            return -0.15
        return 0.0

    ordered = sorted(
        cands,
        key=lambda c: (
            _tier_bucket(c),
            c.uncensored,
            -(_task_score(c) + _cheap_bonus(c)),
            -c.ctx,
            c.label,
        ),
    )

    # Provider diversity: spread top window so one rate-limited provider doesn't monopolize the top slots
    out: list[ModelCandidate] = []
    deferred: list[ModelCandidate] = []
    prov_counts: dict[str, int] = {}
    for c in ordered:
        cap = 2 if len(out) < 8 else 4
        if prov_counts.get(c.provider, 0) < cap:
            out.append(c)
            prov_counts[c.provider] = prov_counts.get(c.provider, 0) + 1
        else:
            deferred.append(c)
    out.extend(deferred)
    return out


def _model_entry_for_opencode(c: ModelCandidate) -> dict[str, Any]:
    entry: dict[str, Any] = {"name": c.name}
    if c.ctx:
        entry["limit"] = {"context": c.ctx, "output": min(65_536, max(8192, c.ctx // 8))}
    if c.vision:
        entry["modalities"] = {"input": ["text", "image"], "output": ["text"]}
    try:
        is_cp = common.is_credit_pool_provider(c.provider, None)
        is_zero = c.provider in getattr(common, "ZERO_PRICE_FREE_PROVIDERS", ()) or str(
            common.get_provider_policy(c.provider, None).get("free_mode") or ""
        ).strip().lower() == "zero_price"
    except Exception:
        is_cp = False
        is_zero = False
    if (is_cp or is_zero) and c.pin is not None and c.pout is not None:
        entry["cost"] = {"input": round(c.pin, 4), "output": round(c.pout, 4)}
    return entry


def _bench_history_path(home: Path | None = None) -> Path:
    h = home if home is not None else Path.home()
    return h / ".gemini" / "config" / "free-router" / "bench-history.json"


def _load_bench_profiles(home: Path | None = None) -> dict[str, Any]:
    """Rolling bench profiles; honors ``home`` for tests while ``load_history`` stays mockable."""
    try:
        import optimize as ds_optimize

        hist_path = _bench_history_path(home)
        if home is not None and home != Path.home() and hist_path.is_file():
            history = ds_optimize.load_history(hist_path)
        else:
            history = ds_optimize.load_history()
        profiles = ds_optimize.compute_rolling_profiles(history)
        return profiles if isinstance(profiles, dict) else {}
    except Exception:
        return {}


def _merge_chain_profiles(home: Path | None = None) -> dict[str, Any]:
    return _load_bench_profiles(home)


def _merge_chain(
    existing: list[str],
    recommended: list[str],
    configured_providers: set[str],
    *,
    force_rewire: bool = False,
    limit: int = 24,
    known_providers: set[str] | None = None,
    profiles: dict[str, Any] | None = None,
    supersede_meta: dict[str, Any] | None = None,
    supersede_peers: list[str] | None = None,
) -> list[str]:
    """Preserve already-working configured entries in order, drop unconfigured ones, and integrate newly discovered providers."""
    if not recommended and not existing:
        return []
    chain_meta = supersede_meta if supersede_meta is not None else versions.load_go_supersede_metadata()
    chain_peers = supersede_peers
    chain_profiles = profiles if profiles is not None else _merge_chain_profiles(None)

    def _drop(items: list[str]) -> list[str]:
        return versions.drop_superseded_versions(
            items,
            metadata=chain_meta,
            profiles=chain_profiles,
            peers=chain_peers,
        )

    if force_rewire:
        return _drop(recommended[:limit])

    kept: list[str] = []
    seen: set[str] = set()
    kept_providers: set[str] = set()
    for lbl in existing:
        prov = lbl.split("/", 1)[0] if "/" in lbl else ""
        if prov in configured_providers and lbl not in seen:
            kept.append(lbl)
            seen.add(lbl)
            kept_providers.add(prov)

    if not kept:
        return _drop(recommended[:limit])

    # Only integrate recommendations from NEWLY configured providers not already represented
    # across the user's existing chains (or this chain if known_providers is unset),
    # so existing finely-tuned per-chain model selections are never churned unnecessarily.
    already_known = known_providers if known_providers is not None else kept_providers
    for lbl in recommended:
        prov = lbl.split("/", 1)[0] if "/" in lbl else ""
        if prov and prov not in already_known and lbl not in seen and len(kept) < limit:
            kept.append(lbl)
            seen.add(lbl)
    return _drop(kept)


def run_autoconfig(
    home: Path | None = None,
    *,
    dry_run: bool = False,
    probe_live: bool = True,
    probe_local: bool = True,
    include_paid_fallback: bool = False,
    force_rewire: bool = False,
    env: Mapping[str, str] | None = None,
    timeout: float = 7.0,
) -> dict[str, Any]:
    """End-to-end automatic provider & model configuration for `opencode.json` and `free-router.env`."""
    h = home if home is not None else Path.home()
    if not dry_run:
        lock_path = h / ".gemini" / "config" / "free-router" / ".maintenance.lock"
        with common.maintenance_lock(lock_path=lock_path, shared=False):
            return _run_autoconfig_impl(
                h,
                dry_run=False,
                probe_live=probe_live,
                probe_local=probe_local,
                include_paid_fallback=include_paid_fallback,
                force_rewire=force_rewire,
                env=env,
                timeout=timeout,
            )
    return _run_autoconfig_impl(
        h,
        dry_run=True,
        probe_live=probe_live,
        probe_local=probe_local,
        include_paid_fallback=include_paid_fallback,
        force_rewire=force_rewire,
        env=env,
        timeout=timeout,
    )


def _run_autoconfig_impl(
    h: Path,
    *,
    dry_run: bool = False,
    probe_live: bool = True,
    probe_local: bool = True,
    include_paid_fallback: bool = False,
    force_rewire: bool = False,
    env: Mapping[str, str] | None = None,
    timeout: float = 7.0,
) -> dict[str, Any]:
    env_map = os.environ if env is None else env
    include_paid = include_paid_fallback or str(env_map.get("FREE_ROUTER_INCLUDE_PAID_FALLBACK", "")).strip().lower() in ("1", "true", "yes")
    bench_profiles = _load_bench_profiles(h)

    oc_path = h / ".config" / "opencode" / "opencode.json"
    fr_env_path = h / ".gemini" / "config" / "free-router.env"
    oc_bin = str(h / ".local" / "bin" / "opencode")

    providers = discover_providers(home=h, probe_local=probe_local, env=env_map, include_meta=False)
    candidates, probe_errors = discover_all_models(
        providers,
        probe_live=probe_live,
        timeout=timeout,
        opencode_bin=oc_bin if probe_live else "",
        home=h,
        bench_profiles=bench_profiles,
    )

    configured_providers = set(providers.keys())
    if any(c.provider == "opencode" for c in candidates) or (not probe_live and Path(oc_bin).is_file()):
        configured_providers.add("opencode")

    changes: list[str] = []
    summary: dict[str, Any] = {
        "discovered_providers": {
            pid: {"source": p.source, "cost_tier": p.cost_tier, "base_url": p.base_url, "custom": p.custom}
            for pid, p in sorted(providers.items())
        },
        "models_count": len(candidates),
        "probe_errors": probe_errors,
        "changes": changes,
    }

    if not candidates:
        return summary

    oc_data_for_bundle: dict[str, Any] = {}
    if oc_path.is_file():
        try:
            oc_data_for_bundle = json.loads(oc_path.read_text(encoding="utf-8"))
        except Exception:
            oc_data_for_bundle = {}

    # Partition HTTP candidates vs OpenCode CLI candidates
    go_models_cfg = go_sync.load_go_models(refresh=False)
    supersede_meta, supersede_peers = versions.build_supersede_bundle(
        opencode_data=oc_data_for_bundle,
        go_models=go_models_cfg if isinstance(go_models_cfg, dict) else None,
        candidates=candidates,
        extra_labels=[c.label for c in candidates],
    )
    http_cands = []
    for c in candidates:
        if c.protocol not in ("openai", "anthropic"):
            continue
        if c.provider == "opencode-go":
            meta = go_models_cfg.get(c.model_id) if isinstance(go_models_cfg, dict) else None
            if isinstance(meta, dict) and not go_sync.go_supports_http_chat(meta):
                continue
        http_cands.append(c)
    clean_http = [c for c in http_cands if not c.uncensored] or http_cands

    free_or_sub_http = [c for c in clean_http if c.cost_tier <= TIER_SUBSCRIPTION]
    budget_http = [c for c in clean_http if c.cost_tier == TIER_BUDGET]
    paid_http = [c for c in clean_http if c.cost_tier == TIER_PAID]

    # Decide automatic free-router HTTP pools with strict spend safety:
    # - If user has ANY free/local/free-tier/subscription providers, NEVER put paid-per-token providers in *_PRIMARY.
    # - If user has ONLY budget/paid providers, gracefully wire them (preferring mini/flash/haiku/chat) so everything works!
    if free_or_sub_http:
        # Quota-consuming Go models stay in fallback chains; *_PRIMARY keeps 0%-quota/free first.
        primary_source = [
            c for c in free_or_sub_http
            if c.provider != "opencode-go"
            or go_sync.go_is_off_quota((go_models_cfg or {}).get(c.model_id) or {})
            or (not go_models_cfg and common.is_go_off_quota(c.label))
        ] or [c for c in free_or_sub_http if c.provider != "opencode-go"] or free_or_sub_http
        fallback_source = list(free_or_sub_http) + list(budget_http)
        if include_paid:
            fallback_source.extend(paid_http)
        else:
            # Keep ultra-cheap OpenRouter allowlist in fallback tail if OpenRouter is configured
            fallback_source.extend([c for c in paid_http if c.provider == "openrouter"])
    else:
        primary_source = list(budget_http) + list(paid_http)
        fallback_source = list(primary_source)
        if primary_source:
            changes.append(
                "INFO no $0 provider keys detected; auto-configuring free-router with available budget/paid providers "
                f"({', '.join(sorted({c.provider for c in primary_source}))})"
            )

    mega_primary_src = [c for c in primary_source if c.ctx >= 200_000] or primary_source
    mega_fallback_src = [c for c in fallback_source if c.ctx >= 200_000] or fallback_source

    ask_prim = [c.label for c in _rank_for_task(primary_source, "ask")[:12]]
    ask_all = [c.label for c in _rank_for_task(fallback_source, "ask")[:28]]
    draft_prim = [c.label for c in _rank_for_task(primary_source, "draft")[:12]]
    draft_all = [c.label for c in _rank_for_task(fallback_source, "draft")[:28]]
    analyze_prim = [c.label for c in _rank_for_task(primary_source, "analyze")[:12]]
    analyze_all = [c.label for c in _rank_for_task(fallback_source, "analyze")[:28]]
    mega_prim = [c.label for c in _rank_for_task(mega_primary_src, "mega")[:8]]
    mega_all = [c.label for c in _rank_for_task(mega_fallback_src, "mega")[:20]]
    fb_all = [c.label for c in _rank_for_task(fallback_source, "analyze")[:24]]

    # OpenCode CLI / Agent pools (prefer tool-capable models; avoid tiny-TPM groq/routeway if alternatives exist)
    oc_clean = [c for c in candidates if not c.uncensored and c.tools] or [c for c in candidates if not c.uncensored] or candidates
    oc_non_groq = [c for c in oc_clean if c.provider not in ("groq", "routeway")] or oc_clean
    oc_free_sub = [c for c in oc_non_groq if c.cost_tier <= TIER_SUBSCRIPTION]
    oc_prim_src = oc_free_sub or oc_non_groq
    oc_fb_src = list(oc_prim_src) + [c for c in oc_non_groq if c not in oc_prim_src and (include_paid or not oc_free_sub or c.cost_tier <= TIER_BUDGET or c.provider == "openrouter")]

    oc_prim = [c.label for c in _rank_for_task(oc_prim_src, "agent")[:10]]
    oc_fb = [c.label for c in _rank_for_task(oc_fb_src, "agent") if c.label not in oc_prim][:24]

    # --- 1) Update ~/.config/opencode/opencode.json ---
    if oc_path.is_file():
        try:
            oc_data = json.loads(oc_path.read_text(encoding="utf-8"))
        except Exception:
            oc_data = None

        if isinstance(oc_data, dict):
            oc_changed = False
            prov_block = oc_data.setdefault("provider", {})
            if not isinstance(prov_block, dict):
                prov_block = {}
                oc_data["provider"] = prov_block

            # Group candidates by provider for registration
            by_prov: dict[str, list[ModelCandidate]] = {}
            for c in candidates:
                if c.provider != "opencode":
                    by_prov.setdefault(c.provider, []).append(c)

            for pid, p in sorted(providers.items()):
                if p.protocol == "meta" or pid == "opencode-go":
                    # OpenCode Go is a built-in OpenCode CLI provider (auth via opencode auth / env), not custom provider block
                    continue
                p_models = by_prov.get(pid, [])
                existing_entry = prov_block.get(pid)
                if not isinstance(existing_entry, dict):
                    # Register newly discovered external/local provider automatically!
                    if not p_models:
                        continue
                    prov_block[pid] = {
                        "npm": p.npm,
                        "name": p.name,
                        "options": {
                            "baseURL": p.base_url,
                            "apiKey": p.api_key,
                        },
                        "models": {c.model_id: _model_entry_for_opencode(c) for c in p_models[: p.max_registered_models]},
                    }
                    oc_changed = True
                    changes.append(f"ADD opencode.json provider.{pid} ({len(p_models[:p.max_registered_models])} models via {p.source})")
                else:
                    opts = existing_entry.setdefault("options", {})
                    if isinstance(opts, dict) and is_placeholder_key(opts.get("apiKey")) and not is_placeholder_key(p.api_key):
                        opts["apiKey"] = p.api_key
                        oc_changed = True
                        changes.append(f"WIRE opencode.json provider.{pid}.options.apiKey ({p.source})")
                    models_dict = existing_entry.setdefault("models", {})
                    if isinstance(models_dict, dict):
                        active_existing = [k for k, v in models_dict.items() if isinstance(v, dict) and v.get("status") != "deprecated"]
                        if not active_existing and p_models:
                            for c in p_models[: p.max_registered_models]:
                                models_dict[c.model_id] = _model_entry_for_opencode(c)
                            oc_changed = True
                            changes.append(f"POPULATE opencode.json provider.{pid}.models ({len(p_models[:p.max_registered_models])} live models)")

            # Helper: is a model label backed by a configured provider on this machine?
            def _is_model_usable(lbl: str) -> bool:
                if not lbl or "/" not in lbl:
                    return False
                pr = lbl.split("/", 1)[0]
                return pr in configured_providers

            # Role-specific candidate selection for OpenCode default model & agents
            all_oc_usable = [c for c in oc_non_groq]
            prefer_free_first = bool(oc_free_sub)

            def _pick_role(role: str) -> str | None:
                if role == "uncensored":
                    unc = [c for c in candidates if c.uncensored]
                    if unc:
                        return _rank_for_task(unc, "agent", prefer_cheap_paid=False)[0].label
                    ranked = _rank_for_task(oc_prim_src, "agent")
                    return ranked[0].label if ranked else None
                if role in ("architect", "reviewer"):
                    # For architect/reviewer, pick strongest reasoning/coding model across ALL available providers
                    # (if user has subscription/free strong models, still prefer them unless only paid exist)
                    pool = all_oc_usable
                    ranked = sorted(
                        pool,
                        key=lambda c: (
                            0 if (prefer_free_first and c.cost_tier <= TIER_SUBSCRIPTION) else (1 if prefer_free_first else 0),
                            -(0.50 * c.reasoning_score + 0.40 * c.coding_score + 0.10 * c.general_score),
                            -c.ctx,
                        ),
                    )
                    return ranked[0].label if ranked else None
                if role in ("mega", "summarizer"):
                    pool = [c for c in oc_prim_src if c.ctx >= 200_000] or oc_prim_src
                    ranked = _rank_for_task(pool, "mega")
                    return ranked[0].label if ranked else None
                if role == "vision":
                    pool = [c for c in oc_prim_src if c.vision] or [c for c in all_oc_usable if c.vision] or oc_prim_src
                    ranked = _rank_for_task(pool, "vision")
                    return ranked[0].label if ranked else None
                if role == "fast":
                    pool = [c for c in oc_clean if c.fast and (not prefer_free_first or c.cost_tier <= TIER_SUBSCRIPTION)] or oc_prim_src
                    ranked = _rank_for_task(pool, "fast")
                    return ranked[0].label if ranked else None
                if role in ("boss", "worker", "general", "explore", "compaction", "default"):
                    ranked = _rank_for_task(oc_prim_src, "agent")
                    return ranked[0].label if ranked else None
                return None

            # Top-level default `model`
            cur_top = str(oc_data.get("model") or "")
            if force_rewire or not _is_model_usable(cur_top):
                rep = _pick_role("default")
                if rep and rep != cur_top:
                    oc_data["model"] = rep
                    oc_changed = True
                    changes.append(f"AUTO opencode.json model: {cur_top or '(empty)'} -> {rep}")

            # Each agent role in `agents`
            agents = oc_data.get("agents")
            if isinstance(agents, dict):
                for role, acfg in agents.items():
                    if not isinstance(acfg, dict) or "model" not in acfg:
                        continue
                    cur = str(acfg.get("model") or "")
                    if force_rewire or not _is_model_usable(cur):
                        rep = _pick_role(role)
                        if rep and rep != cur:
                            acfg["model"] = rep
                            oc_changed = True
                            changes.append(f"AUTO opencode.json agents.{role}: {cur or '(empty)'} -> {rep}")

            # Refusal-fallback plugin chain (if configured)
            plugins = oc_data.get("plugins")
            if isinstance(plugins, list):
                unc_labels = [c.label for c in _rank_for_task([c for c in candidates if c.uncensored], "agent")[:6]]
                for plug in plugins:
                    if isinstance(plug, dict) and "refusal-fallback" in str(plug.get("package") or ""):
                        opts = plug.get("options")
                        if isinstance(opts, dict) and isinstance(opts.get("chain"), list):
                            cur_chain = [str(x) for x in opts["chain"]]
                            usable_cur = [x for x in cur_chain if _is_model_usable(x)]
                            if not usable_cur and unc_labels:
                                opts["chain"] = unc_labels
                                oc_changed = True
                                changes.append(f"AUTO opencode.json refusal-fallback chain -> {len(unc_labels)} models")
                            elif usable_cur != cur_chain and usable_cur:
                                opts["chain"] = usable_cur + [x for x in unc_labels if x not in usable_cur]
                                oc_changed = True
                                changes.append(f"PRUNE opencode.json refusal-fallback chain -> {len(opts['chain'])} configured models")

            if oc_changed and not dry_run:
                common.atomic_write_json(oc_path, oc_data, mode=0o600)

            routes_path = h / ".config" / "opencode" / "plugins" / "subagent-model-guard" / "routes.ts"
            route_notes = routes_sync.align_routes_with_opencode(
                oc_data,
                routes_paths=[routes_path],
                dry_run=dry_run,
                home=h,
            )
            changes.extend(route_notes)

    # --- 2) Update ~/.gemini/config/free-router.env ---
    if fr_env_path.is_file():
        env_lines = fr_env_path.read_text(encoding="utf-8", errors="replace").splitlines()
        env_kv: dict[str, str] = {}
        for raw in env_lines:
            s = raw.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k, v = s.split("=", 1)
            env_kv[k.strip()] = v.strip()

        desired_chains: dict[str, list[str]] = {
            "DEEPSEEK_ASK_PRIMARY": ask_prim,
            "DEEPSEEK_ASK_MODELS": ask_all,
            "DEEPSEEK_DRAFT_PRIMARY": draft_prim,
            "DEEPSEEK_DRAFT_MODELS": draft_all,
            "DEEPSEEK_ANALYZE_PRIMARY": analyze_prim,
            "DEEPSEEK_ANALYZE_MODELS": analyze_all,
            "DEEPSEEK_ANALYZE_MEGA_PRIMARY": mega_prim,
            "DEEPSEEK_ANALYZE_MEGA_MODELS": mega_all,
            "DEEPSEEK_FALLBACKS": fb_all,
            "OPENCODE_MODEL": oc_prim[:1],
            "OPENCODE_PRIMARY_MODELS": oc_prim,
            "OPENCODE_FALLBACK_MODELS": oc_fb,
        }

        # Load dsh credentials map so valid `dsh:<VAR>` references in free-router.env are preserved
        dsh_kv: dict[str, str] = {}
        dsh_path = h / ".dsh" / ".credentials.yaml"
        if dsh_path.is_file():
            try:
                for raw in dsh_path.read_text(encoding="utf-8", errors="replace").splitlines():
                    s = raw.strip()
                    if not s or s.startswith("#") or ":" not in s:
                        continue
                    k, v = s.split(":", 1)
                    dsh_kv[k.strip()] = _clean_secret(v)
            except Exception:
                pass

        def _is_env_key_configured(raw_val: str) -> bool:
            v = _clean_secret(raw_val)
            if v.startswith("dsh:"):
                ref = v[4:].strip()
                return bool(ref) and not is_placeholder_key(dsh_kv.get(ref, ""))
            return not is_placeholder_key(v)

        existing_env_providers: set[str] = set()
        for ck in desired_chains:
            for item in env_kv.get(ck, "").split(","):
                tok = item.strip()
                if "/" in tok:
                    existing_env_providers.add(tok.split("/", 1)[0])

        # Pick default primary HTTP endpoint if DEEPSEEK_API_KEY is unconfigured/placeholder
        top_http_cand: ModelCandidate | None = None
        if ask_prim:
            top_lbl = ask_prim[0]
            for c in http_cands:
                if c.label == top_lbl:
                    top_http_cand = c
                    break
        need_primary_endpoint = not _is_env_key_configured(env_kv.get("DEEPSEEK_API_KEY", "")) and top_http_cand is not None

        env_changed = False
        new_lines: list[str] = []
        seen_keys: set[str] = set()

        excluded_go_primaries: set[str] = set()
        raw_demoted = env_kv.get("DEEPSEEK_DEMOTED_MODELS", "")
        if raw_demoted:
            excluded_go_primaries |= {x.strip() for x in raw_demoted.split(",") if x.strip()}
        try:
            import router as _ds_router
            import symbiosis as _ds_symbiosis
            rstate_path = h / ".gemini" / "config" / "free-router" / "router-state.json"
            if rstate_path.is_file():
                rh = _ds_router.get_runtime_health(window_days=3, state_path=rstate_path)
                excluded_go_primaries |= set(_ds_symbiosis.apply_runtime_reliability({}, rh).keys())
            dem_path = h / ".gemini" / "config" / "free-router" / "model-demotions.json"
            if dem_path.is_file():
                excluded_go_primaries |= _ds_symbiosis.parse_demoted_models(
                    env_kv, state_path=dem_path, persist=False
                )
        except Exception:
            pass

        for raw in env_lines:
            s = raw.strip()
            if not s or s.startswith("#") or "=" not in raw:
                new_lines.append(raw)
                continue
            k, v = raw.split("=", 1)
            key = k.strip()
            val = v.strip()
            seen_keys.add(key)

            if need_primary_endpoint and top_http_cand is not None:
                p_top = providers.get(top_http_cand.provider)
                if p_top:
                    if key == "DEEPSEEK_API_BASE":
                        new_lines.append(f"DEEPSEEK_API_BASE={p_top.base_url}")
                        if val != p_top.base_url:
                            env_changed = True
                            changes.append(f"AUTO free-router.env DEEPSEEK_API_BASE -> {p_top.base_url} ({p_top.id})")
                        continue
                    if key == "DEEPSEEK_MODEL":
                        new_lines.append(f"DEEPSEEK_MODEL={top_http_cand.model_id}")
                        if val != top_http_cand.model_id:
                            env_changed = True
                            changes.append(f"AUTO free-router.env DEEPSEEK_MODEL -> {top_http_cand.model_id}")
                        continue
                    if key == "DEEPSEEK_API_KEY":
                        new_lines.append(f"DEEPSEEK_API_KEY={p_top.api_key}")
                        env_changed = True
                        changes.append(f"AUTO free-router.env DEEPSEEK_API_KEY wired from {p_top.id} ({p_top.source})")
                        continue

            if key == "OPENCODE_GO_API_KEY" and not _is_env_key_configured(val) and "opencode-go" in providers:
                new_lines.append(f"OPENCODE_GO_API_KEY={providers['opencode-go'].api_key}")
                env_changed = True
                changes.append(f"AUTO free-router.env OPENCODE_GO_API_KEY wired ({providers['opencode-go'].source})")
                continue

            if key in desired_chains:
                cur_items = [x.strip() for x in val.split(",") if x.strip()]
                rec_items = desired_chains[key]
                limit = 1 if key == "OPENCODE_MODEL" else (16 if key.endswith("_PRIMARY") or key == "OPENCODE_PRIMARY_MODELS" else 48)
                merged = _merge_chain(
                    cur_items,
                    rec_items,
                    configured_providers,
                    force_rewire=force_rewire,
                    limit=limit,
                    known_providers=existing_env_providers,
                    profiles=bench_profiles,
                    supersede_meta=supersede_meta,
                    supersede_peers=supersede_peers,
                )
                retired_go = go_sync.retired_go_labels(cur_items, go_models_cfg)
                merged = go_sync.apply_go_chain_policy(
                    key,
                    merged,
                    go_models_cfg,
                    retired=retired_go,
                    add_missing=True,
                    profiles=bench_profiles,
                    excluded_primaries=excluded_go_primaries,
                )
                drop_fn = (
                    versions.drop_superseded_for_add
                    if go_sync.is_primary_key(key) or key == "OPENCODE_MODEL"
                    else versions.drop_superseded_versions
                )
                merged = drop_fn(
                    merged,
                    metadata=supersede_meta,
                    peers=supersede_peers,
                    profiles=bench_profiles,
                )
                go_active = "opencode-go" in providers or _is_env_key_configured(
                    env_kv.get("OPENCODE_GO_API_KEY", "")
                )
                import optimize as ds_optimize

                merged = go_sync.prefer_go_head_when_go_active(key, merged, go_active=go_active)
                keep_openrouter_paid = (
                    (key.endswith("_MODELS") and not key.endswith("_PRIMARY_MODELS"))
                    or key in ("DEEPSEEK_FALLBACKS", "OPENCODE_FALLBACK_MODELS")
                )
                merged = [
                    lbl for lbl in merged
                    if not ds_optimize._is_infron_paid_label(lbl)
                ]

                merged = ds_optimize._move_openrouter_paid_last(
                    merged,
                    keep_openrouter_paid=keep_openrouter_paid,
                )
                if merged and merged != cur_items:
                    new_lines.append(f"{key}={','.join(merged)}")
                    env_changed = True
                    top_lbl = merged[0] if merged else "(empty)"
                    changes.append(f"AUTO free-router.env {key} ({len(cur_items)} -> {len(merged)} configured models; top={top_lbl})")
                    continue

            new_lines.append(raw)

        # Add default RPM caps for any newly discovered external/local provider not yet in env
        extra_rpm_lines: list[str] = []
        for pid, p in sorted(providers.items()):
            if p.managed_template or pid == "opencode-go":
                continue
            rpm_key = f"DEEPSEEK_{pid.upper().replace('-', '_')}_RPM"
            if rpm_key not in seen_keys:
                extra_rpm_lines.append(f"{rpm_key}={p.default_rpm}")
        if extra_rpm_lines:
            new_lines.append("")
            new_lines.append("# Auto-configured provider RPM caps")
            new_lines.extend(extra_rpm_lines)
            env_changed = True
            changes.append(f"ADD free-router.env RPM caps: {', '.join(l.split('=')[0] for l in extra_rpm_lines)}")

        if env_changed and not dry_run:
            common.atomic_write_text(fr_env_path, "\n".join(new_lines) + "\n", mode=0o600)

    # Initialize live credit pools for any discovered credit_pool provider with credits_endpoint.
    if not dry_run:
        try:
            import quota as ds_quota

            final_oc = oc_data if "oc_data" in locals() and isinstance(oc_data, dict) else oc_data_for_bundle
            oc_provs: dict[str, Any] = {}
            if isinstance(final_oc, dict) and isinstance(final_oc.get("provider"), dict):
                oc_provs = dict(final_oc["provider"])
            has_cp = False
            for pid, p in providers.items():
                oc_pdata = oc_provs.get(pid)
                if not isinstance(oc_pdata, dict):
                    # Provider may have just been onboarded; synthesize config for policy/key checks.
                    oc_pdata = {
                        "options": {"baseURL": p.base_url, "apiKey": p.api_key},
                    }
                if common.is_credit_pool_provider(pid, oc_pdata):
                    pol = common.get_provider_policy(pid, oc_pdata)
                    if pol.get("credits_endpoint"):
                        has_cp = True
                        oc_provs.setdefault(pid, oc_pdata)
            if has_cp:
                ds_quota.refresh_credit_pools(force=True, opencode_providers=oc_provs)
        except Exception:
            pass

    return summary


def synthesize_runtime_fallback_pool(
    providers: dict[str, Any],
    *,
    home: Path | None = None,
    probe_local: bool = True,
) -> list[tuple[str, str, str, str]]:
    """Emergency runtime fallback when every configured chain entry was skipped due to missing keys.

    Builds a minimal working OpenAI/Anthropic pool from any locally discovered provider on the fly.
    """
    discovered = discover_providers(home=home, probe_local=probe_local, include_meta=False)
    if not discovered:
        return []
    candidates, _ = discover_all_models(discovered, probe_live=True, timeout=4.0, opencode_bin="")
    http_cands = [c for c in candidates if c.protocol in ("openai", "anthropic")]
    if not http_cands:
        return []
    ranked = _rank_for_task(http_cands, "analyze")
    out: list[tuple[str, str, str, str]] = []
    seen: set[tuple[str, str]] = set()
    for c in ranked[:8]:
        p = discovered.get(c.provider)
        if not p or not p.base_url:
            continue
        key = p.api_key
        if not p.local_server and is_placeholder_key(key):
            continue
        dedup = (p.base_url, c.model_id)
        if dedup not in seen:
            seen.add(dedup)
            out.append((p.base_url, key, c.model_id, c.label))
    return out
