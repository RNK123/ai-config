// Static routing matrix & defaults for subagent-model-guard.
// Derived from AGENTS.md section 2 (free + OpenCode Go Eco/Pro routes,
// plus Tier P1/Go-reviewer and Tier P2/Go-heavy). Exact ids, case-insensitive.

export const GO_OFF_QUOTA_ROUTES = [
  "opencode-go/beam-contributor",
  "opencode-go/iceman-contributor-free",
]

export const GO_ECO_ROUTES = [
  "opencode-go/hy4-flash",
  "opencode-go/muse-ember-1.1",
  "opencode-go/deepseek-v4.1-flash",
  "opencode-go/subq-savant-1.5",
  "opencode-go/mimo-v2.6-flash",
  "opencode-go/glm-5.3-flash",
  "opencode-go/longcat-2.5",
  "opencode-go/qwen3.8-flash",
  "opencode-go/minimax-m3",
  "opencode-go/qwen3.7-plus",
  "opencode-go/claude-haiku-5-5",
  "opencode-go/gpt-6-luna",
  "opencode-go/minimax-m3.1-flash",
  "opencode-go/glm-5.3",
  "opencode-go/hy4",
]

export const GO_PRO_ROUTES = [
  "opencode-go/deepseek-v4.1-flash-fast",
  "opencode-go/mimo-v2.6-pro",
  "opencode-go/kimi-k3.2-flash",
  "opencode-go/gpt-5.6-luna",
  "opencode-go/deepseek-v4-pro",
  "opencode-go/kimi-k3.1-pro",
  "opencode-go/minimax-m4",
  "opencode-go/step-5",
]

export const GO_REVIEWER_ONLY_ROUTES = [
  "opencode-go/qwen4-max",
  "opencode-go/glm-5.4",
]

export const GO_HEAVY_ROUTES = [
  "opencode-go/qwen3.8-max",
  "opencode-go/glm-5.3-fast",
  "opencode-go/grok-4.7",
  "opencode-go/kimi-k3",
  "opencode-go/kimi-k3.1-pro-fast",
  "opencode-go/gemini-4-argon",
]

export const INFERAFT_FREE_MODELS = new Set(["deepseek-v4.1-flash"])

export const PRIMARY_ROUTES = [
  "inferaft/deepseek-v4.1-flash",
  "opencode/muse-ember-1.1-free",
  "opencode/hy4-flash-free",
  "opencode/deepseek-v4.1-flash-free",
  "opencode-go/hy4-flash",
  "opencode-go/deepseek-v4.1-flash",
  "opencode-go/muse-ember-1.1",
  "opencode-go/subq-savant-1.5",
  "opencode-go/beam-contributor",
  "opencode-go/iceman-contributor-free",
  "tokenlab/DeepSeek-V4.1-Flash",
]

// Hidden `boss` orchestrator: Go Pro default plus the shared primary failover set.
export const BOSS_ROUTES = [
  "opencode-go/kimi-k3.1-pro",
  ...PRIMARY_ROUTES,
]

export const ZEN_FREE_ROUTES = [
  "opencode/muse-ember-1.1-free",
  "opencode/deepseek-v4.1-flash-free",
  "opencode/hy4-flash-free",
  "opencode/mimo-v2.6-flash-free",
  "opencode/flint-v1.1-free",
  "opencode/nemotron-3.5-lightning-free",
  "opencode/iceman-free",
  "opencode/big-pickle",
]

export const CODING_WORKER_ROUTES = [
  "inferaft/deepseek-v4.1-flash",
  "opencode/muse-ember-1.1-free",
  "opencode/hy4-flash-free",
  "opencode/deepseek-v4.1-flash-free",
  "opencode-go/hy4-flash",
  "opencode-go/deepseek-v4.1-flash",
  "opencode-go/muse-ember-1.1",
  "opencode-go/subq-savant-1.5",
  "opencode-go/glm-5.3-flash",
  "opencode-go/claude-haiku-5-5",
  "opencode-go/glm-5.3",
  "opencode-go/mimo-v2.6-flash",
  "opencode-go/gpt-6-luna",
  "opencode-go/minimax-m3.1-flash",
  "opencode-go/beam-contributor",
  "opencode-go/iceman-contributor-free",
  "tokenlab/DeepSeek-V4.1-Flash",
  "opencode-go/deepseek-v4.1-flash-fast",
  "opencode-go/kimi-k3.2-flash",
  "opencode-go/qwen3.8-flash",
  "tokenlab/Gemma-4-31B-IT",
]

export const SECONDARY_FREE_ROUTES = [
  "apinex/free/minimax-m3.1-flash",
  "apinex/free/deepseek-v4.1-flash",
  "apinex/free/glm-5.3",
  "openrouter/nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free",
  "openrouter/prime-intellect/intellect-4:free",
  "openrouter/z-ai/glm-5.3:free",
  "openrouter/recursive/flint-v1.1:free",
  "openrouter/nvidia/nemotron-3.5-lightning:free",
  "openrouter/google/gemma-4-31b-it:free",
  "tokenlab/Qwen3.8-27B",
]

export const ARCHITECT_ROUTES = [
  "opencode-go/kimi-k3.2-flash",
  "opencode-go/kimi-k3.1-pro",
  "opencode-go/beam-contributor",
  "opencode-go/iceman-contributor-free",
  "inferaft/deepseek-v4.1-flash",
  "opencode-go/glm-5.3",
  "opencode-go/muse-ember-1.1",
  "opencode-go/mimo-v2.6-pro",
  "opencode-go/deepseek-v4.1-flash",
  "opencode-go/deepseek-v4-pro",
  "opencode-go/deepseek-v4.1-flash-fast",
  "opencode-go/minimax-m4",
  "opencode-go/hy4",
  "opencode-go/step-5",
  "opencode-go/qwen3.7-plus",
  "opencode-go/minimax-m3",
  "opencode-go/longcat-2.5",
  "opencode-go/gpt-5.6-luna",
  "opencode/muse-ember-1.1-free",
  "apinex/free/qwen-3.8-max",
  "apinex/free/deepseek-v4-pro-0813",
  "apinex/free/kimi-k3",
  "apinex/free/glm-5.3-flashx",
  "apinex/free/muse-spark-1.3",
]

export const VISION_ROUTES = [
  "opencode/hy4-flash-free",
  "opencode/muse-ember-1.1-free",
  "opencode/mimo-v2.6-flash-free",
  "inferaft/deepseek-v4.1-flash",
  "opencode-go/subq-savant-1.5",
  "opencode-go/mimo-v2.6-flash",
  "opencode-go/muse-ember-1.1",
  "opencode-go/deepseek-v4.1-flash",
  "opencode-go/kimi-k3.2-flash",
  "opencode-go/mimo-v2.6-pro",
  "opencode-go/kimi-k3.1-pro",
  "opencode-go/deepseek-v4.1-flash-fast",
  "opencode-go/hy4-flash",
  "opencode-go/gpt-6-luna",
  "opencode-go/claude-haiku-5-5",
  "opencode-go/qwen3.8-flash",
  "opencode-go/glm-5.3-flash",
  "opencode-go/minimax-m3.1-flash",
  "tokenlab/Gemma-4-31B-IT",
  "openrouter/nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free",
  "tokenlab/MiniCPM-V-4.7-35B-A3B",
  "openrouter/nvidia/nemotron-3.5-super-vl:free",
  "requesty/nvidia/nemotron-3-nano-omni-30b-a3b-reasoning",
]

export const MEGA_ROUTES = [
  "opencode-go/deepseek-v4.1-flash",
  "opencode-go/beam-contributor",
  "opencode-go/iceman-contributor-free",
  "opencode/muse-ember-1.1-free",
  "tokenlab/DeepSeek-V4.1-Flash",
  "inferaft/deepseek-v4.1-flash",
  "opencode-go/muse-ember-1.1",
  "opencode-go/hy4-flash",
  "opencode/hy4-flash-free",
  "apinex/free/deepseek-v4-pro-0813",
  "apinex/free/minimax-m3.1-flash",
  "opencode-go/subq-savant-1.5",
]

export const FAST_ROUTES = [
  "inferaft/deepseek-v4.1-flash",
  "opencode/hy4-flash-free",
  "opencode/deepseek-v4.1-flash-free",
  "opencode/muse-ember-1.1-free",
  "opencode-go/hy4-flash",
  "opencode-go/iceman-contributor-free",
  "opencode-go/beam-contributor",
  "tokenlab/Gemma-4-31B-IT",
  "opencode-go/deepseek-v4.1-flash-fast",
  "opencode-go/kimi-k3.2-flash",
  "opencode-go/muse-ember-1.1",
  "opencode-go/gpt-6-luna",
  "opencode-go/claude-haiku-5-5",
  "opencode-go/deepseek-v4.1-flash",
  "tokenlab/MiniCPM-V-4.7-35B-A3B",
  "apinex/free/qwen-3.8-max",
]

export const UNCENSORED_ROUTES = [
  "infron/z-ai/glm-5.3-flash-abliterated:free",
  "routeway/gemma-4-26b-a4b-it-chimerax:free",
  "routeway/gemma-4-26b-a4b-it-darksoul:free",
  "infron/qwen/qwen4-35b-a3b-uncensored:free",
]

export const SUMMARIZER_ROUTES = [
  "inferaft/deepseek-v4.1-flash",
  "opencode/muse-ember-1.1-free",
  "opencode/hy4-flash-free",
  "opencode-go/hy4-flash",
  "opencode-go/muse-ember-1.1",
  "opencode-go/deepseek-v4.1-flash",
  "opencode-go/beam-contributor",
  "opencode-go/iceman-contributor-free",
  "tokenlab/Qwen4-35B-A3B",
  "apinex/free/minimax-m3.1-flash",
  "cheapllm/qwen4-35b-a3b",
]

export const FREE_UNION_ROUTES = [
  ...PRIMARY_ROUTES,
  ...BOSS_ROUTES,
  ...CODING_WORKER_ROUTES,
  ...GO_OFF_QUOTA_ROUTES,
  ...GO_ECO_ROUTES,
  ...GO_PRO_ROUTES,
  ...ZEN_FREE_ROUTES,
  ...SECONDARY_FREE_ROUTES,
  ...ARCHITECT_ROUTES,
  ...VISION_ROUTES,
  ...MEGA_ROUTES,
  ...FAST_ROUTES,
  ...UNCENSORED_ROUTES,
  ...SUMMARIZER_ROUTES,
]

// OpenRouter $5-capped P1 backup routes (only for `reviewer` when Go 5h pool is full).
export const OPENROUTER_P1_ROUTES = [
  "openrouter/reflection/beam-1.0-501b-a23b",
  "openrouter/mistralai/mistral-5-flash",
  "openrouter/mistralai/mistral-5-nano",
  "openrouter/deepseek/deepseek-v4.1-flash-1214",
  "openrouter/meta/muse-ember-1.1",
  "openrouter/anthropic/claude-haiku-5.5",
  "openrouter/openai/gpt-6-luna",
  "openrouter/meta/muse-glimmer-1.5",
]

// Reviewer-restricted routes (Go reviewer-only + OpenRouter P1 backups).
// Both require `reviewer` (unless `allowPaidP1ForAll=true`) and are gated by quota pacing.
export const PAID_P1_ROUTES = [
  ...GO_REVIEWER_ONLY_ROUTES,
  ...OPENROUTER_P1_ROUTES,
]

export const PAID_P2_ROUTES = [
  ...GO_HEAVY_ROUTES,
  "openrouter/xiaomi/mimo-v2.6-pro",
  "openrouter/minimax/minimax-m4",
  "openrouter/amazon/ergo-1.0",
]

export const REVIEWER_FREE_ROUTES = [
  "opencode-go/deepseek-v4.1-flash",
  "opencode-go/kimi-k3.1-pro",
  "opencode-go/glm-5.3",
  "opencode-go/deepseek-v4-pro",
  "opencode-go/mimo-v2.6-pro",
  "opencode-go/minimax-m4",
  "opencode-go/kimi-k3.2-flash",
  "opencode-go/beam-contributor",
  "opencode-go/iceman-contributor-free",
  "opencode-go/muse-ember-1.1",
  "opencode-go/hy4",
  "opencode-go/step-5",
  "opencode/muse-ember-1.1-free",
  "tokenlab/DeepSeek-V4.1-Flash",
  "inferaft/deepseek-v4.1-flash",
  "apinex/free/qwen-3.8-max",
  "apinex/free/deepseek-v4-pro-0813",
  "opencode/deepseek-v4.1-flash-free",
]

// Free & Go-included routes allowed per agent (own matrix row). `worker`,
// `general` and `explore` share the coding/primary/GoOffQuota/GoEco/Zen/secondary
// failover union so they can spread across providers and fail over cleanly on 429.
const WORKER_ALLOWED_ROUTES = [
  ...CODING_WORKER_ROUTES,
  ...PRIMARY_ROUTES,
  ...GO_OFF_QUOTA_ROUTES,
  ...GO_ECO_ROUTES,
  ...ZEN_FREE_ROUTES,
  ...SECONDARY_FREE_ROUTES,
]

export const AGENT_FREE_ROUTES: Record<string, string[]> = {
  worker: WORKER_ALLOWED_ROUTES,
  general: WORKER_ALLOWED_ROUTES,
  explore: WORKER_ALLOWED_ROUTES,
  architect: ARCHITECT_ROUTES,
  vision: VISION_ROUTES,
  mega: MEGA_ROUTES,
  fast: FAST_ROUTES,
  uncensored: UNCENSORED_ROUTES,
  summarizer: SUMMARIZER_ROUTES,
  reviewer: [...REVIEWER_FREE_ROUTES, ...PAID_P1_ROUTES],
  boss: BOSS_ROUTES,
  build: PRIMARY_ROUTES,
  plan: PRIMARY_ROUTES,
}

// Suggestion pools: derived strictly from AGENT_FREE_ROUTES so every suggested
// route is guaranteed to be accepted by the guard for that agent.
export const SUGGESTION_POOLS: Record<string, string[]> = {
  worker: WORKER_ALLOWED_ROUTES,
  general: WORKER_ALLOWED_ROUTES,
  explore: WORKER_ALLOWED_ROUTES,
  architect: ARCHITECT_ROUTES,
  vision: VISION_ROUTES,
  mega: MEGA_ROUTES,
  fast: FAST_ROUTES,
  uncensored: UNCENSORED_ROUTES,
  summarizer: SUMMARIZER_ROUTES,
  reviewer: [...REVIEWER_FREE_ROUTES, ...PAID_P1_ROUTES],
}

export const FREE_KEYS = new Set(FREE_UNION_ROUTES.map((r) => r.toLowerCase()))
export const GO_OFF_QUOTA_KEYS = new Set(GO_OFF_QUOTA_ROUTES.map((r) => r.toLowerCase()))
export const GO_PRO_KEYS = new Set(GO_PRO_ROUTES.map((r) => r.toLowerCase()))
export const PAID_P1_KEYS = new Set(PAID_P1_ROUTES.map((r) => r.toLowerCase()))
export const PAID_P2_KEYS = new Set(PAID_P2_ROUTES.map((r) => r.toLowerCase()))
export const AGENT_FREE_KEYS: Record<string, Set<string>> = Object.fromEntries(
  Object.entries(AGENT_FREE_ROUTES).map(([agent, routes]) => [agent, new Set(routes.map((r) => r.toLowerCase()))]),
)

export const PROVIDER_CAPS_DEFAULT: Record<string, number> = {
  apinex: 1,
  routeway: 1,
}
export const CAPPED_PROVIDERS = new Set(["apinex", "routeway"])

// Agent default routes, used only when opencode.json / ctx.agent.get cannot
// resolve the agent (kept in sync with the local opencode.json).
export const BUILTIN_AGENT_DEFAULTS: Record<string, string> = {
  worker: "opencode-go/beam-contributor",
  architect: "opencode-go/kimi-k3.2-flash",
  general: "opencode-go/beam-contributor",
  explore: "opencode-go/iceman-contributor-free",
  vision: "requesty/nvidia/nemotron-3-nano-omni-30b-a3b-reasoning",
  mega: "opencode-go/deepseek-v4.1-flash",
  boss: "opencode-go/kimi-k3.1-pro",
  fast: "opencode-go/iceman-contributor-free",
  summarizer: "opencode-go/beam-contributor",
  reviewer: "opencode-go/deepseek-v4.1-flash",
  uncensored: "infron/qwen/qwen4-35b-a3b-uncensored:free",
  compaction: "opencode-go/beam-contributor",
}
