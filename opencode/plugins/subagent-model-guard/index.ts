// Subagent model guard for OpenCode V2.
//
// Technically enforces the AGENTS.md delegation & routing rules for the
// `subagent` tool (plus the V1 alias `task`):
//
//  1. Anti-nested spawn: a session that has a parentID (i.e. a subagent) can
//     never spawn another subagent (defense in depth on top of the `subagent`
//     permission deny in opencode.json). Parent lookup is cached per session;
//     fails open (with a log) only if ctx.session.get throws.
//  2. Route policy derived from AGENTS.md section 2 matrix:
//       - paid Infron (infron/... without :free)   -> always denied
//       - groq                                      -> always denied
//       - Tier P2 paid flagships & Go Heavy ($2-4) -> denied unless
//                                                      options.allowPaidP2=true
//       - Tier P1 paid & Go High-burn ($1.4-1.5)   -> only agent `reviewer`;
//                                                      options.allowPaidP1ForAll=true
//                                                      relaxes it
//       - free + OpenCode Go Eco/Pro routes        -> whitelist per agent line
//                                                      (specialists must use
//                                                      their own row; worker/
//                                                      general/explore use the
//                                                      coding+primary+Zen+GoEco+
//                                                      secondary union;
//                                                      unknown agents: all free/GoEco)
//       - anything outside the matrix               -> denied unless
//                                                      options.allowUnknownRoutes=true
//  3. Turn duplicate (existing rule): in a single turn (assistant messageID;
//     180 s window fallback), never two new spawns on the same provider/model.
//     A missing `model` on a duplicate spawn is rejected with "model
//     OBLIGATOIRE" + format + agent-compatible alternatives.
//  4. Provider spread & concurrency caps (active registry, survives prompts,
//     entries expire after options.activeTtlMs, default 600 s):
//       - same turn: two new spawns on the same provider are denied (two
//         different models of one provider still count as one provider);
//       - in tour: a provider already claimed by an active worker denies a new
//         spawn on that provider whenever a free allowed route for the agent
//         exists on another provider (in practice: 1 concurrent/provider,
//         except when no other provider offers an allowed route);
//       - cross-turn hard cap: maxPerProvider active spawns per provider
//         (default 2; apinex = 1, routeway = 1, overridable via
//         options.maxPerProvider);
//       - openrouter sliding 60 s window: options.maxOpenRouterPerMinute
//         (default 20) new spawns per minute.
//     Follow-ups (input.sessionID) always pass: they consume no slot and only
//     refresh the TTL of the matching active entry when found.
//
// Fixed positions:
// - session hook "prompt": resets the per-session TURN bucket only; the active
//   registry is kept (a previous worker may still be running).
// - tool hook "execute.after": binds the spawned child sessionID returned in
//   `result.metadata.sessionID` (or text fallback) to its active entry so
//   completion releases the provider slot immediately, and rolls back active,
//   bucket, and history state when the `subagent` tool call itself fails.
// - session hook "experimental.idle" + event subscription ("session.idle",
//   "session.execution.failed", "session.execution.interrupted",
//   "session.archived", "session.deleted"): releases active entries when the
//   worker's session ends. TTL remains the safety backstop.
//
// Turn definition: the assistant message id when the event provides one
// (execute.before events carry `messageID` in OpenCode 2.5.1, plus a
// per-call `id` which is NOT a turn key). Fallback: a 180 s window per
// session, reset by the prompt hook, with opportunistic cleanup.
//
// Options (opencode.json plugins[].options): enabled, windowMs, configPath,
// activeTtlMs, maxPerProvider (number | Record<provider, n>),
// maxOpenRouterPerMinute, openRouterWindowMs, allowPaidP2, allowPaidP1ForAll,
// allowUnknownRoutes.

import { readFileSync, statSync } from "node:fs"

const LOG_PREFIX = "[subagent-model-guard]"
const DEFAULT_CONFIG_PATH = `${process.env.HOME ?? ""}/.config/opencode/opencode.json`
const DEFAULT_WINDOW_MS = 180_000
const DEFAULT_ACTIVE_TTL_MS = 600_000
const DEFAULT_MAX_PER_PROVIDER = 2
const DEFAULT_OPENROUTER_PER_MINUTE = 20
const DEFAULT_OPENROUTER_WINDOW_MS = 60_000
const DEFAULT_MAX_FOLLOW_UPS_PER_CHILD = 1
const FALLBACK_ROUTE = "tokenlab/DeepSeek-V4.1-Flash"
const MAX_TRACKED_SESSIONS = 500
const MAX_ACTIVE_ENTRIES = 500
const RECENT_ENDED_TTL_MS = 30_000
const SHARED_STATE_KEY = Symbol.for("opencode.subagent-model-guard.state.v1")

type SharedRegistryState = {
  active: any[]
  activeSeq: number
  childToActive: Map<string, string>
  callToActive: Map<string, { activeId: string; sessionKey: string; tourKey: string; routeKey: string; provider: string; startedAt: number }>
  activeByParent: Map<string, string[]>
  spawnHistory: Record<string, number[]>
  recentlyEndedChildren: Map<string, number>
  followUpCounts: Map<string, number>
  callToFollowUp: Map<string, string>
}

function createRegistryState(): SharedRegistryState {
  return {
    active: [],
    activeSeq: 0,
    childToActive: new Map(),
    callToActive: new Map(),
    activeByParent: new Map(),
    spawnHistory: {},
    recentlyEndedChildren: new Map(),
    followUpCounts: new Map(),
    callToFollowUp: new Map(),
  }
}

function getRegistryState(shared: boolean): SharedRegistryState {
  if (!shared) return createRegistryState()
  const g = globalThis as Record<PropertyKey, any>
  let state = g[SHARED_STATE_KEY]
  if (!state || typeof state !== "object" || !Array.isArray(state.active)) {
    state = createRegistryState()
    g[SHARED_STATE_KEY] = state
  }
  if (!(state.childToActive instanceof Map)) state.childToActive = new Map()
  if (!(state.callToActive instanceof Map)) state.callToActive = new Map()
  if (!(state.activeByParent instanceof Map)) state.activeByParent = new Map()
  if (!(state.recentlyEndedChildren instanceof Map)) state.recentlyEndedChildren = new Map()
  if (!(state.followUpCounts instanceof Map)) state.followUpCounts = new Map()
  if (!(state.callToFollowUp instanceof Map)) state.callToFollowUp = new Map()
  if (!state.spawnHistory || typeof state.spawnHistory !== "object") state.spawnHistory = {}
  return state
}

const GUARDED_TOOLS = new Set(["subagent", "task"])

// ---------------------------------------------------------------------------
// Routing matrix derived from AGENTS.md section 2 (free + OpenCode Go Eco/Pro
// routes, plus Tier P1/Go-reviewer and Tier P2/Go-heavy). Exact ids,
// case-insensitive comparison.
// ---------------------------------------------------------------------------

const GO_ECO_ROUTES = [
  "opencode-go/deepseek-v4.1-flash",
  "opencode-go/muse-ember-1.1",
  "opencode-go/hy4-flash",
  "opencode-go/mimo-v2.6-flash",
  "opencode-go/gpt-6-luna",
  "opencode-go/claude-haiku-5-5",
  "opencode-go/qwen3.8-flash",
  "opencode-go/glm-5.3-flash",
  "opencode-go/minimax-m3.1-flash",
  "opencode-go/subq-savant-1.4-free",
]

const GO_PRO_ROUTES = [
  "opencode-go/mimo-v2.6-pro",
  "opencode-go/deepseek-v4-pro",
  "opencode-go/minimax-m4",
  "opencode-go/hy4",
  "opencode-go/step-5",
  "opencode-go/qwen3.7-plus",
  "opencode-go/minimax-m3",
  "opencode-go/longcat-2.5",
  "opencode-go/gpt-5.6-luna",
  "opencode-go/deepseek-v4.1-flash-fast",
]

const GO_REVIEWER_ONLY_ROUTES = [
  "opencode-go/glm-5.4",
  "opencode-go/qwen4-max",
  "opencode-go/glm-5.3",
]

const GO_HEAVY_ROUTES = [
  "opencode-go/grok-4.7",
  "opencode-go/qwen3.8-max",
  "opencode-go/kimi-k3.1-pro",
  "opencode-go/glm-5.3-fast",
  "opencode-go/kimi-k3",
  "opencode-go/gemini-4-argon",
  "opencode-go/kimi-k3.1-pro-fast",
]

const PRIMARY_ROUTES = [
  "opencode-go/deepseek-v4.1-flash",
  "opencode-go/muse-ember-1.1",
  "infron/deepseek/deepseek-v4.1-flash-1017:free",
  "opencode/deepseek-v4.1-flash-free",
  "opencode/muse-ember-1.1-free",
]

const ZEN_FREE_ROUTES = [
  "opencode/muse-ember-1.1-free",
  "opencode/deepseek-v4.1-flash-free",
  "opencode/hy4-flash-free",
  "opencode/nemotron-3.5-super-vl-free",
  "opencode/mimo-v2.6-flash-free",
  "opencode/subq-savant-1.4-free",
  "opencode/flint-v1.1-free",
  "opencode/nemotron-3.5-lightning-free",
  "opencode/iceman-free",
  "opencode/big-pickle",
]

const CODING_WORKER_ROUTES = [
  "tokenlab/DeepSeek-V4.1-Flash",
  "opencode-go/deepseek-v4.1-flash",
  "opencode-go/muse-ember-1.1",
  "infron/deepseek/deepseek-v4.1-flash-1017:free",
  "infron/qwen/qwen3.8-27b:free",
  "opencode/muse-ember-1.1-free",
  "opencode-go/hy4-flash",
  "opencode-go/mimo-v2.6-flash",
  "opencode-go/gpt-6-luna",
  "opencode-go/claude-haiku-5-5",
  "opencode-go/qwen3.8-flash",
  "opencode-go/glm-5.3-flash",
  "opencode-go/minimax-m3.1-flash",
  "opencode/hy4-flash-free",
  "opencode/deepseek-v4.1-flash-free",
  "tokenlab/Gemma-4-31B-IT",
]

const SECONDARY_FREE_ROUTES = [
  "apinex/free/minimax-m3.1-flash",
  "apinex/free/deepseek-v4.1-flash",
  "apinex/free/glm-5.3",
  "openrouter/nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free",
  "openrouter/nvidia/nemotron-3-ultra-550b-a55b:free",
  "openrouter/prime-intellect/intellect-4:free",
  "openrouter/z-ai/glm-5.3:free",
  "openrouter/recursive/flint-v1.1:free",
  "openrouter/nvidia/nemotron-3.5-lightning:free",
  "openrouter/google/gemma-4-31b-it:free",
  "tokenlab/Qwen3.8-27B",
]

const ARCHITECT_ROUTES = [
  "opencode-go/muse-ember-1.1",
  "opencode-go/mimo-v2.6-pro",
  "opencode-go/deepseek-v4.1-flash",
  "opencode-go/deepseek-v4-pro",
  "opencode-go/minimax-m4",
  "opencode-go/hy4",
  "opencode-go/step-5",
  "opencode-go/qwen3.7-plus",
  "opencode-go/minimax-m3",
  "opencode-go/longcat-2.5",
  "opencode-go/gpt-5.6-luna",
  "opencode-go/deepseek-v4.1-flash-fast",
  "opencode/muse-ember-1.1-free",
  "apinex/free/qwen-3.8-max",
  "apinex/free/deepseek-v4-pro-0813",
  "apinex/free/kimi-k3",
  "apinex/free/glm-5.3-flashx",
  "apinex/free/muse-spark-1.3",
  "openrouter/nvidia/nemotron-3-ultra-550b-a55b:free",
]

const VISION_ROUTES = [
  "opencode-go/mimo-v2.6-flash",
  "opencode-go/muse-ember-1.1",
  "opencode-go/deepseek-v4.1-flash",
  "opencode-go/mimo-v2.6-pro",
  "opencode-go/hy4-flash",
  "opencode-go/gpt-6-luna",
  "opencode-go/claude-haiku-5-5",
  "opencode-go/qwen3.8-flash",
  "opencode-go/glm-5.3-flash",
  "opencode-go/minimax-m3.1-flash",
  "opencode/nemotron-3.5-super-vl-free",
  "opencode/muse-ember-1.1-free",
  "tokenlab/Gemma-4-31B-IT",
  "openrouter/nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free",
  "tokenlab/MiniCPM-V-4.7-35B-A3B",
  "infron/deepseek/deepseek-v4.1-flash-1017:free",
  "openrouter/nvidia/nemotron-3.5-super-vl:free",
]

const MEGA_ROUTES = [
  "infron/deepseek/deepseek-v4.1-flash-1017:free",
  "tokenlab/DeepSeek-V4.1-Flash",
  "opencode-go/deepseek-v4.1-flash",
  "opencode-go/muse-ember-1.1",
  "opencode-go/hy4-flash",
  "opencode-go/subq-savant-1.4-free",
  "opencode/muse-ember-1.1-free",
  "opencode/hy4-flash-free",
  "apinex/free/deepseek-v4-pro-0813",
  "apinex/free/minimax-m3.1-flash",
  "opencode/subq-savant-1.4-free",
]

const FAST_ROUTES = [
  "tokenlab/Gemma-4-31B-IT",
  "opencode-go/hy4-flash",
  "opencode-go/muse-ember-1.1",
  "opencode-go/gpt-6-luna",
  "opencode-go/claude-haiku-5-5",
  "opencode-go/deepseek-v4.1-flash",
  "opencode/muse-ember-1.1-free",
  "tokenlab/MiniCPM-V-4.7-35B-A3B",
  "opencode/hy4-flash-free",
  "apinex/free/qwen-3.8-max",
]

const UNCENSORED_ROUTES = [
  "infron/z-ai/glm-5.3-flash-abliterated:free",
  "routeway/gemma-4-26b-a4b-it-chimerax:free",
  "routeway/gemma-4-26b-a4b-it-darksoul:free",
  "infron/qwen/qwen4-35b-a3b-uncensored:free",
]

const SUMMARIZER_ROUTES = [
  "tokenlab/Qwen4-35B-A3B",
  "opencode-go/hy4-flash",
  "opencode-go/muse-ember-1.1",
  "opencode-go/deepseek-v4.1-flash",
  "opencode/muse-ember-1.1-free",
  "opencode/hy4-flash-free",
  "apinex/free/minimax-m3.1-flash",
  "cheapllm/qwen4-35b-a3b",
]

const FREE_UNION_ROUTES = [
  ...PRIMARY_ROUTES,
  ...CODING_WORKER_ROUTES,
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

const PAID_P1_ROUTES = [
  ...GO_REVIEWER_ONLY_ROUTES,
  "openrouter/reflection/beam-1.0-501b-a23b",
  "openrouter/mistralai/mistral-5-flash",
  "openrouter/mistralai/mistral-5-nano",
  "openrouter/deepseek/deepseek-v4.1-flash-1214",
  "openrouter/meta/muse-ember-1.1",
  "openrouter/anthropic/claude-haiku-5.5",
  "openrouter/openai/gpt-6-luna",
  "openrouter/meta/muse-glimmer-1.5",
]

const PAID_P2_ROUTES = [
  ...GO_HEAVY_ROUTES,
  "openrouter/xiaomi/mimo-v2.6-pro",
  "openrouter/minimax/minimax-m4",
  "openrouter/amazon/ergo-1.0",
]

const REVIEWER_FREE_ROUTES = [
  "opencode-go/mimo-v2.6-pro",
  "opencode-go/deepseek-v4-pro",
  "opencode-go/minimax-m4",
  "opencode-go/deepseek-v4.1-flash",
  "opencode-go/muse-ember-1.1",
  "opencode-go/hy4",
  "opencode-go/step-5",
  "opencode/muse-ember-1.1-free",
  "infron/qwen/qwen3.8-27b:free",
  "tokenlab/DeepSeek-V4.1-Flash",
  "apinex/free/qwen-3.8-max",
  "apinex/free/deepseek-v4-pro-0813",
  "opencode/deepseek-v4.1-flash-free",
]

// Free & Go-included routes allowed per agent (own matrix row). `worker`,
// `general` and `explore` share the coding/primary/GoEco/Zen/secondary failover
// union so they can spread across providers and fail over cleanly on 429.
const AGENT_FREE_ROUTES: Record<string, string[]> = {
  worker: [...CODING_WORKER_ROUTES, ...PRIMARY_ROUTES, ...GO_ECO_ROUTES, ...ZEN_FREE_ROUTES, ...SECONDARY_FREE_ROUTES],
  general: [...CODING_WORKER_ROUTES, ...PRIMARY_ROUTES, ...GO_ECO_ROUTES, ...ZEN_FREE_ROUTES, ...SECONDARY_FREE_ROUTES],
  explore: [...CODING_WORKER_ROUTES, ...PRIMARY_ROUTES, ...GO_ECO_ROUTES, ...ZEN_FREE_ROUTES, ...SECONDARY_FREE_ROUTES],
  architect: ARCHITECT_ROUTES,
  vision: VISION_ROUTES,
  mega: MEGA_ROUTES,
  fast: FAST_ROUTES,
  uncensored: UNCENSORED_ROUTES,
  summarizer: SUMMARIZER_ROUTES,
  reviewer: [...REVIEWER_FREE_ROUTES, ...PAID_P1_ROUTES],
  boss: PRIMARY_ROUTES,
  build: PRIMARY_ROUTES,
  plan: PRIMARY_ROUTES,
}

// Suggestion pools: for each agent, the routes that are valid for THAT agent,
// grouped by provider (one suggestion per provider, best first).
const SUGGESTION_POOLS: Record<string, string[]> = {
  worker: [...CODING_WORKER_ROUTES, ...PRIMARY_ROUTES, ...GO_ECO_ROUTES, ...ZEN_FREE_ROUTES, ...SECONDARY_FREE_ROUTES, ...MEGA_ROUTES, ...FAST_ROUTES],
  general: [...CODING_WORKER_ROUTES, ...PRIMARY_ROUTES, ...GO_ECO_ROUTES, ...ZEN_FREE_ROUTES, ...SECONDARY_FREE_ROUTES, ...MEGA_ROUTES, ...FAST_ROUTES],
  explore: [...CODING_WORKER_ROUTES, ...PRIMARY_ROUTES, ...GO_ECO_ROUTES, ...ZEN_FREE_ROUTES, ...SECONDARY_FREE_ROUTES, ...MEGA_ROUTES, ...FAST_ROUTES],
  architect: ARCHITECT_ROUTES,
  vision: VISION_ROUTES,
  mega: MEGA_ROUTES,
  fast: FAST_ROUTES,
  uncensored: UNCENSORED_ROUTES,
  summarizer: SUMMARIZER_ROUTES,
  reviewer: [...REVIEWER_FREE_ROUTES, "opencode-go/glm-5.4", "opencode-go/qwen4-max", "openrouter/reflection/beam-1.0-501b-a23b"],
}

const FREE_KEYS = new Set(FREE_UNION_ROUTES.map((r) => r.toLowerCase()))
const PAID_P1_KEYS = new Set(PAID_P1_ROUTES.map((r) => r.toLowerCase()))
const PAID_P2_KEYS = new Set(PAID_P2_ROUTES.map((r) => r.toLowerCase()))
const AGENT_FREE_KEYS: Record<string, Set<string>> = Object.fromEntries(
  Object.entries(AGENT_FREE_ROUTES).map(([agent, routes]) => [agent, new Set(routes.map((r) => r.toLowerCase()))]),
)

const PROVIDER_CAPS_DEFAULT: Record<string, number> = {
  apinex: 1,
  routeway: 1,
}
const CAPPED_PROVIDERS = new Set(["apinex", "routeway"])

// Agent default routes, used only when opencode.json / ctx.agent.get cannot
// resolve the agent (kept in sync with the local opencode.json).
const BUILTIN_AGENT_DEFAULTS: Record<string, string> = {
  worker: "tokenlab/DeepSeek-V4.1-Flash",
  architect: "opencode-go/muse-ember-1.1",
  general: "opencode-go/muse-ember-1.1",
  explore: "opencode-go/deepseek-v4.1-flash",
  vision: "opencode-go/mimo-v2.6-flash",
  mega: "infron/deepseek/deepseek-v4.1-flash-1017:free",
  boss: "infron/deepseek/deepseek-v4.1-flash-1017:free",
  fast: "tokenlab/Gemma-4-31B-IT",
  summarizer: "tokenlab/Qwen4-35B-A3B",
  reviewer: "opencode-go/mimo-v2.6-pro",
  uncensored: "infron/z-ai/glm-5.3-flash-abliterated:free",
  compaction: "opencode-go/muse-ember-1.1",
}

function logInfo(...args: any[]) {
  console.log(LOG_PREFIX, ...args)
}

function logWarn(...args: any[]) {
  console.log(LOG_PREFIX, ...args)
}

function errorMessage(error: unknown) {
  return error instanceof Error ? error.message : String(error)
}

function positiveInt(value: unknown, fallback: number) {
  return typeof value === "number" && Number.isInteger(value) && value > 0 ? value : fallback
}

function nonNegativeInt(value: unknown, fallback: number) {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 ? value : fallback
}

function toolName(event: any) {
  const raw = event?.tool ?? event?.name ?? event?.info?.name ?? event?.info?.id
  return typeof raw === "string" && raw ? raw.toLowerCase() : ""
}

function sessionIDOf(event: any) {
  const raw = event?.sessionID ?? event?.sessionId ?? event?.session?.id
  return typeof raw === "string" && raw ? raw : ""
}

function inputOf(event: any) {
  const raw = event?.input ?? event?.args ?? event?.arguments ?? event?.parameters
  return raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {}
}

function stringOrEmpty(value: unknown) {
  return typeof value === "string" ? value.trim() : ""
}

function callIDOf(event: any) {
  const raw = event?.id ?? event?.callID ?? event?.callId
  return typeof raw === "string" && raw ? raw : ""
}

function extractChildSessionIDFromResult(result: any): string {
  const direct = stringOrEmpty(
    result?.metadata?.sessionID ??
      result?.metadata?.sessionId ??
      result?.sessionID ??
      result?.sessionId,
  )
  if (direct) return direct
  const content = Array.isArray(result?.content) ? result.content : []
  for (const part of content) {
    const text = typeof part?.text === "string" ? part.text : ""
    if (!text) continue
    const match = text.match(/\(sessionID:\s*([A-Za-z0-9_-]+)\)/)
    if (match?.[1]) return match[1]
  }
  return ""
}

function unwrapData(result: any) {
  return result?.data ?? result
}

type ParsedRoute = { display: string; key: string; provider: string }

// Normalise a model ref (string "provider/model[#variant]" or object
// {providerID,id,variant}) to a display route, a lowercase comparison key
// without the variant, and the lowercase provider id. Returns undefined when
// unparseable.
function parseRoute(raw: any): ParsedRoute | undefined {
  if (typeof raw === "string") {
    const trimmed = raw.trim()
    if (!trimmed) return undefined
    const slash = trimmed.indexOf("/")
    if (slash <= 0 || slash === trimmed.length - 1) return undefined
    const providerID = trimmed.slice(0, slash)
    let id = trimmed.slice(slash + 1)
    const hash = id.indexOf("#")
    if (hash >= 0) id = id.slice(0, hash)
    if (!providerID || !id || /\s/.test(providerID) || /\s/.test(id)) return undefined
    const display = `${providerID}/${id}`
    return { display, key: display.toLowerCase(), provider: providerID.toLowerCase() }
  }
  if (raw && typeof raw === "object") {
    const providerID = stringOrEmpty(raw.providerID ?? raw.provider ?? raw.providerId)
    const id = stringOrEmpty(raw.id ?? raw.modelID ?? raw.modelId)
    if (!providerID || !id) return undefined
    const display = `${providerID}/${id}`
    return { display, key: display.toLowerCase(), provider: providerID.toLowerCase() }
  }
  return undefined
}

function isModelProvided(raw: any): boolean {
  if (typeof raw === "string") return raw.trim().length > 0
  return parseRoute(raw) !== undefined
}

function providerOf(route: ParsedRoute) {
  return route.provider
}

// --- paid / forbidden classification ---------------------------------------
type RouteClass =
  | { kind: "forbidden"; reason: string }
  | { kind: "paid-p2" }
  | { kind: "paid-p1" }
  | { kind: "free-known" }
  | { kind: "unknown" }

function classifyRoute(route: ParsedRoute): RouteClass {
  const key = route.key
  const provider = route.provider
  if (provider === "groq") {
    return { kind: "forbidden", reason: "Groq est interdit (7–8K TPM < prompt agent ~9.5K tokens, HTTP 413/429) ; réserve Groq aux micro-appels directs hors subagent." }
  }
  if (provider === "infron" && !key.endsWith(":free")) {
    return { kind: "forbidden", reason: "budget Infron strictement $0 : seuls les modèles `infron/...:free` sont autorisés (jamais de modèle Infron payant)." }
  }
  if (PAID_P2_KEYS.has(key)) return { kind: "paid-p2" }
  if (PAID_P1_KEYS.has(key)) return { kind: "paid-p1" }
  if (FREE_KEYS.has(key)) return { kind: "free-known" }
  return { kind: "unknown" }
}

export default {
  id: "subagent-model-guard",
  setup(ctx: any) {
    const options = ctx?.options ?? {}
    if (options.enabled === false) {
      logInfo("disabled via options.enabled=false")
      return () => {}
    }
    const windowMs = positiveInt(options.windowMs, DEFAULT_WINDOW_MS)
    const activeTtlMs = positiveInt(options.activeTtlMs, DEFAULT_ACTIVE_TTL_MS)
    const maxOpenRouterPerMinute = positiveInt(options.maxOpenRouterPerMinute, DEFAULT_OPENROUTER_PER_MINUTE)
    const openRouterWindowMs = positiveInt(options.openRouterWindowMs, DEFAULT_OPENROUTER_WINDOW_MS)
    const maxFollowUpsPerChild = nonNegativeInt(options.maxFollowUpsPerChild, DEFAULT_MAX_FOLLOW_UPS_PER_CHILD)
    const allowPaidP2 = options.allowPaidP2 === true
    const allowPaidP1ForAll = options.allowPaidP1ForAll === true
    const allowUnknownRoutes = options.allowUnknownRoutes === true
    const configPath = typeof options.configPath === "string" && options.configPath ? options.configPath : DEFAULT_CONFIG_PATH

    const providerCaps: Record<string, number> = { ...PROVIDER_CAPS_DEFAULT }
    if (typeof options.maxPerProvider === "number") {
      const cap = positiveInt(options.maxPerProvider, DEFAULT_MAX_PER_PROVIDER)
      for (const k of Object.keys(providerCaps)) providerCaps[k] = cap
      providerCaps["*"] = cap
    } else if (options.maxPerProvider && typeof options.maxPerProvider === "object") {
      for (const [k, v] of Object.entries(options.maxPerProvider)) {
        providerCaps[k.toLowerCase()] = positiveInt(v, DEFAULT_MAX_PER_PROVIDER)
      }
    } else if (options.maxPerProvider !== undefined) {
      // eslint-disable-next-line no-self-assign
    }
    const defaultProviderCap =
      typeof providerCaps["*"] === "number" ? providerCaps["*"] : DEFAULT_MAX_PER_PROVIDER

    function capFor(provider: string) {
      return providerCaps[provider] ?? defaultProviderCap
    }

    logInfo(
      "loaded",
      `windowMs=${windowMs}`,
      `activeTtlMs=${activeTtlMs}`,
      `maxPerProvider=${defaultProviderCap}`,
      `apinex=${capFor("apinex")}`,
      `routeway=${capFor("routeway")}`,
      `openrouter=${maxOpenRouterPerMinute}/${openRouterWindowMs}ms`,
      `maxFollowUps=${maxFollowUpsPerChild}`,
      `allowPaidP2=${allowPaidP2}`,
      `allowUnknownRoutes=${allowUnknownRoutes}`,
      `configPath=${configPath}`,
    )

    // Dedupe of a retried prompt-hook delivery: the prompt hook is a
    // transform run more than once for the same admission, and it cannot
    // reject anything. Keyed by (session, messageID, model input) rather than
    // by the tool event object, which is cloned between hook invocations.
    const recentResets = new Map<string, number>()
    // sessionID -> current turn bucket { tourKey, routes(display), routeKeys, providers, firstSeenAt, lastSeenAt, messageID }
    const sessions = new Map<string, any>()
    // agentID -> resolved default ParsedRoute (for ctx.agent.get results)
    const agentDefaultCache = new Map<string, ParsedRoute>()
    // sessionID -> boolean (true = primary / no parentID). parentID is immutable.
    const primaryCache = new Map<string, boolean>()
    // Active spawn registry & rate-limit history: shared across locations via
    // globalThis when running inside OpenCode (ctx.location.directory set),
    // isolated per instance in unit tests or when options.sharedState=false.
    const useSharedState = options.sharedState !== false && Boolean(ctx?.location?.directory)
    const reg = getRegistryState(useSharedState)
    const active = reg.active
    const childToActive = reg.childToActive
    const callToActive = reg.callToActive
    const spawnHistory = reg.spawnHistory
    const activeByParent = reg.activeByParent
    const recentlyEndedChildren = reg.recentlyEndedChildren
    const followUpCounts = reg.followUpCounts
    const callToFollowUp = reg.callToFollowUp
    // sessionID -> parentSessionID observed on the session object
    const parentSessionOf = new Map<string, string>()

    // --- opencode.json agent defaults (mtime-cached) ---------------------
    let configCache: { mtimeMs: number; agents: Record<string, any> } | undefined
    function configAgents(): Record<string, any> {
      try {
        const mtimeMs = statSync(configPath).mtimeMs
        if (configCache && configCache.mtimeMs === mtimeMs) return configCache.agents
        const parsed = JSON.parse(readFileSync(configPath, "utf8"))
        const agents = parsed && typeof parsed === "object" && parsed.agents && typeof parsed.agents === "object" ? parsed.agents : {}
        configCache = { mtimeMs, agents }
        return agents
      } catch (error) {
        logWarn("cannot read opencode.json agent defaults (fail-open to fallbacks)", errorMessage(error))
        return {}
      }
    }

    function agentDefaultFromConfig(agent: string): ParsedRoute | undefined {
      if (!agent) return undefined
      const entry = configAgents()[agent]
      return entry ? parseRoute(entry.model) : undefined
    }

    async function agentDefaultFromCtx(agent: string): Promise<ParsedRoute | undefined> {
      if (!agent || typeof ctx?.agent?.get !== "function") return undefined
      const cached = agentDefaultCache.get(agent)
      if (cached) return cached
      try {
        const res = await ctx.agent.get({ agentID: agent })
        const info = unwrapData(res)
        const route = parseRoute(info?.model)
        if (route) agentDefaultCache.set(agent, route)
        return route
      } catch {
        return undefined
      }
    }

    async function sessionModelRoute(sessionID: string): Promise<ParsedRoute | undefined> {
      if (!sessionID || typeof ctx?.session?.get !== "function") return undefined
      try {
        const res = await ctx.session.get({ sessionID })
        return parseRoute(unwrapData(res)?.model)
      } catch {
        return undefined
      }
    }

    async function resolveEffectiveRoute(agent: string, sessionID: string, providedRaw: any): Promise<{ route: ParsedRoute; source: string }> {
      const provided = parseRoute(providedRaw)
      if (provided) return { route: provided, source: "input.model" }
      const fromConfig = agentDefaultFromConfig(agent)
      if (fromConfig) return { route: fromConfig, source: `agents[${agent}].model (opencode.json)` }
      const fromCtx = await agentDefaultFromCtx(agent)
      if (fromCtx) return { route: fromCtx, source: `agent default (${agent})` }
      const builtin = BUILTIN_AGENT_DEFAULTS[agent] ? parseRoute(BUILTIN_AGENT_DEFAULTS[agent]) : undefined
      if (builtin) return { route: builtin, source: `built-in default (${agent})` }
      const fromSession = await sessionModelRoute(sessionID)
      if (fromSession) return { route: fromSession, source: "session model" }
      return { route: parseRoute(FALLBACK_ROUTE)!, source: "fallback" }
    }

    // --- primary session check (anti-nested spawn) -------------------------
    // Returns true when the session is primary (no parentID), false when it
    // is a subagent session. Fails open (true) when the lookup throws/no
    // session object, logging the reason.
    async function isPrimarySession(sessionID: string): Promise<boolean> {
      if (!sessionID) return true
      const cached = primaryCache.get(sessionID)
      if (cached !== undefined) return cached
      if (typeof ctx?.session?.get !== "function") return true
      try {
        const res = await ctx.session.get({ sessionID })
        const session = unwrapData(res)
        if (!session || typeof session !== "object") {
          logWarn("session lookup returned no session (fail-open)", `session=${sessionID}`)
          return true
        }
        const parentID = stringOrEmpty(session.parentID ?? session.parentId ?? session.parent?.id)
        if (parentID) parentSessionOf.set(sessionID, parentID)
        const primary = !parentID
        primaryCache.set(sessionID, primary)
        return primary
      } catch (error) {
        logWarn("session lookup failed (fail-open)", `session=${sessionID}`, errorMessage(error))
        return true
      }
    }

    // --- turn buckets ------------------------------------------------------
    function cleanup(now: number) {
      for (const [sid, entry] of sessions) {
        if (now - entry.lastSeenAt > windowMs) sessions.delete(sid)
      }
      while (sessions.size > MAX_TRACKED_SESSIONS) {
        const oldest = sessions.keys().next().value as string | undefined
        if (oldest === undefined) break
        sessions.delete(oldest)
      }
      for (const [k, at] of recentResets) if (now - at > windowMs) recentResets.delete(k)
    }

    function bucketFor(sessionKey: string, event: any, now: number) {
      cleanup(now)
      // messageID identifies the assistant message (the turn). The per-call
      // `id`/`callID` must NOT be used: parallel calls have distinct ids.
      const messageID = stringOrEmpty(event?.messageID ?? event?.messageId)
      let entry = sessions.get(sessionKey)
      if (messageID) {
        const tourKey = `msg:${messageID}`
        if (!entry || entry.tourKey !== tourKey) {
          entry = { tourKey, routes: new Map<string, string>(), providers: new Set<string>(), firstSeenAt: now, lastSeenAt: now, messageID }
          sessions.set(sessionKey, entry)
        }
      } else {
        // No message id: time-window turn (reset by the prompt hook).
        if (!entry || now - entry.firstSeenAt > windowMs || entry.tourKey.startsWith("msg:")) {
          if (!entry || now - entry.firstSeenAt > windowMs) {
            entry = { tourKey: `win:${now}`, routes: new Map<string, string>(), providers: new Set<string>(), firstSeenAt: now, lastSeenAt: now, messageID: "" }
            sessions.set(sessionKey, entry)
          }
        }
      }
      entry.lastSeenAt = now
      return entry
    }

    // --- active registry ---------------------------------------------------
    function removeActive(id: string, reason: string) {
      const idx = active.findIndex((e) => e.id === id)
      if (idx < 0) return
      const [entry] = active.splice(idx, 1)
      const list = activeByParent.get(entry.parentSession)
      if (list) {
        const next = list.filter((x) => x !== id)
        if (next.length) activeByParent.set(entry.parentSession, next)
        else activeByParent.delete(entry.parentSession)
      }
      for (const [child, aid] of childToActive) if (aid === id) childToActive.delete(child)
      for (const [cid, meta] of callToActive) if (meta.activeId === id) callToActive.delete(cid)
      logInfo("released", `id=${entry.id}`, `session=${entry.parentSession}`, `agent=${entry.agent}`, `route=${entry.route}`, `reason=${reason}`)
    }

    function pruneActive(now: number, reason = "ttl") {
      for (const entry of [...active]) {
        if (now >= entry.expiresAt) removeActive(entry.id, `${reason}-expired`)
      }
      // opportunistic cap
      while (active.length > MAX_ACTIVE_ENTRIES) {
        const oldest = active[0]
        removeActive(oldest.id, "max-entries")
      }
      for (const [child, endedAt] of recentlyEndedChildren) {
        if (now - endedAt > RECENT_ENDED_TTL_MS) recentlyEndedChildren.delete(child)
      }
    }

    function pruneHistory(now: number, provider: string) {
      const hist = spawnHistory[provider]
      if (!hist) return []
      const kept = hist.filter((ts) => now - ts < openRouterWindowMs)
      spawnHistory[provider] = kept
      return kept
    }

    function activeForProvider(provider: string) {
      return active.filter((e) => e.provider === provider)
    }

    function providersWithActive(now: number) {
      pruneActive(now)
      return new Set<string>(active.map((e) => e.provider))
    }

    function registerActive(parentSession: string, agent: string, route: ParsedRoute, tourKey: string, now: number, callID = "") {
      const id = `act_${++reg.activeSeq}`
      const entry = {
        id,
        parentSession,
        agent,
        route: route.display,
        routeKey: route.key,
        provider: route.provider,
        tourKey,
        callID,
        startedAt: now,
        expiresAt: now + activeTtlMs,
      }
      active.push(entry)
      const list = activeByParent.get(parentSession)
      if (list) list.push(id)
      else activeByParent.set(parentSession, [id])
      const hist = spawnHistory[route.provider] ?? (spawnHistory[route.provider] = [])
      hist.push(now)
      if (callID) {
        callToActive.set(callID, {
          activeId: id,
          sessionKey: parentSession,
          tourKey,
          routeKey: route.key,
          provider: route.provider,
          startedAt: now,
        })
      }
      return entry
    }

    function bindChildToActive(entry: any, childSessionID: string, source: string) {
      if (!entry || !childSessionID) return false
      entry.childSession = childSessionID
      childToActive.set(childSessionID, entry.id)
      // Handle race where the child session ended before execute.after bound it.
      if (recentlyEndedChildren.has(childSessionID)) {
        recentlyEndedChildren.delete(childSessionID)
        removeActive(entry.id, `${source}-already-ended`)
      }
      return true
    }

    function rollbackFailedSpawn(callID: string) {
      const meta = callToActive.get(callID)
      if (!meta) return
      callToActive.delete(callID)
      removeActive(meta.activeId, "tool-error-rollback")
      const hist = spawnHistory[meta.provider]
      if (hist) {
        const idx = hist.lastIndexOf(meta.startedAt)
        if (idx >= 0) hist.splice(idx, 1)
      }
      const bucket = sessions.get(meta.sessionKey)
      if (bucket && bucket.tourKey === meta.tourKey) {
        bucket.routes.delete(meta.routeKey)
        const providers = new Set<string>()
        for (const r of bucket.routes.values()) {
          const parsed = parseRoute(r)
          if (parsed) providers.add(parsed.provider)
        }
        bucket.providers = providers
      }
    }

    function refreshFollowUp(parentSession: string, route: ParsedRoute | undefined, sessionID: string, now: number) {
      const key = route?.key
      // Same reason as before: first match of the same route on this parent,
      // otherwise the most recent active entry of this parent (the first
      // follow-up is almost always to the most recently spawned child).
      const mine = active.filter((e) => e.parentSession === parentSession)
      let target = key ? mine.find((e) => e.routeKey === key) : undefined
      if (!target && mine.length === 1) target = mine[0]
      if (!target && mine.length > 0) target = mine[mine.length - 1]
      if (!target) return false
      target.expiresAt = now + activeTtlMs
      if (!target.childSession) {
        target.childSession = sessionID
        childToActive.set(sessionID, target.id)
      }
      return true
    }

    // --- suggestions -------------------------------------------------------
    function freeAlternatives(agent: string, opts: { excludeKeys?: Set<string>; excludeProviders?: Set<string>; fresh?: boolean; limit?: number } = {}): string[] {
      const excludeKeys = opts.excludeKeys ?? new Set<string>()
      const excludeProviders = opts.excludeProviders ?? new Set<string>()
      const pool = SUGGESTION_POOLS[agent] ?? FREE_UNION_ROUTES
      const seen = new Set<string>()
      const out: string[] = []
      for (const candidate of pool) {
        const parsed = parseRoute(candidate)
        if (!parsed) continue
        if (excludeKeys.has(parsed.key)) continue
        if (excludeProviders.has(parsed.provider)) continue
        if (seen.has(parsed.provider)) continue
        const allowedKeys = AGENT_FREE_KEYS[agent]
        if (allowedKeys && !allowedKeys.has(parsed.key)) continue
        if (!opts.fresh && classifyRoute(parsed).kind !== "free-known") continue
        seen.add(parsed.provider)
        out.push(parsed.display)
        if (out.length >= (opts.limit ?? 4)) break
      }
      return out
    }

    function altText(alternatives: string[]) {
      return alternatives.length ? alternatives.map((a) => `"${a}"`).join(", ") : "(aucune alternative gratuite autorisée pour cet agent — attends la fin d'un worker ou change d'agent)"
    }

    // --- route policy check --------------------------------------------------
    // Throws on violation, returns a short classification string otherwise.
    function enforceRoutePolicy(agent: string, route: ParsedRoute): string {
      const cls = classifyRoute(route)
      if (cls.kind === "forbidden") {
        logInfo("blocked", `agent=${agent}`, `route=${route.display}`, "forbidden-provider-or-paid-infron")
        throw new Error(`[subagent-model-guard] Route "${route.display}" INTERDITE pour l'agent ${agent} : ${cls.reason}`)
      }
      if (cls.kind === "paid-p2") {
        if (!allowPaidP2) {
          logInfo("blocked", `agent=${agent}`, `route=${route.display}`, "paid-p2-or-go-heavy-denied")
          const isGoHeavy = route.provider === "opencode-go"
          throw new Error(
            isGoHeavy
              ? `[subagent-model-guard] Route OpenCode Go lourde "${route.display}" ($2-$4/M) refusée en auto-spawn : ` +
                  `réservée à une demande explicite utilisateur pour protéger la fenêtre 5 h Go (20 %/5 h). ` +
                  `Utilise une route gratuite ou Go économique/Pro autorisée pour ${agent} : ${altText(freeAlternatives(agent, { excludeKeys: new Set([route.key]) }))}.`
              : `[subagent-model-guard] Route Tier P2 payante "${route.display}" refusée : Tier P2 = "EXPLICIT USER REQUEST ONLY" ` +
                  `(AGENTS.md §2) — demande explicite utilisateur requise, jamais d'auto-spawn en boucle subagent. ` +
                  `Reste sur une route gratuite ou Go autorisée pour ${agent} : ${altText(freeAlternatives(agent, { excludeKeys: new Set([route.key]) }))}.`,
          )
        }
        return "paid-p2-allowed"
      }
      if (cls.kind === "paid-p1") {
        const isReviewer = agent === "reviewer"
        if (!isReviewer && !allowPaidP1ForAll) {
          logInfo("blocked", `agent=${agent}`, `route=${route.display}`, "paid-p1-non-reviewer")
          throw new Error(
            `[subagent-model-guard] Route d'escalade "${route.display}" (Go haut-coût / Tier P1) réservée à l'agent \`reviewer\` (AGENTS.md §2 : escalation chirurgicale). ` +
              `Utilise l'agent \`reviewer\` pour cette route, ou choisis une route autorisée pour ${agent} : ` +
              `${altText(freeAlternatives(agent, { excludeKeys: new Set([route.key]) }))}.`,
          )
        }
        if (agent === "reviewer") {
          const allowed = AGENT_FREE_KEYS.reviewer
          if (allowed && !allowed.has(route.key)) {
            logInfo("blocked", `agent=reviewer`, `route=${route.display}`, "paid-p1-off-line")
            throw new Error(
              `[subagent-model-guard] Route Tier P1 "${route.display}" hors ligne reviewer : utilise une des routes P1 de la ligne reviewer ` +
                `(${PAID_P1_ROUTES.join(", ")}).`,
            )
          }
          return "paid-p1-reviewer"
        }
        return "paid-p1-allowed"
      }
      if (cls.kind === "unknown") {
        if (!allowUnknownRoutes) {
          logInfo("blocked", `agent=${agent}`, `route=${route.display}`, "unknown-route")
          throw new Error(
            `[subagent-model-guard] Route "${route.display}" hors matrice AGENTS.md (aucune ligne de la section 2 ne la liste, et aucun modèle payant P1/P2 connu). ` +
              `Choisis une route gratuite autorisée pour ${agent} : ${altText(freeAlternatives(agent, { excludeKeys: new Set([route.key]) }))}.`,
          )
        }
        return "unknown-allowed"
      }
      // free-known: specialists must stay on their own row
      const allowed = AGENT_FREE_KEYS[agent]
      if (allowed && !allowed.has(route.key)) {
        logInfo("blocked", `agent=${agent}`, `route=${route.display}`, "route-off-agent-line")
        throw new Error(
          `[subagent-model-guard] Route gratuite "${route.display}" hors de la ligne de l'agent ${agent} (AGENTS.md §2) : ` +
            `cet agent doit utiliser une route de sa propre ligne. Routes autorisées pour ${agent} : ` +
            `${altText(freeAlternatives(agent, { excludeKeys: new Set([route.key]) }))}.`,
        )
      }
      return "free-allowed"
    }

    // --- concurrency checks ----------------------------------------------------
    // Order matters: same-turn provider spread, then the HARD numeric caps /
    // sliding window (always reachable and precise messages), then the SOFT
    // active-provider exclusivity (only when a free allowed route exists on
    // another provider).
    function enforceProviderCapacity(agent: string, route: ParsedRoute, parentSession: string, bucket: any, now: number): void {
      const provider = providerOf(route)

      // (1) Same turn, same provider (different model): forbidden when free
      // routes allowed for the agent exist on providers not yet used in the turn.
      if (bucket.providers.has(provider)) {
        const alternatives = freeAlternatives(agent, { excludeKeys: new Set(bucket.routes.keys()), excludeProviders: new Set(bucket.providers) })
        if (alternatives.length > 0) {
          logInfo("blocked", `session=${parentSession}`, `agent=${agent}`, `route=${route.display}`, `tour=${bucket.tourKey}`, "same-provider-same-turn")
          throw new Error(
            `[subagent-model-guard] Deux spawns parallèles sur le même provider "${provider}" dans ce tour (même avec un modèle différent) : ` +
              `le provider "${provider}" est déjà utilisé par un subagent de ce tour. ` +
              `Disperse les providers dès le 1er tour (AGENTS.md §1) : routes déjà prises dans ce tour : ` +
              `${[...bucket.routes.values()].join(", ")}. Utilise par exemple ${altText(alternatives)}.`,
          )
        }
      }

      // (2) Hard cap per provider (all parents/primaries).
      const cap = capFor(provider)
      const current = activeForProvider(provider).length
      if (current >= cap) {
        const alternatives = freeAlternatives(agent, { excludeKeys: new Set([route.key]), excludeProviders: new Set([provider]) })
        logInfo("blocked", `session=${parentSession}`, `agent=${agent}`, `route=${route.display}`, `tour=${bucket.tourKey}`, `provider-cap=${current}/${cap}`)
        throw new Error(
          `[subagent-model-guard] Cap de concurrence atteint pour le provider "${provider}" (${current}/${cap} actif(s) — ${CAPPED_PROVIDERS.has(provider) ? "5 RPM partagés, max 1 worker" : "cap provider"}) : ` +
            `attends la fin d'un worker actif ou choisis un autre provider : ${altText(alternatives)}.`,
        )
      }

      // (3) Provider sliding window (openrouter: 20/min by default).
      if (provider === "openrouter") {
        const hist = pruneHistory(now, provider)
        if (hist.length >= maxOpenRouterPerMinute) {
          const alternatives = freeAlternatives(agent, { excludeKeys: new Set([route.key]), excludeProviders: new Set(["openrouter"]) })
          logInfo("blocked", `session=${parentSession}`, `agent=${agent}`, `route=${route.display}`, `tour=${bucket.tourKey}`, `provider-window=${hist.length}/${maxOpenRouterPerMinute}`)
          throw new Error(
            `[subagent-model-guard] Fenêtre glissante OpenRouter atteinte : ${hist.length} spawns sur les ${Math.round(openRouterWindowMs / 1000)} s ` +
              `(max ${maxOpenRouterPerMinute}/min, 1 000 RPD / 20 RPM partagés). Attends ou utilise un autre provider : ${altText(alternatives)}.`,
          )
        }
      }

      // (4) Soft active-provider exclusivity: a provider already busy in the
      // registry refuses a new spawn when a free allowed route for the agent
      // exists on another provider (in practice 1 concurrent/provider).
      const activeProviders = providersWithActive(now)
      if (activeProviders.has(provider)) {
        const alternatives = freeAlternatives(agent, {
          excludeKeys: new Set([...bucket.routes.keys(), route.key]),
          excludeProviders: new Set([provider, ...activeProviders]),
        })
        if (alternatives.length > 0) {
          logInfo("blocked", `session=${parentSession}`, `agent=${agent}`, `route=${route.display}`, `tour=${bucket.tourKey}`, "provider-already-active")
          throw new Error(
            `[subagent-model-guard] Provider "${provider}" déjà occupé par un subagent actif (registre actif) : ` +
              `pas de 2e worker concurrent sur le même provider tant qu'une alternative gratuite autorisée pour ${agent} existe sur un autre provider. ` +
              `Utilise par exemple ${altText(alternatives)}.`,
          )
        }
      }
    }

    async function beforeTool(event: any) {
      const name = toolName(event)
      if (!GUARDED_TOOLS.has(name)) return

      const input = inputOf(event)
      const sessionID = sessionIDOf(event)
      const sessionKey = sessionID || "__unknown__"
      const rawAgent = stringOrEmpty(input.agent ?? input.agentID) || stringOrEmpty(event?.agent)
      const agent = rawAgent ? rawAgent.toLowerCase() : "(unknown agent)"

      // (a) Anti-nested spawn: only primary sessions (no parentID) may spawn.
      const primary = await isPrimarySession(sessionID)
      if (!primary) {
        logInfo("blocked", `session=${sessionKey}`, `agent=${agent}`, "nested-spawn-denied", `parent=${parentSessionOf.get(sessionID) ?? "?"}`)
        throw new Error(
          `[subagent-model-guard] Spawn imbriqué refusé : la session ${sessionKey} est une session subagent (parentID=` +
            `${parentSessionOf.get(sessionID) ?? "?"}) ; seuls les agents primaires orchestrateurs peuvent appeler \`subagent\`. ` +
            `Ne délègue jamais depuis un subagent : rends ton résultat à l'agent primaire.`,
        )
      }

      // Follow-up to an existing subagent session: not a new spawn. Consumes
      // no concurrency slot and refreshes the TTL of the matching active entry,
      // but still validates an explicitly provided model against route policy
      // and caps cumulative follow-ups per child so step caps cannot be bypassed.
      const followUpSessionID = stringOrEmpty(input.sessionID ?? input.sessionId)
      if (followUpSessionID) {
        const now = Date.now()
        pruneActive(now)
        const followRoute = parseRoute(input.model)
        if (isModelProvided(input.model)) {
          if (!followRoute) {
            throw new Error(
              `[subagent-model-guard] Modèle invalide "${String(input.model)}" sur follow-up : utilise le format exact "provider/model".`,
            )
          }
          enforceRoutePolicy(agent, followRoute)
        }
        const usedFollowUps = followUpCounts.get(followUpSessionID) ?? 0
        if (usedFollowUps >= maxFollowUpsPerChild) {
          logInfo("blocked", `session=${sessionKey}`, `agent=${agent}`, "follow-up-cap", `childSession=${followUpSessionID}`, `${usedFollowUps}/${maxFollowUpsPerChild}`)
          throw new Error(
            `[subagent-model-guard] Limite de reprises atteinte pour le sous-agent ${followUpSessionID} (${usedFollowUps}/${maxFollowUpsPerChild}) : ` +
              `empiler des follow-ups via \`sessionID\` contourne le plafond d'étapes (AGENTS.md §1) et provoque des compactions internes. ` +
              `Résume ce qu'il a trouvé et lance un NOUVEAU sous-agent frais et borné (sans \`sessionID\`), ou escalade une fois à \`architect\`.`,
          )
        }
        if (followUpCounts.size >= MAX_TRACKED_SESSIONS && !followUpCounts.has(followUpSessionID)) {
          const oldest = followUpCounts.keys().next().value as string | undefined
          if (oldest !== undefined) followUpCounts.delete(oldest)
        }
        followUpCounts.set(followUpSessionID, usedFollowUps + 1)
        const followCallID = callIDOf(event)
        if (followCallID) callToFollowUp.set(followCallID, followUpSessionID)
        const refreshed = refreshFollowUp(sessionKey, followRoute, followUpSessionID, now)
        logInfo(
          "allow",
          `session=${sessionKey}`,
          `agent=${agent}`,
          "follow-up",
          `childSession=${followUpSessionID}`,
          `count=${usedFollowUps + 1}/${maxFollowUpsPerChild}`,
          refreshed ? "ttl-refreshed" : "no-active-match",
        )
        return
      }

      const now = Date.now()
      pruneActive(now)
      const bucket = bucketFor(sessionKey, event, now)
      const modelProvided = isModelProvided(input.model)
      const { route, source } = await resolveEffectiveRoute(agent, sessionID, modelProvided ? input.model : undefined)

      // (b) Route policy (matrix AGENTS.md section 2).
      const routeClass = enforceRoutePolicy(agent, route)

      // (3) Duplicate route in the same turn (existing rule). A retried
      // prompt-hook delivery (same admission replayed) re-issues the same
      // tool event: the bucket was reset by the prompt hook, and the hash of
      // (session, messageID, model input) is recognised to keep the duplicate
      // verdict deterministic.
      const dedupeKey = `${sessionKey}|${stringOrEmpty(event?.messageID ?? event?.messageId)}|${route.key}`
      const resetAt = recentResets.get(dedupeKey)
      const retriedAfterPromptReset = !bucket.routes.has(route.key) && resetAt !== undefined && now - resetAt <= windowMs && modelProvided
      if (retriedAfterPromptReset) {
        recentResets.delete(dedupeKey)
        bucket.routes.set(route.key, route.display)
      }
      if (bucket.routes.has(route.key)) {
        const taken = [...bucket.routes.values()]
        const alternatives = freeAlternatives(agent, { excludeKeys: new Set(bucket.routes.keys()), excludeProviders: new Set([...bucket.providers]) })
        if (!alternatives.length) {
          const fallbackAlternatives = freeAlternatives(agent, { excludeKeys: new Set(bucket.routes.keys()) })
          alternatives.push(...fallbackAlternatives)
        }
        logInfo(
          "blocked",
          `session=${sessionKey}`,
          `agent=${agent}`,
          `route=${route.display}`,
          `tour=${bucket.tourKey}`,
          modelProvided ? "explicit-model-duplicate" : "missing-model-duplicate-default",
        )
        const alts = altText(alternatives)
        if (!modelProvided) {
          throw new Error(
            `[subagent-model-guard] Tu lances un second subagent dans le même tour sur la route "${route.display}" ` +
              `(défaut de l'agent ${agent} : ${source}), déjà utilisée dans ce tour. Le champ \`model\` est maintenant OBLIGATOIRE : ` +
              `repasse ce spawn avec un \`model\` explicite différent, au format exact "provider/model" ` +
              `(variante optionnelle : "provider/model#variant"), par exemple ${alts}. ` +
              `Routes déjà prises dans ce tour : ${taken.join(", ")}.`,
          )
        }
        throw new Error(
          `[subagent-model-guard] Route "${route.display}" déjà utilisée dans ce tour par un autre subagent : ` +
            `deux spawns ne peuvent pas partager le même provider/model dans un même tour. ` +
            `Routes déjà prises dans ce tour : ${taken.join(", ")}. ` +
            `Choisis une route différente au format exact "provider/model", par exemple ${alts}.`,
        )
      }

      // (c) Provider spread, active-provider exclusivity, caps, sliding window.
      enforceProviderCapacity(agent, route, sessionKey, bucket, now)

      // Commit: bucket + active registry.
      const callID = callIDOf(event)
      bucket.routes.set(route.key, route.display)
      bucket.providers.add(providerOf(route))
      registerActive(sessionKey, agent, route, bucket.tourKey, now, callID)
      logInfo(
        "allow",
        `session=${sessionKey}`,
        `agent=${agent}`,
        `route=${route.display}`,
        `tour=${bucket.tourKey}`,
        `source=${source}`,
        modelProvided ? "explicit-model" : "implicit-default",
        `class=${routeClass}`,
        `active=${activeForProvider(route.provider).length}/${capFor(route.provider)}`,
      )
    }

    function afterTool(event: any) {
      try {
        const name = toolName(event)
        if (!GUARDED_TOOLS.has(name)) return
        const callID = callIDOf(event)
        const input = inputOf(event)
        const followUpSessionID = stringOrEmpty(input.sessionID ?? input.sessionId)
        const isFollowUp = Boolean(followUpSessionID)
        if (isFollowUp) {
          const trackedChild = callID ? callToFollowUp.get(callID) : undefined
          if (callID) callToFollowUp.delete(callID)
          if (event?.status === "error") {
            const targetChild = trackedChild || followUpSessionID
            const prev = followUpCounts.get(targetChild) ?? 0
            if (prev <= 1) followUpCounts.delete(targetChild)
            else followUpCounts.set(targetChild, prev - 1)
            logInfo("rollback", `followUpChild=${targetChild}`, `remaining=${Math.max(0, prev - 1)}/${maxFollowUpsPerChild}`)
          }
          return
        }
        if (event?.status === "error") {
          if (callID) rollbackFailedSpawn(callID)
          return
        }
        const childSessionID = extractChildSessionIDFromResult(event?.result)
        const meta = callID ? callToActive.get(callID) : undefined
        if (callID) callToActive.delete(callID)
        if (!childSessionID || isFollowUp) return
        let entry = meta ? active.find((e) => e.id === meta.activeId) : undefined
        if (!entry && !childToActive.has(childSessionID)) {
          const parentSession = sessionIDOf(event)
          if (parentSession) {
            const mine = active.filter((e) => e.parentSession === parentSession && !e.childSession)
            if (mine.length > 0) entry = mine[mine.length - 1]
          }
        }
        if (entry) {
          bindChildToActive(entry, childSessionID, "execute.after")
          logInfo("bound", `id=${entry.id}`, `childSession=${childSessionID}`, `route=${entry.route}`)
        }
      } catch (error) {
        logWarn("afterTool hook error (ignored)", errorMessage(error))
      }
    }

    async function onPrompt(event: any) {
      try {
        const sessionID = sessionIDOf(event)
        if (!sessionID) return
        // Reset the TURN bucket only: the active registry is kept because a
        // previously spawned worker may still be running.
        const entry = sessions.get(sessionID)
        if (entry) {
          sessions.delete(sessionID)
          const messageID = stringOrEmpty(entry.messageID)
          if (messageID) {
            const at = Date.now()
            for (const key of entry.routes.keys()) recentResets.set(`${sessionID}|${messageID}|${key}`, at)
          }
          logInfo("reset", `session=${sessionID}`, "new user prompt", `tour=${entry.tourKey}`, `routes=[${[...entry.routes.values()].join(", ")}]`)
        }
        cleanup(Date.now())
      } catch (error) {
        // Never throw from the prompt hook.
        logWarn("prompt hook error (ignored)", errorMessage(error))
      }
    }

    // Release an active entry when a worker (child) session ends. The hook /
    // event carries the child sessionID; `background` non-empty means the
    // session is only pausing for its own background work, not finished.
    // Without a child binding (events do not always expose the child id at
    // spawn time), nothing is released here: TTL remains the backstop.
    function releaseByChildSession(childSessionID: string, reason: string) {
      const direct = childToActive.get(childSessionID)
      if (direct) {
        removeActive(direct, reason)
        return true
      }
      recentlyEndedChildren.set(childSessionID, Date.now())
      return false
    }

    function onIdle(event: any) {
      try {
        const sessionID = sessionIDOf(event)
        if (!sessionID) return
        const background = Array.isArray(event?.background) ? event.background : []
        // Opportunistically bind any still-unbound subagent background jobs
        // exposed on a parent's experimental.idle event.
        for (const job of background) {
          const jobAgent = typeof job?.agent === "string" ? job.agent.trim().toLowerCase() : ""
          if (job?.kind === "subagent" && typeof job.childSessionID === "string" && job.childSessionID && !childToActive.has(job.childSessionID)) {
            const unbound = active.find((e) => e.parentSession === sessionID && !e.childSession && (!jobAgent || e.agent === jobAgent))
            if (unbound) bindChildToActive(unbound, job.childSessionID, "idle-bg")
          }
        }
        if (background.length > 0) return
        // Child idle: release its active entry.
        if (childToActive.has(sessionID)) {
          releaseByChildSession(sessionID, "child-idle")
          return
        }
        // Record end in case execute.after binds this child slightly later.
        recentlyEndedChildren.set(sessionID, Date.now())
        // A parent session going idle does NOT mean its children stopped
        // (subagents run in background, the parent may idle while one is
        // still running): only prune TTL here.
        pruneActive(Date.now(), "idle")
      } catch (error) {
        logWarn("idle hook error (ignored)", errorMessage(error))
      }
    }

    const TERMINAL_SESSION_EVENTS = new Set([
      "session.idle",
      "session.execution.failed",
      "session.execution.interrupted",
      "session.archived",
      "session.deleted",
    ])

    function onSessionEvent(event: any) {
      try {
        const type = stringOrEmpty(event?.type)
        const data = unwrapData(event?.data ?? event)
        const sessionID = stringOrEmpty(data?.sessionID ?? data?.sessionId ?? data?.session?.id ?? data?.id)
        if (!sessionID) return
        if (type === "session.idle") {
          const background = Array.isArray(data?.background) ? data.background : []
          if (background.length > 0) return
        }
        if (TERMINAL_SESSION_EVENTS.has(type)) {
          releaseByChildSession(sessionID, type)
        }
      } catch (error) {
        logWarn("event handler error (ignored)", errorMessage(error))
      }
    }

    const timer = setInterval(() => {
      const now = Date.now()
      cleanup(now)
      pruneActive(now, "timer")
      for (const provider of Object.keys(spawnHistory)) pruneHistory(now, provider)
    }, Math.max(1000, Math.min(windowMs, activeTtlMs)))
    ;(timer as any)?.unref?.()

    const registrations: any[] = []
    return Promise.all([
      ctx.tool.hook("execute.before", beforeTool),
      ctx.tool.hook("execute.after", afterTool),
      ctx.session.hook("prompt", onPrompt),
      ctx.session.hook("experimental.idle", onIdle),
    ]).then(async (res) => {
      for (const r of res) if (r) registrations.push(r)
      // Best-effort event subscription for worker session lifecycle.
      if (typeof ctx?.event?.subscribe === "function") {
        try {
          const controller = new AbortController()
          const iterable = ctx.event.subscribe({
            types: [
              "session.idle",
              "session.execution.failed",
              "session.execution.interrupted",
              "session.archived",
              "session.deleted",
            ],
            signal: controller.signal,
          })
          registrations.push({ dispose: async () => controller.abort() })
          void (async () => {
            try {
              for await (const event of iterable) onSessionEvent(event)
            } catch {
              /* stream aborted or unsupported event type: TTL remains the backstop */
            }
          })()
        } catch (error) {
          logWarn("event.subscribe unavailable (TTL fallback only)", errorMessage(error))
        }
      }
      return () => {
        clearInterval(timer)
        sessions.clear()
        recentResets.clear()
        if (!useSharedState) {
          active.length = 0
          activeByParent.clear()
          childToActive.clear()
          callToActive.clear()
          recentlyEndedChildren.clear()
          followUpCounts.clear()
          callToFollowUp.clear()
        }
        for (const r of registrations) {
          try {
            if (typeof r?.dispose === "function") void r.dispose()
          } catch {
            /* ignore */
          }
        }
      }
    })
  },
}
