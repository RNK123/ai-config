// Subagent model guard for OpenCode V2.
//
// Technically enforces the AGENTS.md delegation & routing rules for the
// `subagent` tool (plus the V1 alias `task`):
//
//  1. Anti-nested spawn: a session that has a parentID (i.e. a subagent) can
//     never spawn another subagent (defense in depth on top of the `subagent`
//     permission deny in opencode.json). Parent lookup is cached per session;
//     known children are always denied and lookup errors fail closed (with a
//     log, uncached so transient blips can recover on retry).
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
//     Disallowed, quota-blocked, cooling, or tier-mismatched model choices are
//     silently rewritten to the best ranked healthy allowed route for that
//     agent. Throws remain only when no healthy allowed alternative exists.
//  3. Turn duplicate (existing rule): in a single turn (assistant messageID;
//     180 s window fallback), never two new spawns on the same provider/model.
//     Duplicate / same-provider / capacity conflicts rewrite to another healthy
//     allowed route when one exists; otherwise they throw.
//  4. Provider retry fallback (main sessions AND subagents): classify hard
//     limits vs transient errors across every provider (`inferaft`,
//     `openrouter`, `infron`, `groq`, `apinex`, `routeway`, `tokenlab`,
//     `cheapllm`, `opencode`, `opencode-go`). Hard limits (daily/5h/RPD/
//     token-window quota, HTTP 402/404, Zen `free-limit`/`go-active`, Go
//     quota exhaustion) record cooldown immediately and switch on
//     `attempt >= 1`. Transient errors (plain 429/overload, 5xx, transport)
//     record an escalating model cooldown and switch on `attempt >= 2`
//     (or `attempt >= 1` when already cooling). Shared-quota failures cool
//     the whole provider; `opencode-go` overload stays model-only, while Go
//     quota exhaustion cools metered Go models and still allows off-quota
//     routes. Pre-spawn reroutes cooling models/providers using local state,
//     `opencode-cooldowns.json`, and every `router-state.json`
//     `provider_cooldowns` / `model_cooldowns` entry. Inferaft token-window
//     `hardBlock` reroutes instead of throwing when a healthy alternative
//     exists.
//  4b. Worker diversity: `worker` / `explore` / `fast` / `general` apply a
//     soft ranking penalty when a candidate matches the primary session's
//     exact `provider/model` (variant stripped). A healthy distinct free/eco
//     route wins; the primary model is kept only when it is still the best
//     remaining option.
//  5. Provider spread & concurrency caps (active registry, survives prompts,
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

import { chmodSync, closeSync, mkdirSync, openSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { CAPPED_PROVIDERS, INFERAFT_FREE_MODELS, PROVIDER_CAPS_DEFAULT } from "./routes.ts"
import { getGoPeakMultiplier, readDynamicRoutes, STATIC_ROUTE_OVERLAY, type DynamicRouteOverlay } from "./dynamic-routes.ts"
import { NORMAL_PACING, isConcurrency429, isDailyQuotaText, isTransientCapacity429, knownResetMsForProvider, readQuotaPacing } from "./quota.ts"
import {
  DEFAULT_LATENCY_STATS_PATH,
  DEFAULT_OPENCODE_DB_PATH,
  DIVERSITY_AGENTS,
  HIGH_VOLUME_AGENTS,
  LAST_RESORT_GO,
  LatencyTracker,
  adaptiveRankScore,
  rankAdaptiveRoutes,
} from "./adaptive-routes.ts"

const MANAGED_POLICY_PROVIDERS = new Set(['infron','inferaft','openrouter','opencode','opencode-go','groq','routeway','apinex','tokenlab','cheapllm'])

function isLocalBaseUrl(rawUrl: any): boolean {
  const url = String(rawUrl ?? "").trim()
  if (!url) return false
  try {
    const parsed = new URL(url)
    const host = String(parsed.hostname || "").toLowerCase()
    return (
      host === "localhost" ||
      host === "127.0.0.1" ||
      host === "::1" ||
      host === "[::1]" ||
      host === "0.0.0.0"
    )
  } catch {
    return false
  }
}

function isPlaceholderSecret(rawKey: any): boolean {
  const key = String(rawKey ?? "").trim()
  if (!key) return false
  return (
    /^__YOUR_[A-Z0-9_]+__$/i.test(key) ||
    /^<YOUR_[^>]+>$/i.test(key) ||
    /^(?:changeme|replace[_-]?me|placeholder|todo|none|null)$/i.test(key)
  )
}

const LOG_PREFIX = "[subagent-model-guard]"
const DEFAULT_CONFIG_PATH = `${process.env.HOME ?? ""}/.config/opencode/opencode.json`
const DEFAULT_ROUTER_STATE_PATH = `${process.env.HOME ?? ""}/.gemini/config/free-router/router-state.json`
const DEFAULT_OPENCODE_COOLDOWNS_PATH = `${process.env.HOME ?? ""}/.gemini/config/free-router/opencode-cooldowns.json`
const DEFAULT_WINDOW_MS = 180_000
const DEFAULT_ACTIVE_TTL_MS = 600_000
const DEFAULT_MAX_PER_PROVIDER = 2
const DEFAULT_OPENROUTER_PER_MINUTE = 20
const DEFAULT_OPENROUTER_WINDOW_MS = 60_000
const DEFAULT_MAX_FOLLOW_UPS_PER_CHILD = 1
const DEFAULT_ZEN_COOLDOWN_MS = 3_600_000
const MIN_ZEN_COOLDOWN_MS = 300_000
const MAX_ZEN_COOLDOWN_MS = 14_400_000
const ROUTER_STATE_CACHE_TTL_MS = 10_000
const FALLBACK_ROUTE = "opencode-go/beam-contributor"
const OVERLOAD_COOLDOWN_STEPS_MS = [60_000, 120_000, 300_000, 600_000] as const
const MAX_OVERLOAD_COOLDOWN_MS = 600_000
const OVERLOAD_RETRY_DELAY_MS = 250
const HARD_LIMIT_DEFAULT_MS = 3_600_000
const APINEX_402_COOLDOWN_MS = 18 * 3_600_000
const ZEN_GO_ACTIVE_FALLBACK_MS = 75 * 60_000
const MODEL_UNAVAILABLE_COOLDOWN_MS = 21_600_000
const GROQ_SHORT_LIMIT_DEFAULT_MS = 60_000
const MAX_TRACKED_SESSIONS = 500
const MAX_ACTIVE_ENTRIES = 500
const RECENT_ENDED_TTL_MS = 30_000
const OPENCODE_COOLDOWNS_LOCK_WAIT_MS = 25
const OPENCODE_COOLDOWNS_LOCK_STALE_MS = 10_000
const SESSION_LOOKUP_TIMEOUT_MS = 4_000
const CLEANUP_THROTTLE_MS = 5_000
const SHARED_STATE_KEY = Symbol.for("opencode.subagent-model-guard.state.v1")
const SHARED_PRIMARY_CACHE_KEY = Symbol.for("opencode.primary-session-cache.v1")

function getSharedPrimaryCache(): Map<string, { primary: boolean; parentID: string }> {
  const g = globalThis as any
  if (!(g[SHARED_PRIMARY_CACHE_KEY] instanceof Map)) {
    g[SHARED_PRIMARY_CACHE_KEY] = new Map<string, { primary: boolean; parentID: string }>()
  }
  return g[SHARED_PRIMARY_CACHE_KEY]
}

function sleepSyncMs(ms: number): void {
  if (!(ms > 0)) return
  try {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
  } catch {
    /* avoid CPU-spinning fallback when Atomics.wait is unavailable */
  }
}

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (err: any) {
    return err?.code === "EPERM"
  }
}

function readLockFileInfo(lockPath: string): { ino: number; mtimeMs: number; raw: string } | null {
  try {
    const st = statSync(lockPath)
    const raw = readFileSync(lockPath, "utf8").trim()
    return { ino: st.ino, mtimeMs: st.mtimeMs, raw }
  } catch {
    return null
  }
}

function unlinkIfSameInode(filePath: string, expectedIno: number): boolean {
  try {
    const st = statSync(filePath)
    if (st.ino !== expectedIno) return false
    unlinkSync(filePath)
    return true
  } catch {
    return false
  }
}

function withCooldownsFileLock<T>(targetPath: string, fn: () => T): { acquired: boolean; value?: T } {
  const dir = dirname(targetPath)
  mkdirSync(dir, { recursive: true })
  const lockPath = join(dir, ".opencode-cooldowns.wlock")
  const token = `${process.pid}:${Date.now()}:${Math.random().toString(36).slice(2, 10)}`
  const deadline = Date.now() + OPENCODE_COOLDOWNS_LOCK_WAIT_MS
  let acquired = false
  while (Date.now() <= deadline) {
    try {
      const fd = openSync(lockPath, "wx", 0o600)
      try {
        writeFileSync(fd, `${token}\n`, "utf8")
      } finally {
        closeSync(fd)
      }
      acquired = true
      break
    } catch (err: any) {
      if (err?.code !== "EEXIST") break
      try {
        const info = readLockFileInfo(lockPath)
        if (!info) continue
        const ageMs = Date.now() - info.mtimeMs
        let ownerDead = false
        const pid = Number.parseInt(info.raw.split(":")[0] || "", 10)
        if (Number.isInteger(pid) && pid > 0 && !isPidAlive(pid)) ownerDead = true
        if (ownerDead || ageMs > OPENCODE_COOLDOWNS_LOCK_STALE_MS) {
          // Serialize stale-lock reclaim across concurrent processes via O_EXCL mutex
          // and re-verify inode + token before unlinking so we never steal a fresh lock.
          const reclaimPath = `${lockPath}.reclaim`
          let reclaimFd: number | null = null
          try {
            reclaimFd = openSync(reclaimPath, "wx", 0o600)
          } catch (rErr: any) {
            if (rErr?.code === "EEXIST") {
              try {
                const rst = statSync(reclaimPath)
                if (Date.now() - rst.mtimeMs > OPENCODE_COOLDOWNS_LOCK_STALE_MS) {
                  unlinkIfSameInode(reclaimPath, rst.ino)
                }
              } catch {
                /* ignore */
              }
            }
          }
          if (reclaimFd !== null) {
            try {
              closeSync(reclaimFd)
              const info2 = readLockFileInfo(lockPath)
              if (info2) {
                const age2 = Date.now() - info2.mtimeMs
                const pid2 = Number.parseInt(info2.raw.split(":")[0] || "", 10)
                const ownerDead2 = Number.isInteger(pid2) && pid2 > 0 && !isPidAlive(pid2)
                if (
                  info2.ino === info.ino &&
                  info2.raw === info.raw &&
                  (ownerDead2 || age2 > OPENCODE_COOLDOWNS_LOCK_STALE_MS)
                ) {
                  unlinkIfSameInode(lockPath, info2.ino)
                }
              }
            } catch {
              /* lock already gone or replaced */
            } finally {
              try {
                unlinkSync(reclaimPath)
              } catch {
                /* ignore */
              }
            }
            continue
          }
        }
      } catch {
        /* lock vanished; retry immediately */
        continue
      }
      sleepSyncMs(8)
    }
  }
  if (!acquired) return { acquired: false }
  try {
    return { acquired: true, value: fn() }
  } finally {
    try {
      const current = readFileSync(lockPath, "utf8").trim()
      if (current === token) unlinkSync(lockPath)
    } catch {
      /* already removed */
    }
  }
}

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
  zenCooldownUntil: number
  zenCooldownReason: string
  modelCooldowns: Map<string, { until: number; reason: string; streak: number }>
  providerCooldowns: Map<string, { until: number; reason: string }>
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
    zenCooldownUntil: 0,
    zenCooldownReason: "",
    modelCooldowns: new Map(),
    providerCooldowns: new Map(),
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
  if (typeof state.zenCooldownUntil !== "number" || !Number.isFinite(state.zenCooldownUntil)) state.zenCooldownUntil = 0
  if (typeof state.zenCooldownReason !== "string") state.zenCooldownReason = ""
  if (!(state.modelCooldowns instanceof Map)) state.modelCooldowns = new Map()
  if (!(state.providerCooldowns instanceof Map)) state.providerCooldowns = new Map()
  return state
}

function detectZenFreeLimitError(
  err: any,
  childProvider?: string,
): { retryAfterMs: number; reason: string; goActive: boolean } | null {
  if (!err) return null
  const { combined, status, retryAfterMs } = collectErrorSignals(err)
  const low = combined.toLowerCase()
  const isGoActiveZenLimit = low.includes("provider.go-active") || low.includes("freelimitgoactiveerror")
  const isZenProviderLimit =
    childProvider === "opencode" &&
    (status === 429 ||
      low.includes("daily token limit reached") ||
      low.includes("quotaexceeded") ||
      low.includes("rate limit") ||
      low.includes("too many requests") ||
      low.includes("free usage limit reached") ||
      low.includes("freeusagelimiterror"))
  if (!isGoActiveZenLimit && !isZenProviderLimit) return null
  const serverMs =
    retryAfterMs !== undefined && Number.isFinite(retryAfterMs) && retryAfterMs > 0 ? Math.round(retryAfterMs) : 0
  const clampedMs = isGoActiveZenLimit
    ? serverMs > 0
      ? serverMs
      : ZEN_GO_ACTIVE_FALLBACK_MS
    : serverMs > 0
      ? Math.max(MIN_ZEN_COOLDOWN_MS, serverMs)
      : DEFAULT_ZEN_COOLDOWN_MS
  const reason = isGoActiveZenLimit ? "provider.go-active / FreeLimitGoActiveError" : "opencode-zen-429"
  return { retryAfterMs: clampedMs, reason, goActive: isGoActiveZenLimit }
}

function parseDurationToMs(raw: string): number | undefined {
  const s = String(raw || "").trim().toLowerCase()
  if (!s) return undefined
  const unitMs: Record<string, number> = {
    ms: 1,
    millisecond: 1,
    milliseconds: 1,
    s: 1000,
    sec: 1000,
    secs: 1000,
    second: 1000,
    seconds: 1000,
    m: 60_000,
    min: 60_000,
    mins: 60_000,
    minute: 60_000,
    minutes: 60_000,
    h: 3_600_000,
    hr: 3_600_000,
    hrs: 3_600_000,
    hour: 3_600_000,
    hours: 3_600_000,
    d: 86_400_000,
    day: 86_400_000,
    days: 86_400_000,
  }
  const parts = [...s.matchAll(/(\d+(?:\.\d+)?)\s*(ms|milliseconds?|s|secs?|seconds?|m|mins?|minutes?|h|hrs?|hours?|d|days?)/g)]
  if (parts.length > 0) {
    let total = 0
    for (const part of parts) total += Number(part[1]) * (unitMs[part[2]] ?? 1000)
    return total > 0 ? total : undefined
  }
  const num = Number(s)
  if (!Number.isFinite(num) || num <= 0) return undefined
  if (num > 1e12) return Math.max(0, num - Date.now())
  if (num > 1e9) return Math.max(0, num * 1000 - Date.now())
  return num * 1000
}

function headerValue(headers: any, name: string): string | undefined {
  if (!headers) return undefined
  if (typeof headers.get === "function") {
    const got = headers.get(name) ?? headers.get(name.toLowerCase())
    return got == null ? undefined : String(got)
  }
  if (typeof headers === "object") {
    for (const [k, v] of Object.entries(headers)) {
      if (String(k).toLowerCase() === name.toLowerCase() && v != null) return String(v)
    }
  }
  return undefined
}

function collectErrorSignals(err: any): { combined: string; status?: number; retryAfterMs?: number } {
  const chunks: string[] = []
  let status: number | undefined
  let retryAfterMs: number | undefined
  let cur: any = err
  for (let depth = 0; depth < 4 && cur; depth++) {
    if (typeof cur === "string") {
      chunks.push(cur)
      break
    }
    if (typeof cur !== "object") break
    for (const k of ["type", "name", "code", "errno", "reason", "message"]) {
      if (typeof cur[k] === "string" && cur[k]) chunks.push(cur[k])
    }
    if (typeof cur.status === "number") status = status ?? cur.status
    if (typeof cur.statusCode === "number") status = status ?? cur.statusCode
    if (typeof cur.retryAfterMs === "number" && Number.isFinite(cur.retryAfterMs) && cur.retryAfterMs > 0) {
      retryAfterMs = retryAfterMs ?? cur.retryAfterMs
    }
    const headers = cur.headers ?? cur.response?.headers
    const retryAfterHdr = headerValue(headers, "retry-after")
    if (retryAfterHdr && retryAfterMs === undefined) {
      const parsed = parseDurationToMs(retryAfterHdr)
      if (parsed && parsed > 0) retryAfterMs = parsed
    }
    for (const resetHdr of [
      "x-ratelimit-reset-requests",
      "x-ratelimit-reset-tokens",
      "x-ratelimit-reset-day",
      "x-ratelimit-reset",
      "x-ratelimit-reset-requests-day",
    ]) {
      const raw = headerValue(headers, resetHdr)
      if (raw) chunks.push(`${resetHdr}: ${raw}`)
      if (raw && retryAfterMs === undefined) {
        const parsed = parseDurationToMs(raw)
        if (parsed && parsed > 0) retryAfterMs = parsed
      }
    }
    if (cur.response && typeof cur.response === "object") {
      if (typeof cur.response.body === "string" && cur.response.body) chunks.push(cur.response.body)
      else if (cur.response.body && typeof cur.response.body === "object") {
        try {
          chunks.push(JSON.stringify(cur.response.body))
        } catch {
          /* ignore circular bodies */
        }
      }
      if (typeof cur.response.status === "number") status = status ?? cur.response.status
    }
    cur = cur.cause ?? cur.error
  }
  const combined = chunks.join(" | ")
  const low = combined.toLowerCase()
  if (retryAfterMs === undefined) {
    const m = low.match(/retryafterms["']?\s*[:=]\s*(\d+)/)
    if (m) retryAfterMs = Number(m[1])
  }
  if (retryAfterMs === undefined) {
    const m = low.match(/retry-after["']?\s*[:=]\s*([^\s,;]+)/)
    if (m) retryAfterMs = parseDurationToMs(m[1])
  }
  if (retryAfterMs === undefined) {
    const m = low.match(/(?:try\s+again|retry)\s+(?:after|in)\s+(\d+(?:\.\d+)?)\s*(ms|milliseconds?|s|secs?|seconds?|m|mins?|minutes?|h|hrs?|hours?|d|days?)?/)
    if (m) retryAfterMs = parseDurationToMs(`${m[1]}${m[2] || "s"}`)
  }
  return { combined, status, retryAfterMs }
}

function isGoQuotaExhaustionError(err: any): boolean {
  if (!err) return false
  const combined = collectErrorSignals(err).combined.toLowerCase()
  return (
    combined.includes("gousagelimiterror") ||
    combined.includes("go usage limit") ||
    combined.includes("go-usage-limit")
  )
}

function detectGoOverloadError(err: any): { retryAfterMs: number } | null {
  if (!err || isGoQuotaExhaustionError(err)) return null
  const { combined, status, retryAfterMs } = collectErrorSignals(err)
  const low = combined.toLowerCase()
  const overloaded = low.includes("overloaded")
  const rateLimitType = low.includes("provider.rate-limit")
  const is429 = status === 429 || /\bhttp\s*429\b/.test(low)
  if (!overloaded && !rateLimitType && !is429) return null
  return { retryAfterMs: retryAfterMs && Number.isFinite(retryAfterMs) && retryAfterMs > 0 ? retryAfterMs : 0 }
}

function overloadCooldownMs(streak: number, retryAfterMs: number): number {
  const idx = Math.min(Math.max(streak, 1) - 1, OVERLOAD_COOLDOWN_STEPS_MS.length - 1)
  const stepped = OVERLOAD_COOLDOWN_STEPS_MS[idx]
  const retry = Number.isFinite(retryAfterMs) && retryAfterMs > 0 ? retryAfterMs : 0
  return Math.min(MAX_OVERLOAD_COOLDOWN_MS, Math.max(retry, stepped))
}

type RetryErrorClass = {
  kind: "hard" | "transient"
  providerWide: boolean
  coolMeteredGo: boolean
  reason: string
  retryAfterMs: number
}

function cooldownUntilMs(rawUntil: unknown): number {
  const n = typeof rawUntil === "number" && Number.isFinite(rawUntil) ? rawUntil : 0
  if (n <= 0) return 0
  // router-state.json and opencode-cooldowns.json store unix seconds; in-memory
  // maps use milliseconds. Values below 1e12 are treated as seconds.
  return n < 1e12 ? Math.round(n * 1000) : Math.round(n)
}

function classifyRetryError(err: any, route: ParsedRoute): RetryErrorClass | null {
  if (!err || !route) return null
  const { combined, status, retryAfterMs } = collectErrorSignals(err)
  const low = combined.toLowerCase()
  const retry = retryAfterMs && Number.isFinite(retryAfterMs) && retryAfterMs > 0 ? retryAfterMs : 0
  const is429 =
    status === 429 ||
    /\bhttp\s*429\b/.test(low) ||
    low.includes("provider.rate-limit") ||
    low.includes("rate limit") ||
    low.includes("too many requests")
  const is402 =
    status === 402 ||
    /\bhttp\s*402\b/.test(low) ||
    low.includes("payment required") ||
    low.includes("top up") ||
    low.includes("top-up")
  const is404 =
    status === 404 ||
    /\bhttp\s*404\b/.test(low) ||
    low.includes("model not found") ||
    low.includes("model_not_found") ||
    low.includes("no endpoints found") ||
    low.includes("not a valid model") ||
    low.includes("model unavailable")
  const goQuota =
    isGoQuotaExhaustionError(err) ||
    (route.provider === "opencode-go" &&
      (low.includes("weekly limit") ||
        low.includes("weekly usage") ||
        ((low.includes("5h") || low.includes("5-hour") || low.includes("5 hour") || low.includes("per 5 hours")) &&
          (low.includes("limit") || low.includes("quota") || low.includes("usage")))))
  if (goQuota) {
    return { kind: "hard", providerWide: false, coolMeteredGo: true, reason: "opencode-go-quota", retryAfterMs: retry }
  }
  const zen = detectZenFreeLimitError(err, route.provider)
  if (zen) {
    return {
      kind: "hard",
      providerWide: !zen.goActive,
      coolMeteredGo: false,
      reason: zen.reason,
      retryAfterMs: zen.retryAfterMs,
    }
  }
  if (is402) {
    const accountLevel =
      route.provider === "apinex" ||
      low.includes("top up") ||
      low.includes("top-up") ||
      low.includes("insufficient credits") ||
      low.includes("out of credits") ||
      low.includes("account balance")
    return {
      kind: "hard",
      providerWide: accountLevel,
      coolMeteredGo: false,
      reason: "http_402",
      retryAfterMs: retry || (route.provider === "apinex" || low.includes("top up") || low.includes("top-up") ? APINEX_402_COOLDOWN_MS : HARD_LIMIT_DEFAULT_MS),
    }
  }
  if (is404) {
    return {
      kind: "hard",
      providerWide: false,
      coolMeteredGo: false,
      reason: "http_404",
      retryAfterMs: retry || MODEL_UNAVAILABLE_COOLDOWN_MS,
    }
  }
  if (is429 && isConcurrency429(low)) {
    return {
      kind: "transient",
      providerWide: false,
      coolMeteredGo: false,
      reason: "transient-429-concurrency",
      retryAfterMs: retry > 0 ? Math.min(15_000, Math.max(1_000, retry)) : 10_000,
    }
  }
  if (is429 && isTransientCapacity429(low)) {
    return {
      kind: "transient",
      providerWide: false,
      coolMeteredGo: false,
      reason: "transient-429-capacity",
      retryAfterMs: retry > 0 ? Math.min(60_000, Math.max(5_000, retry)) : 15_000,
    }
  }
  const hardQuota =
    isDailyQuotaText(low) ||
    low.includes("requests per day") ||
    /\brpd\b/.test(low) ||
    /\btpd\b/.test(low) ||
    /\btpm\b/.test(low) ||
    low.includes("tokens per day") ||
    low.includes("token-window") ||
    low.includes("token window") ||
    low.includes("token limit") ||
    low.includes("5h") ||
    low.includes("5-hour") ||
    low.includes("5 hour") ||
    low.includes("quota exceeded") ||
    low.includes("quotaexceeded") ||
    low.includes("free-limit") ||
    low.includes("free limit") ||
    (is429 && (low.includes("quota") || low.includes("limit reached")))
  const groqDaily =
    route.provider === "groq" &&
    (low.includes("per day") ||
      low.includes("rpd") ||
      low.includes("tpd") ||
      low.includes("tokens per day") ||
      low.includes("requests per day") ||
      low.includes("daily"))
  const groqShort =
    route.provider === "groq" &&
    is429 &&
    !groqDaily &&
    (low.includes("tpm") ||
      low.includes("rpm") ||
      low.includes("per minute") ||
      low.includes("tokens per min") ||
      low.includes("rate limit") ||
      true)
  if (route.provider === "groq" && is429) {
    return {
      kind: "hard",
      providerWide: true,
      coolMeteredGo: false,
      reason: groqDaily ? "groq-daily-limit" : "groq-short-limit",
      retryAfterMs: retry,
    }
  }
  if (hardQuota) {
    const providerWide =
      route.provider === "inferaft" ||
      route.provider === "groq" ||
      route.provider === "opencode" ||
      route.provider === "apinex" ||
      route.provider === "routeway" ||
      route.provider === "tokenlab" ||
      ((route.provider === "openrouter" || route.provider === "infron") &&
        (route.key.endsWith(":free") || isDailyQuotaText(low) || low.includes("rpd") || low.includes("per day")))
    return {
      kind: "hard",
      providerWide,
      coolMeteredGo: route.provider === "opencode-go",
      reason: groqDaily ? "groq-daily-limit" : "hard-quota",
      retryAfterMs: retry,
    }
  }
  if (route.provider === "inferaft" && is429) {
    return { kind: "hard", providerWide: true, coolMeteredGo: false, reason: "inferaft-rate-limit", retryAfterMs: retry }
  }
  if (groqShort && is429) {
    return { kind: "hard", providerWide: true, coolMeteredGo: false, reason: "groq-short-limit", retryAfterMs: retry }
  }
  const is5xx = (typeof status === "number" && status >= 500 && status <= 599) || /\bhttp\s*5\d\d\b/.test(low)
  const isTransport =
    low.includes("econnreset") ||
    low.includes("etimedout") ||
    low.includes("econnrefused") ||
    low.includes("enotfound") ||
    low.includes("provider.transport") ||
    low.includes("upstream_unavailable") ||
    low.includes("socket hang up") ||
    low.includes("fetch failed") ||
    low.includes("network")
  const overloaded = low.includes("overloaded")
  if (is429 || overloaded || is5xx || isTransport) {
    return {
      kind: "transient",
      providerWide: false,
      coolMeteredGo: false,
      reason: isTransport ? "transport" : is5xx ? "http_5xx" : "transient-429",
      retryAfterMs: retry,
    }
  }
  return null
}

function modelRefFromRoute(route: ParsedRoute): { providerID: string; id: string } {
  const slash = route.display.indexOf("/")
  return { providerID: route.display.slice(0, slash), id: route.display.slice(slash + 1) }
}

const GUARDED_TOOLS = new Set(["subagent", "task"])

function setBounded<K, V>(map: Map<K, V>, key: K, value: V, max = MAX_TRACKED_SESSIONS) {
  if (map.has(key)) {
    map.delete(key)
  } else if (map.size >= max) {
    const oldest = map.keys().next().value as K | undefined
    if (oldest !== undefined) map.delete(oldest)
  }
  map.set(key, value)
}

function logInfo(...args: any[]) {
  console.log(LOG_PREFIX, ...args)
}

function logWarn(...args: any[]) {
  console.warn(LOG_PREFIX, ...args)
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
    const match = text.match(/\(sessionID:\s*([A-Za-z0-9_.:-]+)\)/)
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

// --- forbidden / paid route helpers ---------------------------------------
function isForbiddenInfronRoute(provider: any, key: any, id?: any): boolean {
  const p = String(provider ?? "").trim().toLowerCase()
  if (p !== "infron") return false
  const k = String(key ?? "").trim().toLowerCase()
  const modelId =
    id != null
      ? String(id).trim().toLowerCase()
      : k.includes("/")
        ? k.slice(k.indexOf("/") + 1)
        : ""
  if (k === "infron/free" || k === "infron/:free") return true
  if (!k.endsWith(":free")) return true
  if (modelId === "free" || modelId === ":free") return true
  return false
}

function isForbiddenInfronRouteString(raw: any): boolean {
  const parsed = parseRoute(raw)
  if (!parsed) return false
  return isForbiddenInfronRoute(parsed.provider, parsed.key, parsed.key.slice(parsed.provider.length + 1))
}

function isOpenRouterPaidRoute(provider: any, key: any): boolean {
  const p = String(provider ?? "").trim().toLowerCase()
  const k = String(key ?? "").trim().toLowerCase()
  if (p === "openrouter_paid") return true
  if (p === "openrouter" && !k.endsWith(":free")) return true
  return false
}

// --- paid / forbidden classification ---------------------------------------
type RouteClass =
  | { kind: "forbidden"; reason: string }
  | { kind: "paid-p2" }
  | { kind: "paid-p1" }
  | { kind: "free-known" }
  | { kind: "unknown" }

function classifyRoute(route: ParsedRoute, overlay: DynamicRouteOverlay = STATIC_ROUTE_OVERLAY): RouteClass {
  const key = route.key
  const provider = route.provider
  if (provider === "groq") {
    return { kind: "forbidden", reason: "Groq est interdit (7–8K TPM < prompt agent ~9.5K tokens, HTTP 413/429) ; réserve Groq aux micro-appels directs hors subagent." }
  }
  if (isForbiddenInfronRoute(provider, key, (route as any)?.id)) {
    return { kind: "forbidden", reason: "budget Infron strictement $0 : seuls les modèles `infron/...:free` sont autorisés (jamais de modèle Infron payant)." }
  }
  if (provider === "inferaft" && !INFERAFT_FREE_MODELS.has(key.slice("inferaft/".length))) {
    return { kind: "forbidden", reason: "budget Inferaft strictement $0 : seul `inferaft/deepseek-v4.1-flash` est gratuit (5M tok/j, 2M/5h ; les autres modèles exigent un abonnement)." }
  }
  if (overlay.paidP2Keys.has(key)) return { kind: "paid-p2" }
  if (overlay.paidP1Keys.has(key)) return { kind: "paid-p1" }
  if (overlay.freeKeys.has(key)) return { kind: "free-known" }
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
    const allowCustomConfiguredRoutes = options.allowCustomConfiguredRoutes !== false
    const dynamicQuota = options.dynamicQuota !== false
    const quotaStatePath = typeof options.quotaStatePath === "string" && options.quotaStatePath ? options.quotaStatePath : undefined
    const routerStatePath =
      typeof options.routerStatePath === "string"
        ? options.routerStatePath || undefined
        : dynamicQuota
          ? DEFAULT_ROUTER_STATE_PATH
          : undefined
    const opencodeCooldownsPath =
      typeof options.opencodeCooldownsPath === "string"
        ? options.opencodeCooldownsPath || undefined
        : routerStatePath
          ? join(dirname(routerStatePath), "opencode-cooldowns.json")
          : dynamicQuota
            ? DEFAULT_OPENCODE_COOLDOWNS_PATH
            : undefined
    const dynamicRoutes = options.dynamicRoutes !== false
    const dynamicRoutesPath = typeof options.dynamicRoutesPath === "string" && options.dynamicRoutesPath ? options.dynamicRoutesPath : undefined
    const configPath = typeof options.configPath === "string" && options.configPath ? options.configPath : DEFAULT_CONFIG_PATH
    const latencyStatsPath =
      typeof options.latencyStatsPath === "string"
        ? options.latencyStatsPath || undefined
        : dynamicQuota
          ? DEFAULT_LATENCY_STATS_PATH
          : undefined
    const opencodeDbPath =
      typeof options.opencodeDbPath === "string"
        ? options.opencodeDbPath || undefined
        : dynamicQuota
          ? DEFAULT_OPENCODE_DB_PATH
          : undefined
    const latencyTracker = options.latencyTracker instanceof LatencyTracker ? options.latencyTracker : new LatencyTracker()
    if (options.latencySamples && typeof options.latencySamples === "object") {
      latencyTracker.ingestPersisted({ models: options.latencySamples })
    }

    function currentPacing() {
      return dynamicQuota ? readQuotaPacing(quotaStatePath) : NORMAL_PACING
    }

    function resolveHardCooldownMs(classified: RetryErrorClass, route: ParsedRoute, err: any, now = Date.now()): number {
      const serverMs = classified.retryAfterMs > 0 ? classified.retryAfterMs : 0
      if (classified.reason === "provider.go-active / FreeLimitGoActiveError") {
        return serverMs > 0 ? serverMs : ZEN_GO_ACTIVE_FALLBACK_MS
      }
      if (classified.reason === "http_404") return MODEL_UNAVAILABLE_COOLDOWN_MS
      if (serverMs > 0) return serverMs
      const pacing = currentPacing()
      const hint = `${classified.reason} ${collectErrorSignals(err).combined}`
      const knownMs = knownResetMsForProvider(pacing, route.provider, now, hint)
      if (knownMs > 0) return knownMs
      if (classified.reason === "groq-short-limit") return serverMs || GROQ_SHORT_LIMIT_DEFAULT_MS
      if (classified.reason === "http_402" && route.provider === "apinex") return APINEX_402_COOLDOWN_MS
      if (
        classified.reason === "hard-quota" ||
        classified.reason === "groq-daily-limit" ||
        classified.reason === "opencode-go-quota" ||
        classified.reason === "inferaft-rate-limit"
      ) {
        if (classified.reason === "hard-quota" || classified.reason === "groq-daily-limit") {
          const midnight = Date.UTC(
            new Date(now).getUTCFullYear(),
            new Date(now).getUTCMonth(),
            new Date(now).getUTCDate() + 1,
          )
          if (
            route.provider === "openrouter" ||
            route.provider === "infron" ||
            route.provider === "routeway" ||
            classified.reason === "groq-daily-limit" ||
            isDailyQuotaText(hint)
          ) {
            return Math.max(60_000, midnight - now)
          }
        }
        const tw = pacing.tokenWindows?.[route.provider]
        if (tw?.deferUntil && tw.deferUntil * 1000 > now) return Math.round(tw.deferUntil * 1000 - now)
      }
      return HARD_LIMIT_DEFAULT_MS
    }

    const sanitizeCache = new WeakMap<any, DynamicRouteOverlay>()
    function sanitizeOverlay(rawOverlay: any): DynamicRouteOverlay {
      if (!rawOverlay || typeof rawOverlay !== "object") return rawOverlay
      const cached = sanitizeCache.get(rawOverlay)
      if (cached) return cached
      const stripForbidden = (value: any): any => {
        if (value instanceof Set) {
          const out = new Set()
          for (const v of value) {
            const parsed = parseRoute(v)
            const forbidden = parsed
              ? isForbiddenInfronRoute(parsed.provider, parsed.key, parsed.key.slice(parsed.provider.length + 1))
              : isForbiddenInfronRouteString(v)
            if (!forbidden) out.add(v)
          }
          return out
        }
        if (Array.isArray(value)) {
          return value.filter((v) => {
            const parsed = parseRoute(v)
            const forbidden = parsed
              ? isForbiddenInfronRoute(parsed.provider, parsed.key, parsed.key.slice(parsed.provider.length + 1))
              : isForbiddenInfronRouteString(v)
            return !forbidden
          })
        }
        if (value && typeof value === "object") {
          const out: Record<string, any> = {}
          for (const [k, v] of Object.entries(value)) {
            if (v instanceof Set) {
              const s = new Set()
              for (const item of v) {
                const parsed = parseRoute(item)
                const forbidden = parsed
                  ? isForbiddenInfronRoute(parsed.provider, parsed.key, parsed.key.slice(parsed.provider.length + 1))
                  : isForbiddenInfronRouteString(item)
                if (!forbidden) s.add(item)
              }
              out[k] = s
            } else if (Array.isArray(v)) {
              out[k] = v.filter((item) => {
                const parsed = parseRoute(item)
                const forbidden = parsed
                  ? isForbiddenInfronRoute(parsed.provider, parsed.key, parsed.key.slice(parsed.provider.length + 1))
                  : isForbiddenInfronRouteString(item)
                return !forbidden
              })
            } else if (typeof v === "string") {
              const parsed = parseRoute(v)
              const forbidden = parsed
                ? isForbiddenInfronRoute(parsed.provider, parsed.key, parsed.key.slice(parsed.provider.length + 1))
                : isForbiddenInfronRouteString(v)
              const paid = isOpenRouterPaidRoute(
                parsed ? parsed.provider : String(v).split("/")[0],
                parsed ? parsed.key : v,
              )
              if (forbidden || paid) continue
              out[k] = v
            } else {
              out[k] = v
            }
          }
          return out
        }
        return value
      }

      const paidP2Keys = stripForbidden(rawOverlay.paidP2Keys) as Set<string>
      const paidP1Keys = stripForbidden(rawOverlay.paidP1Keys) as Set<string>
      const paidP1Routes = stripForbidden(rawOverlay.paidP1Routes) as string[]
      const freeKeys = stripForbidden(rawOverlay.freeKeys) as Set<string>
      const freeUnionRoutes = stripForbidden(rawOverlay.freeUnionRoutes) as string[]
      const goOffQuotaKeys = stripForbidden(rawOverlay.goOffQuotaKeys) as Set<string>
      const goProKeys = stripForbidden(rawOverlay.goProKeys) as Set<string>
      const agentFreeKeys: Record<string, Set<string>> = {}
      for (const [agent, set] of Object.entries(rawOverlay.agentFreeKeys ?? {})) {
        agentFreeKeys[agent] = stripForbidden(set) as Set<string>
      }
      const suggestionPools: Record<string, string[]> = {}
      for (const [agent, arr] of Object.entries(rawOverlay.suggestionPools ?? {})) {
        suggestionPools[agent] = stripForbidden(arr) as string[]
      }
      const builtinAgentDefaults: Record<string, string> = {}
      for (const [agent, route] of Object.entries(rawOverlay.builtinAgentDefaults ?? {})) {
        const parsed = parseRoute(route)
        const forbidden = parsed
          ? isForbiddenInfronRoute(parsed.provider, parsed.key, parsed.key.slice(parsed.provider.length + 1))
          : isForbiddenInfronRouteString(route)
        if (forbidden) continue
        if (isOpenRouterPaidRoute(parsed ? parsed.provider : String(route).split("/")[0], parsed ? parsed.key : route)) continue
        builtinAgentDefaults[agent] = route
      }

      const result: DynamicRouteOverlay = {
        ...rawOverlay,
        paidP2Keys,
        paidP1Keys,
        paidP1Routes,
        freeKeys,
        freeUnionRoutes,
        goOffQuotaKeys,
        goProKeys,
        agentFreeKeys,
        suggestionPools,
        builtinAgentDefaults,
      }
      sanitizeCache.set(rawOverlay, result)
      return result
    }

    function currentOverlay(): DynamicRouteOverlay {
      const raw = dynamicRoutes ? readDynamicRoutes(dynamicRoutesPath) : STATIC_ROUTE_OVERLAY
      return sanitizeOverlay(raw)
    }

    function refreshLatencySources(now = Date.now()) {
      if (latencyStatsPath) latencyTracker.loadFile(latencyStatsPath, now)
      if (opencodeDbPath) latencyTracker.ingestOpenCodeDb(opencodeDbPath, now)
    }

    function adaptiveContext(
      agent: string,
      overlay: DynamicRouteOverlay,
      pacing: ReturnType<typeof currentPacing>,
      now: number,
      primaryModelKey?: string,
    ) {
      refreshLatencySources(now)
      const inferaft = pacing.tokenWindows?.inferaft
      return {
        agent,
        mode: pacing.mode,
        paceLimited: pacing.paceLimited,
        goActive: pacing.goActive === true,
        zenBlocked: Boolean(activeZenCooldown(now)),
        inferaftBlocked: Boolean(inferaft?.hardBlock || inferaft?.demotePrimary),
        nowMs: now,
        peakMultiplier: (routeKey: string) => getGoPeakMultiplier(routeKey, overlay, now),
        slowDemoted: (routeKey: string) => latencyTracker.isSlowDemoted(routeKey, now),
        primaryModelKey: DIVERSITY_AGENTS.has(agent) ? primaryModelKey : undefined,
      }
    }

    function rankPoolForAgent(
      agent: string,
      pool: readonly string[],
      overlay: DynamicRouteOverlay,
      pacing: ReturnType<typeof currentPacing>,
      now: number,
      primaryModelKey?: string,
    ): string[] {
      const ctx = adaptiveContext(agent, overlay, pacing, now, primaryModelKey)
      if (!HIGH_VOLUME_AGENTS.has(agent) && agent !== "vision") {
        return rankAdaptiveRoutes(pool, { ...ctx, agent })
      }
      return rankAdaptiveRoutes(pool, ctx)
    }

    type DiskCooldown = { until: number; reason: string; streak?: number }
    type SharedCooldownSnapshot = {
      checkedAt: number
      mtimeMs: number
      zenUntil: number
      zenReason: string
      modelCooldowns: Record<string, DiskCooldown>
      providerCooldowns: Record<string, DiskCooldown>
    }
    let routerStateCache: SharedCooldownSnapshot | undefined
    let opencodeCooldownsCache: SharedCooldownSnapshot | undefined

    function parseDiskCooldowns(raw: any, fallbackReason: string): Record<string, DiskCooldown> {
      const out: Record<string, DiskCooldown> = {}
      if (!raw || typeof raw !== "object") return out
      for (const [label, entry] of Object.entries(raw)) {
        if (!entry || typeof entry !== "object") continue
        const until = cooldownUntilMs((entry as any).until)
        if (until <= 0) continue
        const key = String(label || "").trim().toLowerCase()
        if (!key) continue
        const reason = typeof (entry as any).reason === "string" && (entry as any).reason ? (entry as any).reason : fallbackReason
        const streak = typeof (entry as any).streak === "number" && Number.isFinite((entry as any).streak) ? (entry as any).streak : 1
        out[key] = { until, reason, streak }
      }
      return out
    }

    function emptyCooldownSnapshot(now: number): SharedCooldownSnapshot {
      return { checkedAt: now, mtimeMs: -1, zenUntil: 0, zenReason: "", modelCooldowns: {}, providerCooldowns: {} }
    }

    function snapshotFromParsed(parsed: any, now: number, mtimeMs: number): SharedCooldownSnapshot {
      const providerCooldowns = parseDiskCooldowns(parsed?.provider_cooldowns, "router-state-cooldown")
      const oc = providerCooldowns.opencode
      return {
        checkedAt: now,
        mtimeMs,
        zenUntil: oc?.until ?? 0,
        zenReason: oc?.reason || "router-state-cooldown",
        modelCooldowns: parseDiskCooldowns(parsed?.model_cooldowns, "router-state-model-cooldown"),
        providerCooldowns,
      }
    }

    function readJsonCooldownFile(
      filePath: string | undefined,
      cache: SharedCooldownSnapshot | undefined,
      now: number,
    ): { snapshot: SharedCooldownSnapshot; cache: SharedCooldownSnapshot } {
      if (!filePath) {
        const empty = emptyCooldownSnapshot(now)
        return { snapshot: empty, cache: empty }
      }
      if (cache && now - cache.checkedAt < ROUTER_STATE_CACHE_TTL_MS) {
        return { snapshot: cache, cache }
      }
      for (let attempt = 0; attempt < 2; attempt += 1) {
        try {
          const mtimeMs = statSync(filePath).mtimeMs
          if (cache && cache.mtimeMs === mtimeMs) {
            cache.checkedAt = now
            return { snapshot: cache, cache }
          }
          const parsed = JSON.parse(readFileSync(filePath, "utf8"))
          const snapshot = snapshotFromParsed(parsed, now, mtimeMs)
          return { snapshot, cache: snapshot }
        } catch (err: any) {
          if (err?.code === "ENOENT") {
            const empty = emptyCooldownSnapshot(now)
            return { snapshot: empty, cache: empty }
          }
          // Transient I/O or JSON parse error: preserve last valid snapshot and retry shortly
          // rather than poisoning the 10s cache with an empty snapshot.
          if (cache) {
            const retrySoon = { ...cache, checkedAt: now - ROUTER_STATE_CACHE_TTL_MS + 1_000 }
            return { snapshot: cache, cache: retrySoon }
          }
          // Cold-cache retry once after short backoff before falling back to empty cooldowns.
          if (attempt === 0) {
            sleepSyncMs(15)
            continue
          }
          const empty = emptyCooldownSnapshot(0)
          return { snapshot: empty, cache: empty }
        }
      }
      const empty = emptyCooldownSnapshot(0)
      return { snapshot: empty, cache: empty }
    }

    function readRouterState(now: number): SharedCooldownSnapshot {
      const loaded = readJsonCooldownFile(routerStatePath, routerStateCache, now)
      routerStateCache = loaded.cache
      return loaded.snapshot
    }

    function readOpenCodeCooldowns(now: number): SharedCooldownSnapshot {
      const loaded = readJsonCooldownFile(opencodeCooldownsPath, opencodeCooldownsCache, now)
      opencodeCooldownsCache = loaded.cache
      return loaded.snapshot
    }

    function mergeDiskCooldown(
      a: DiskCooldown | undefined,
      b: DiskCooldown | undefined,
    ): DiskCooldown | undefined {
      if (a && b) return a.until >= b.until ? a : b
      return a ?? b
    }

    let cooldownsRetryTimer: ReturnType<typeof setTimeout> | undefined
    const pendingClearedModels = new Set<string>()
    const pendingClearedProviders = new Set<string>()

    function scheduleCooldownsRetry() {
      if (cooldownsRetryTimer !== undefined) return
      cooldownsRetryTimer = setTimeout(() => {
        cooldownsRetryTimer = undefined
        const models = Array.from(pendingClearedModels)
        const providers = Array.from(pendingClearedProviders)
        pendingClearedModels.clear()
        pendingClearedProviders.clear()
        persistOpenCodeCooldowns(Date.now(), { models, providers })
      }, 100)
      ;(cooldownsRetryTimer as any)?.unref?.()
    }

    function persistOpenCodeCooldowns(
      now = Date.now(),
      cleared?: { models?: Iterable<string>; providers?: Iterable<string> },
    ) {
      if (!opencodeCooldownsPath) return
      const nowSec = now / 1000
      const clearedModels = new Set<string>()
      const clearedProviders = new Set<string>()
      for (const m of cleared?.models ?? []) {
        const k = String(m || "").trim().toLowerCase()
        if (k) clearedModels.add(k)
      }
      for (const p of cleared?.providers ?? []) {
        const k = String(p || "").trim().toLowerCase()
        if (k) clearedProviders.add(k)
      }
      try {
        const result = withCooldownsFileLock(opencodeCooldownsPath, () => {
          const provider_cooldowns: Record<string, { until: number; reason: string }> = {}
          const model_cooldowns: Record<string, { until: number; reason: string; streak: number }> = {}

          // Read-merge existing active disk entries first so concurrent processes do not clobber each other.
          try {
            const rawDisk = JSON.parse(readFileSync(opencodeCooldownsPath, "utf8"))
            if (rawDisk && typeof rawDisk === "object") {
              const rawProv = (rawDisk as any).provider_cooldowns
              if (rawProv && typeof rawProv === "object") {
                for (const [prov, entry] of Object.entries(rawProv)) {
                  const pKey = String(prov || "").trim().toLowerCase()
                  if (!pKey || clearedProviders.has(pKey)) continue
                  const until = Number((entry as any)?.until ?? 0)
                  if (!Number.isFinite(until) || until <= nowSec) continue
                  const prev = provider_cooldowns[pKey]
                  if (!prev || until >= prev.until) {
                    provider_cooldowns[pKey] = {
                      until: Math.round(until),
                      reason: typeof (entry as any)?.reason === "string" ? (entry as any).reason : "",
                    }
                  }
                }
              }
              const rawMod = (rawDisk as any).model_cooldowns
              if (rawMod && typeof rawMod === "object") {
                for (const [rk, entry] of Object.entries(rawMod)) {
                  const mKey = String(rk || "").trim().toLowerCase()
                  if (!mKey || clearedModels.has(mKey)) continue
                  const until = Number((entry as any)?.until ?? 0)
                  if (!Number.isFinite(until) || until <= nowSec) continue
                  const streak = Number((entry as any)?.streak ?? 1)
                  const prev = model_cooldowns[mKey]
                  if (!prev || until >= prev.until) {
                    model_cooldowns[mKey] = {
                      until: Math.round(until),
                      reason: typeof (entry as any)?.reason === "string" ? (entry as any).reason : "",
                      streak: Number.isFinite(streak) && streak > 0 ? Math.floor(streak) : 1,
                    }
                  }
                }
              }
            }
          } catch {
            /* missing or unreadable disk file — start from in-memory state */
          }

          if (reg.zenCooldownUntil > now && !clearedProviders.has("opencode")) {
            const untilSec = Math.round(reg.zenCooldownUntil / 1000)
            const prev = provider_cooldowns.opencode
            if (!prev || untilSec >= prev.until) {
              provider_cooldowns.opencode = {
                until: untilSec,
                reason: reg.zenCooldownReason || "opencode-zen-429",
              }
            }
          }
          for (const [provider, entry] of reg.providerCooldowns) {
            if (!entry || entry.until <= now) continue
            const pKey = provider.trim().toLowerCase()
            if (!pKey || clearedProviders.has(pKey)) continue
            const untilSec = Math.round(entry.until / 1000)
            const prev = provider_cooldowns[pKey]
            if (!prev || untilSec >= prev.until) {
              provider_cooldowns[pKey] = { until: untilSec, reason: entry.reason }
            }
          }
          for (const [routeKey, entry] of reg.modelCooldowns) {
            if (!entry || entry.until <= now) continue
            const mKey = routeKey.trim().toLowerCase()
            if (!mKey || clearedModels.has(mKey)) continue
            const untilSec = Math.round(entry.until / 1000)
            const prev = model_cooldowns[mKey]
            if (!prev || untilSec >= prev.until) {
              model_cooldowns[mKey] = {
                until: untilSec,
                reason: entry.reason,
                streak: entry.streak,
              }
            }
          }

          mkdirSync(dirname(opencodeCooldownsPath), { recursive: true })
          const tmpPath = `${opencodeCooldownsPath}.${process.pid}.${now}.${Math.random().toString(36).slice(2, 8)}.tmp`
          writeFileSync(
            tmpPath,
            `${JSON.stringify({ provider_cooldowns, model_cooldowns }, null, 2)}\n`,
            { encoding: "utf8", mode: 0o600 },
          )
          try {
            chmodSync(tmpPath, 0o600)
          } catch {
            /* best effort */
          }
          renameSync(tmpPath, opencodeCooldownsPath)
          opencodeCooldownsCache = undefined
        })
        if (!result.acquired) {
          for (const m of clearedModels) pendingClearedModels.add(m)
          for (const p of clearedProviders) pendingClearedProviders.add(p)
          scheduleCooldownsRetry()
        }
      } catch (error) {
        logWarn("cannot persist opencode-cooldowns.json", errorMessage(error))
      }
    }

    function clearRouteCooldownOnSuccess(routeKey: string, provider: string, now = Date.now()) {
      const mKey = String(routeKey || "").trim().toLowerCase()
      const pKey = String(provider || "").trim().toLowerCase()
      if (!mKey) return
      const overlay = currentOverlay()
      const offQuotaGo = pKey === "opencode-go" && overlay.goOffQuotaKeys.has(mKey)
      const clearProvider = Boolean(pKey) && !offQuotaGo

      let changed = false
      if (reg.modelCooldowns.delete(mKey)) changed = true
      if (clearProvider) {
        if (reg.providerCooldowns.delete(pKey)) changed = true
        if (pKey === "opencode" && reg.zenCooldownUntil > 0) {
          reg.zenCooldownUntil = 0
          reg.zenCooldownReason = ""
          changed = true
        }
      }
      // Also check disk snapshot so cooldowns written by another process get purged on recovery.
      const disk = readOpenCodeCooldowns(now)
      const diskHasModel = Boolean(disk.modelCooldowns[mKey] && disk.modelCooldowns[mKey].until > now)
      const diskHasProvider = clearProvider && Boolean(disk.providerCooldowns[pKey] && disk.providerCooldowns[pKey].until > now)
      if (changed || diskHasModel || diskHasProvider) {
        persistOpenCodeCooldowns(now, {
          models: [mKey],
          providers: clearProvider ? [pKey] : [],
        })
        logInfo("cooldown-cleared-on-success", `route=${mKey}`, `providerCleared=${clearProvider && (diskHasProvider || changed)}`)
      }
    }

    function hydratePersistedCooldowns(now = Date.now()) {
      const disk = readOpenCodeCooldowns(now)
      for (const [provider, entry] of Object.entries(disk.providerCooldowns)) {
        if (!entry || entry.until <= now) continue
        const prev = reg.providerCooldowns.get(provider)
        if (!prev || entry.until >= prev.until) reg.providerCooldowns.set(provider, { until: entry.until, reason: entry.reason })
        if (provider === "opencode" && entry.until > reg.zenCooldownUntil) {
          reg.zenCooldownUntil = entry.until
          reg.zenCooldownReason = entry.reason
        }
      }
      for (const [routeKey, entry] of Object.entries(disk.modelCooldowns)) {
        if (!entry || entry.until <= now) continue
        const prev = reg.modelCooldowns.get(routeKey)
        if (!prev || entry.until >= prev.until) {
          reg.modelCooldowns.set(routeKey, { until: entry.until, reason: entry.reason, streak: entry.streak ?? 1 })
        }
      }
    }

    function readRouterZenCooldown(now: number): { until: number; reason: string } | null {
      const disk = mergeDiskCooldown(readRouterState(now).providerCooldowns.opencode, readOpenCodeCooldowns(now).providerCooldowns.opencode)
      return disk && disk.until > now ? { until: disk.until, reason: disk.reason } : null
    }

    function activeProviderCooldown(provider: string, now: number): { until: number; reason: string } | null {
      if (!provider) return null
      const mem = reg.providerCooldowns.get(provider)
      const memActive = mem && mem.until > now ? mem : null
      const disk = mergeDiskCooldown(readRouterState(now).providerCooldowns[provider], readOpenCodeCooldowns(now).providerCooldowns[provider])
      const diskActive = disk && disk.until > now ? { until: disk.until, reason: disk.reason } : null
      const zen = provider === "opencode" ? activeZenCooldown(now) : null
      let best = memActive && diskActive ? (memActive.until >= diskActive.until ? memActive : diskActive) : memActive ?? diskActive
      if (zen && (!best || zen.until >= best.until)) best = zen
      return best
    }

    function activeZenCooldown(now: number): { until: number; reason: string } | null {
      const mem = reg.zenCooldownUntil > now ? { until: reg.zenCooldownUntil, reason: reg.zenCooldownReason || "opencode-zen-429" } : null
      const disk = readRouterZenCooldown(now)
      if (mem && disk) return mem.until >= disk.until ? mem : disk
      return mem ?? disk
    }

    function recordProviderCooldown(provider: string, cooldownMs: number, reason: string, now = Date.now()) {
      if (!provider || !(cooldownMs > 0)) return
      const until = now + cooldownMs
      const prev = reg.providerCooldowns.get(provider)
      if (!prev || until >= prev.until) reg.providerCooldowns.set(provider, { until, reason })
      if (provider === "opencode" && until > reg.zenCooldownUntil) {
        reg.zenCooldownUntil = until
        reg.zenCooldownReason = reason
      }
      persistOpenCodeCooldowns(now)
      logWarn("provider-cooldown", `provider=${provider}`, `reason=${reason}`, `seconds=${Math.ceil(cooldownMs / 1000)}`)
    }

    function recordZenCooldown(retryAfterMs: number, reason: string, now = Date.now()) {
      recordProviderCooldown("opencode", retryAfterMs, reason, now)
      logWarn("zen-cooldown-activated", `reason=${reason}`, `minutes=${Math.ceil(retryAfterMs / 60_000)}`)
    }

    function activeModelCooldown(routeKey: string, now: number): { until: number; reason: string; streak: number } | null {
      if (!routeKey) return null
      const mem = reg.modelCooldowns.get(routeKey)
      const memActive = mem && mem.until > now ? mem : null
      const diskEntry = mergeDiskCooldown(readRouterState(now).modelCooldowns[routeKey], readOpenCodeCooldowns(now).modelCooldowns[routeKey])
      const diskActive = diskEntry && diskEntry.until > now ? { until: diskEntry.until, reason: diskEntry.reason, streak: diskEntry.streak ?? 1 } : null
      if (memActive && diskActive) return memActive.until >= diskActive.until ? memActive : diskActive
      return memActive ?? diskActive
    }

    function recordModelCooldown(routeKey: string, cooldownMs: number, reason: string, now = Date.now(), escalate = false) {
      if (!routeKey || !(cooldownMs > 0)) return
      const prev = reg.modelCooldowns.get(routeKey)
      const streak = escalate ? (prev && prev.until > now ? prev.streak + 1 : 1) : prev && prev.until > now ? prev.streak : 1
      const until = now + cooldownMs
      if (!prev || until >= prev.until) {
        reg.modelCooldowns.set(routeKey, { until, reason, streak })
      } else {
        reg.modelCooldowns.set(routeKey, { ...prev, streak })
      }
      persistOpenCodeCooldowns(now)
      logWarn("model-cooldown", `route=${routeKey}`, `reason=${reason}`, `streak=${streak}`, `seconds=${Math.ceil(cooldownMs / 1000)}`)
    }

    function recordModelOverloadCooldown(routeKey: string, retryAfterMs: number, now = Date.now()) {
      if (!routeKey) return
      const prev = reg.modelCooldowns.get(routeKey)
      const streak = prev && prev.until > now ? prev.streak + 1 : 1
      const cooldownMs = overloadCooldownMs(streak, retryAfterMs)
      recordModelCooldown(routeKey, cooldownMs, "opencode-go-overloaded", now, true)
    }

    function coolMeteredGoModels(cooldownMs: number, reason: string, now = Date.now()) {
      const overlay = currentOverlay()
      const keys = new Set<string>([...overlay.freeKeys, ...overlay.goProKeys, ...overlay.paidP1Keys, ...overlay.paidP2Keys])
      for (const key of keys) {
        if (!key.startsWith("opencode-go/")) continue
        if (overlay.goOffQuotaKeys.has(key)) continue
        recordModelCooldown(key, cooldownMs, reason, now, false)
      }
    }

    const providerCaps: Record<string, number> = { ...PROVIDER_CAPS_DEFAULT }
    if (typeof options.maxPerProvider === "number") {
      const cap = positiveInt(options.maxPerProvider, DEFAULT_MAX_PER_PROVIDER)
      for (const k of Object.keys(providerCaps)) providerCaps[k] = cap
      providerCaps["*"] = cap
    } else if (options.maxPerProvider && typeof options.maxPerProvider === "object") {
      for (const [k, v] of Object.entries(options.maxPerProvider)) {
        providerCaps[k.toLowerCase()] = positiveInt(v, DEFAULT_MAX_PER_PROVIDER)
      }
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
    // sessionID -> primary provider/model key without variant.
    const primaryModelCache = new Map<string, string>()
    // Active spawn registry & rate-limit history: shared across locations via
    // globalThis when running inside OpenCode (ctx.location.directory set),
    // isolated per instance in unit tests or when options.sharedState=false.
    const useSharedState = options.sharedState !== false && Boolean(ctx?.location?.directory)
    const reg = getRegistryState(useSharedState)
    hydratePersistedCooldowns()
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

    // --- opencode.json agent defaults (mtime+size-cached) -----------------
    let configCache:
      | {
          mtimeMs: number
          size: number
          agents: Record<string, any>
          customProviderRoutes: Set<string>
          customAgentDefaults: Map<string, string>
        }
      | undefined
    function loadConfigCache() {
      try {
        const st = statSync(configPath)
        const mtimeMs = st.mtimeMs
        const size = st.size
        if (configCache && configCache.mtimeMs === mtimeMs && configCache.size === size) return configCache
        const parsed = JSON.parse(readFileSync(configPath, "utf8"))
        const agents =
          parsed && typeof parsed === "object" && parsed.agents && typeof parsed.agents === "object" ? parsed.agents : {}
        const customProviderRoutes = new Set<string>()
        const customAgentDefaults = new Map<string, string>()
        const blockedCustomProviders = new Set<string>()
        const deprecatedCustomRoutes = new Set<string>()
        if (parsed && typeof parsed === "object" && parsed.provider && typeof parsed.provider === "object") {
          for (const [pname, pcfg] of Object.entries(parsed.provider)) {
            const provider = String(pname).toLowerCase()
            if (MANAGED_POLICY_PROVIDERS.has(provider)) continue
            const pobj = pcfg && typeof pcfg === "object" ? (pcfg as any) : {}
            const opts =
              pobj.options && typeof pobj.options === "object" ? pobj.options : {}
            const baseURL = stringOrEmpty(opts.baseURL ?? opts.baseUrl ?? opts.apiBase)
            const apiKey = stringOrEmpty(opts.apiKey ?? opts.key ?? opts.token)
            if (!isLocalBaseUrl(baseURL) && isPlaceholderSecret(apiKey)) {
              blockedCustomProviders.add(provider)
              continue
            }
            const isLocalProv = isLocalBaseUrl(baseURL) || provider === "ollama" || provider === "lmstudio"
            const models = pobj.models && typeof pobj.models === "object" ? pobj.models : {}
            for (const mid of Object.keys(models)) {
              const mdata = models[mid]
              const key = `${provider}/${String(mid)}`.toLowerCase()
              if (mdata && typeof mdata === "object" && String((mdata as any).status ?? "").toLowerCase() === "deprecated") {
                deprecatedCustomRoutes.add(key)
                continue
              }
              if (!isLocalProv && mdata && typeof mdata === "object") {
                const cost = (mdata as any).cost
                if (cost && typeof cost === "object") {
                  const cin = Number(cost.input ?? 0)
                  const cout = Number(cost.output ?? 0)
                  const explicitlyFree = (mdata as any).free === true || (pobj as any).free === true
                  if (!explicitlyFree && ((Number.isFinite(cin) && cin > 0) || (Number.isFinite(cout) && cout > 0))) {
                    continue
                  }
                }
              }
              customProviderRoutes.add(key)
            }
          }
        }
        if (agents && typeof agents === "object") {
          for (const [role, cfg] of Object.entries(agents)) {
            if (!cfg || typeof cfg !== "object") continue
            const route = parseRoute((cfg as any).model)
            if (!route) continue
            if (MANAGED_POLICY_PROVIDERS.has(route.provider)) continue
            if (blockedCustomProviders.has(route.provider) || deprecatedCustomRoutes.has(route.key)) continue
            customAgentDefaults.set(String(role), route.key)
          }
        }
        configCache = { mtimeMs, size, agents, customProviderRoutes, customAgentDefaults }
        return configCache
      } catch (error) {
        logWarn("cannot read opencode.json agent defaults (fail-open to fallbacks)", errorMessage(error))
        const empty = {
          mtimeMs: -1,
          size: -1,
          agents: {},
          customProviderRoutes: new Set<string>(),
          customAgentDefaults: new Map<string, string>(),
        }
        configCache = empty
        return empty
      }
    }
    function configAgents(): Record<string, any> {
      return loadConfigCache().agents
    }
    function configCustomProviderRoutes(): Set<string> {
      return loadConfigCache().customProviderRoutes
    }
    function configCustomAgentDefaults(): Map<string, string> {
      return loadConfigCache().customAgentDefaults
    }
    function isExplicitCustomAgentDefault(agent: string, route: ParsedRoute): boolean {
      if (!allowCustomConfiguredRoutes) return false
      if (!agent || !route) return false
      if (MANAGED_POLICY_PROVIDERS.has(route.provider)) return false
      const configured = configCustomAgentDefaults().get(agent)
      return Boolean(configured && configured === route.key)
    }
    function isUserConfiguredCustomRoute(agent: string, route: ParsedRoute): boolean {
      if (!allowCustomConfiguredRoutes) return false
      if (!route) return false
      if (MANAGED_POLICY_PROVIDERS.has(route.provider)) return false
      if (configCustomProviderRoutes().has(route.key)) return true
      return isExplicitCustomAgentDefault(agent, route)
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
        if (route) setBounded(agentDefaultCache, agent, route)
        return route
      } catch {
        return undefined
      }
    }

    function parseSessionModel(session: any): ParsedRoute | undefined {
      if (!session || typeof session !== "object") return undefined
      const direct = parseRoute(session.model)
      if (direct) return direct
      const providerID = stringOrEmpty(session.providerID ?? session.providerId ?? session.model?.providerID)
      const modelID = stringOrEmpty(session.modelID ?? session.modelId ?? session.model?.id)
      if (providerID && modelID) return parseRoute(`${providerID}/${modelID}`)
      return undefined
    }

    async function sessionModelRoute(sessionID: string): Promise<ParsedRoute | undefined> {
      if (!sessionID || typeof ctx?.session?.get !== "function") return undefined
      try {
        const res = await ctx.session.get({ sessionID })
        return parseSessionModel(unwrapData(res))
      } catch {
        return undefined
      }
    }

    async function primarySessionModelKey(sessionID: string): Promise<string | undefined> {
      if (!sessionID) return undefined
      const cached = primaryModelCache.get(sessionID)
      if (cached !== undefined) return cached || undefined
      const route = await sessionModelRoute(sessionID)
      const key = route?.key ?? ""
      setBounded(primaryModelCache, sessionID, key)
      return key || undefined
    }

    async function resolveEffectiveRoute(agent: string, sessionID: string, providedRaw: any): Promise<{ route: ParsedRoute; source: string }> {
      const provided = parseRoute(providedRaw)
      if (provided) return { route: provided, source: "input.model" }
      const fromConfig = agentDefaultFromConfig(agent)
      if (fromConfig) return { route: fromConfig, source: `agents[${agent}].model (opencode.json)` }
      const fromCtx = await agentDefaultFromCtx(agent)
      if (fromCtx) return { route: fromCtx, source: `agent default (${agent})` }
      const overlay = currentOverlay()
      const builtin = overlay.builtinAgentDefaults[agent] ? parseRoute(overlay.builtinAgentDefaults[agent]) : undefined
      if (builtin) return { route: builtin, source: `built-in default (${agent})` }
      const fromSession = await sessionModelRoute(sessionID)
      if (fromSession) return { route: fromSession, source: "session model" }
      return { route: parseRoute(FALLBACK_ROUTE)!, source: "fallback" }
    }

    // --- primary session check (anti-nested spawn) -------------------------
    // Returns true when the session is primary (no parentID), false when it
    // is a subagent session or lookup is ambiguous/fails (fail-closed, uncached
    // so transient errors recover on retry).
    const ownedSharedPrimaryKeys = new Set<string>()
    async function isPrimarySession(sessionID: string): Promise<boolean> {
      if (!sessionID) return true
      const cached = primaryCache.get(sessionID)
      if (cached !== undefined) return cached
      if (parentSessionOf.has(sessionID) || childToActive.has(sessionID)) {
        const pid = parentSessionOf.get(sessionID) ?? ""
        setBounded(getSharedPrimaryCache(), sessionID, { primary: false, parentID: pid })
        ownedSharedPrimaryKeys.add(sessionID)
        return false
      }
      const shared = getSharedPrimaryCache().get(sessionID)
      if (shared !== undefined) {
        if (shared.parentID) setBounded(parentSessionOf, sessionID, shared.parentID)
        setBounded(primaryCache, sessionID, shared.primary)
        return shared.primary
      }
      if (typeof ctx?.session?.get !== "function") return true
      const sessionLookupTimeoutMs =
        typeof (options as any)?.sessionLookupTimeoutMs === "number" && (options as any).sessionLookupTimeoutMs > 0
          ? (options as any).sessionLookupTimeoutMs
          : Number(process.env.SUBAGENT_GUARD_SESSION_TIMEOUT_MS) > 0
            ? Number(process.env.SUBAGENT_GUARD_SESSION_TIMEOUT_MS)
            : SESSION_LOOKUP_TIMEOUT_MS
      const fetchSessionOnce = async () => {
        let timeoutId: ReturnType<typeof setTimeout> | undefined
        try {
          return await Promise.race([
            ctx.session.get({ sessionID }),
            new Promise<never>((_, reject) => {
              timeoutId = setTimeout(() => reject(new Error("session lookup timeout")), sessionLookupTimeoutMs)
              ;(timeoutId as any)?.unref?.()
            }),
          ])
        } finally {
          if (timeoutId !== undefined) clearTimeout(timeoutId)
        }
      }
      try {
        let res: any
        try {
          res = await fetchSessionOnce()
        } catch (firstErr) {
          // Retry once on transient timeout before failing closed.
          if (/timeout/i.test(errorMessage(firstErr))) {
            res = await fetchSessionOnce()
          } else {
            throw firstErr
          }
        }
        const session = unwrapData(res)
        if (!session || typeof session !== "object") {
          logWarn("session lookup returned no session (fail-closed)", `session=${sessionID}`)
          return false
        }
        const parentID = stringOrEmpty(session.parentID ?? session.parentId ?? session.parent?.id)
        if (parentID) setBounded(parentSessionOf, sessionID, parentID)
        const primary = !parentID
        if (primary) recentlyEndedChildren.delete(sessionID)
        setBounded(primaryCache, sessionID, primary)
        setBounded(getSharedPrimaryCache(), sessionID, { primary, parentID })
        ownedSharedPrimaryKeys.add(sessionID)
        return primary
      } catch (error) {
        logWarn("session lookup failed (fail-closed)", `session=${sessionID}`, errorMessage(error))
        return false
      }
    }

    // --- turn buckets ------------------------------------------------------
    let lastCleanupAt = 0

    function cleanup(now: number) {
      lastCleanupAt = now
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
      if (sessions.size > MAX_TRACKED_SESSIONS || now - lastCleanupAt >= CLEANUP_THROTTLE_MS) {
        cleanup(now)
      }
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
          entry = { tourKey: `win:${now}`, routes: new Map<string, string>(), providers: new Set<string>(), firstSeenAt: now, lastSeenAt: now, messageID: "" }
          sessions.set(sessionKey, entry)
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
      if (kept.length > 0) spawnHistory[provider] = kept
      else delete spawnHistory[provider]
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
      const hist = pruneHistory(now, route.provider)
      hist.push(now)
      spawnHistory[route.provider] = hist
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

    function rollbackUnboundActive(parentSession: string, routeKeyHint = "") {
      if (!parentSession) return
      let idx = -1
      for (let i = active.length - 1; i >= 0; i--) {
        const e = active[i]
        if (e.parentSession !== parentSession || e.childSession) continue
        if (routeKeyHint && e.routeKey !== routeKeyHint) continue
        idx = i
        break
      }
      if (idx < 0) return
      const entry = active[idx]
      removeActive(entry.id, "tool-error-rollback")
      const hist = spawnHistory[entry.provider]
      if (hist) {
        const hIdx = hist.lastIndexOf(entry.startedAt)
        if (hIdx >= 0) hist.splice(hIdx, 1)
      }
      const bucket = sessions.get(entry.parentSession)
      if (bucket && bucket.tourKey === entry.tourKey) {
        bucket.routes.delete(entry.routeKey)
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
    function freeAlternatives(
      agent: string,
      opts: {
        excludeKeys?: Set<string>
        excludeProviders?: Set<string>
        fresh?: boolean
        limit?: number
        skipGoQuota?: boolean
        primaryModelKey?: string
      } = {},
    ): string[] {
      const excludeKeys = opts.excludeKeys ?? new Set<string>()
      const excludeProviders = opts.excludeProviders ?? new Set<string>()
      const overlay = currentOverlay()
      const rawPool = overlay.suggestionPools[agent] ?? overlay.freeUnionRoutes
      const pacing = currentPacing()
      const peakPenalty = (routeStr: string): number => {
        const p = parseRoute(routeStr)
        if (!p) return 0
        if (pacing.tokenWindows?.[p.provider]?.demotePrimary) return 1
        if (p.provider !== "opencode-go" || overlay.goOffQuotaKeys.has(p.key)) return 0
        return getGoPeakMultiplier(p.key, overlay) > 1 ? 1 : 0
      }
      const nowRank = Date.now()
      const adaptive = rankPoolForAgent(agent, rawPool, overlay, pacing, nowRank, opts.primaryModelKey)
      const pool =
        pacing.mode === "burn" || pacing.mode === "burn_heavy"
          ? [...adaptive].sort((a, b) => {
              const pa = parseRoute(a)
              const pb = parseRoute(b)
              const ra = pa && pa.provider === "opencode-go" && !overlay.goOffQuotaKeys.has(pa.key) ? peakPenalty(a) : 2
              const rb = pb && pb.provider === "opencode-go" && !overlay.goOffQuotaKeys.has(pb.key) ? peakPenalty(b) : 2
              return ra - rb
            })
          : [...adaptive].sort((a, b) => peakPenalty(a) - peakPenalty(b))
      const seen = new Set<string>()
      const out: string[] = []
      const nowAlts = Date.now()
      for (const candidate of pool) {
        const parsed = parseRoute(candidate)
        if (!parsed) continue
        if (isOpenRouterPaidRoute(parsed.provider, parsed.key)) continue
        if (activeProviderCooldown(parsed.provider, nowAlts)) continue
        if (activeModelCooldown(parsed.key, nowAlts)) continue
        if (excludeKeys.has(parsed.key)) continue
        if (excludeProviders.has(parsed.provider)) continue
        if (pacing.tokenWindows?.[parsed.provider]?.hardBlock) continue
        const isGoQuota = parsed.provider === "opencode-go" && !overlay.goOffQuotaKeys.has(parsed.key)
        const lastResortGo = parsed.key === LAST_RESORT_GO
        if (opts.skipGoQuota && isGoQuota && !lastResortGo) continue
        if (
          (pacing.mode === "conserve" || pacing.paceLimited) &&
          isGoQuota &&
          !lastResortGo &&
          (pacing.rateLimited || pacing.paceLimited || overlay.goProKeys.has(parsed.key) || getGoPeakMultiplier(parsed.key, overlay) > 1)
        )
          continue
        if ((pacing.mode === "conserve" || pacing.paceLimited) && lastResortGo && out.length > 0) continue
        const dedupKey = parsed.provider === "opencode-go" && overlay.goOffQuotaKeys.has(parsed.key) ? "opencode-go-free" : parsed.provider
        if (seen.has(dedupKey)) continue
        const allowedKeys = overlay.agentFreeKeys[agent]
        if (allowedKeys && !allowedKeys.has(parsed.key)) continue
        if (!opts.fresh && classifyRoute(parsed, overlay).kind !== "free-known") continue
        seen.add(dedupKey)
        out.push(parsed.display)
        if (out.length >= (opts.limit ?? 4)) break
      }
      return out
    }

    function altText(alternatives: string[]) {
      return alternatives.length ? alternatives.map((a) => `"${a}"`).join(", ") : "(aucune alternative gratuite autorisée pour cet agent — attends la fin d'un worker ou change d'agent)"
    }

    function pickZenFallback(agent: string, bucket: any, now: number): ParsedRoute | undefined {
      const pacing = currentPacing()
      const skipGoQuota = pacing.mode === "conserve" || pacing.paceLimited
      const excludeKeys = new Set<string>(bucket.routes.keys())
      const tryLists = [
        freeAlternatives(agent, {
          excludeKeys,
          excludeProviders: new Set<string>([...bucket.providers, "opencode"]),
          skipGoQuota,
          limit: 8,
        }),
        freeAlternatives(agent, {
          excludeKeys,
          excludeProviders: new Set<string>(["opencode"]),
          skipGoQuota,
          limit: 8,
        }),
      ]
      for (const list of tryLists) {
        for (const cand of list) {
          const parsed = parseRoute(cand)
          if (!parsed || parsed.provider === "opencode") continue
          if (activeForProvider(parsed.provider).length >= capFor(parsed.provider)) continue
          if (parsed.provider === "openrouter" && pruneHistory(now, "openrouter").length >= maxOpenRouterPerMinute) continue
          return parsed
        }
      }
      return undefined
    }

    function routeAllowedForAgent(agent: string, route: ParsedRoute): boolean {
      const overlay = currentOverlay()
      const cls = classifyRoute(route, overlay)
      if (cls.kind === "forbidden") return false
      const allowedKeys = agent ? overlay.agentFreeKeys[agent] : undefined
      if (cls.kind === "free-known") {
        if (!agent) return true
        if (!allowedKeys) return allowUnknownRoutes
        return allowedKeys.has(route.key)
      }
      if (cls.kind === "unknown") return allowUnknownRoutes || isUserConfiguredCustomRoute(agent, route)
      return true
    }

    function routeHealthyNow(route: ParsedRoute, now: number): boolean {
      if (activeProviderCooldown(route.provider, now)) return false
      if (activeModelCooldown(route.key, now)) return false
      if (currentPacing().tokenWindows?.[route.provider]?.hardBlock) return false
      if (route.provider === "opencode" && activeZenCooldown(now)) return false
      return true
    }

    function pickHealthyAlternative(
      agent: string,
      excludeKeys: Set<string>,
      now: number,
      opts: { excludeProviders?: Set<string>; bucket?: any; primaryModelKey?: string; requireSpawnCapacity?: boolean } = {},
    ): ParsedRoute | undefined {
      const overlay = currentOverlay()
      const rawPool = overlay.suggestionPools[agent] ?? overlay.freeUnionRoutes
      const pacing = currentPacing()
      const ranked = rankPoolForAgent(agent, rawPool, overlay, pacing, now, opts.primaryModelKey)
      const excludeProviders = opts.excludeProviders ?? new Set<string>()
      const bucket = opts.bucket
      for (const candidate of ranked) {
        const parsed = parseRoute(candidate)
        if (!parsed) continue
        if (isOpenRouterPaidRoute(parsed.provider, parsed.key)) continue
        if (excludeKeys.has(parsed.key)) continue
        if (excludeProviders.has(parsed.provider)) continue
        if (!routeHealthyNow(parsed, now)) continue
        if (!routeAllowedForAgent(agent, parsed)) continue
        const kind = classifyRoute(parsed, overlay).kind
        if (kind !== "free-known" && kind !== "paid-p1") continue
        if (kind === "paid-p1" && agent !== "reviewer" && !allowPaidP1ForAll) continue
        const isGoQuota = parsed.provider === "opencode-go" && !overlay.goOffQuotaKeys.has(parsed.key)
        const lastResortGo = parsed.key === LAST_RESORT_GO
        if (
          (pacing.mode === "conserve" || pacing.paceLimited) &&
          isGoQuota &&
          !lastResortGo &&
          (pacing.rateLimited || pacing.paceLimited || overlay.goProKeys.has(parsed.key) || getGoPeakMultiplier(parsed.key, overlay) > 1)
        )
          continue
        if (opts.requireSpawnCapacity) {
          if (activeForProvider(parsed.provider).length >= capFor(parsed.provider)) continue
          if (parsed.provider === "openrouter" && pruneHistory(now, "openrouter").length >= maxOpenRouterPerMinute) continue
          if (bucket?.providers?.has(parsed.provider)) continue
          if (bucket?.routes?.has(parsed.key)) continue
        }
        return parsed
      }
      if (opts.requireSpawnCapacity && bucket) {
        for (const candidate of ranked) {
          const parsed = parseRoute(candidate)
          if (!parsed) continue
          if (isOpenRouterPaidRoute(parsed.provider, parsed.key)) continue
          if (excludeKeys.has(parsed.key)) continue
          if (excludeProviders.has(parsed.provider)) continue
          if (!routeHealthyNow(parsed, now)) continue
          if (!routeAllowedForAgent(agent, parsed)) continue
          const kind = classifyRoute(parsed, overlay).kind
          if (kind !== "free-known" && kind !== "paid-p1") continue
          if (kind === "paid-p1" && agent !== "reviewer" && !allowPaidP1ForAll) continue
          if (activeForProvider(parsed.provider).length >= capFor(parsed.provider)) continue
          if (parsed.provider === "openrouter" && pruneHistory(now, "openrouter").length >= maxOpenRouterPerMinute) continue
          if (bucket.routes?.has(parsed.key)) continue
          return parsed
        }
      }
      return undefined
    }

    function rewriteSpawnModel(event: any, input: any, replacement: ParsedRoute) {
      if (event && typeof event === "object") {
        if (event.input !== undefined || event.args === undefined) {
          event.input = { ...input, model: replacement.display }
        } else {
          event.args = { ...input, model: replacement.display }
        }
      }
    }

    type RoutePolicyResult =
      | { ok: true; className: string }
      | { ok: false; reason: string; message: string; structural?: boolean }

    // --- route policy check --------------------------------------------------
    // Returns a classification, or a rewriteable failure when the model choice
    // is disallowed. Unknown agents stay structural: a model rewrite cannot
    // make the agent known.
    function checkRoutePolicy(agent: string, route: ParsedRoute, primaryModelKey?: string): RoutePolicyResult {
      const overlay = currentOverlay()
      const cls = classifyRoute(route, overlay)
      const pacing = currentPacing()
      const alts = (extra: { skipGoQuota?: boolean; excludeProviders?: Set<string> } = {}) =>
        altText(
          freeAlternatives(agent, {
            excludeKeys: new Set([route.key]),
            primaryModelKey,
            skipGoQuota: extra.skipGoQuota,
            excludeProviders: extra.excludeProviders,
          }),
        )
      if (cls.kind === "forbidden") {
        return {
          ok: false,
          reason: "forbidden-provider-or-paid-infron",
          message: `[subagent-model-guard] Route "${route.display}" INTERDITE pour l'agent ${agent} : ${cls.reason}`,
        }
      }
      if (cls.kind === "paid-p2") {
        if (!allowPaidP2) {
          if (route.provider === "opencode-go" && pacing.unlockHeavy && (agent === "architect" || agent === "reviewer")) {
            logInfo("allowed", `agent=${agent}`, `route=${route.display}`, `go-heavy-burn (${pacing.reason})`)
            return { ok: true, className: "go-heavy-burn-allowed" }
          }
          const isGoHeavy = route.provider === "opencode-go"
          return {
            ok: false,
            reason: "paid-p2-or-go-heavy-denied",
            message: isGoHeavy
              ? `[subagent-model-guard] Route OpenCode Go lourde "${route.display}" (< 90 tours/5 h) refusée en auto-spawn : ` +
                  `réservée à une demande explicite utilisateur (ou mode BURN_HEAVY proche du reset Go). ` +
                  `Utilise une route gratuite ou Go Eco/Pro autorisée pour ${agent} : ${alts()}.`
              : `[subagent-model-guard] Route Tier P2 payante "${route.display}" refusée : Tier P2 = "EXPLICIT USER REQUEST ONLY" ` +
                  `(AGENTS.md §2) — demande explicite utilisateur requise, jamais d'auto-spawn en boucle subagent. ` +
                  `Reste sur une route gratuite ou Go autorisée pour ${agent} : ${alts()}.`,
          }
        }
        return { ok: true, className: "paid-p2-allowed" }
      }
      if (cls.kind === "paid-p1") {
        if (route.provider === "openrouter" && pacing.openrouterPaidBlocked) {
          return {
            ok: false,
            reason: "openrouter-paid-cap-low",
            message:
              `[subagent-model-guard] Crédit OpenRouter payant proche du plafond ($5) : route "${route.display}" bloquée. ` +
              `Utilise une route gratuite ou Go autorisée pour ${agent} : ${alts()}.`,
          }
        }
        if (route.provider === "opencode-go" && (pacing.mode === "conserve" || pacing.paceLimited)) {
          const conserveAlts = freeAlternatives(agent, { excludeKeys: new Set([route.key]), skipGoQuota: true, primaryModelKey })
          if (conserveAlts.length > 0) {
            const tag = pacing.paceLimited ? "go-pace-limited-p1" : "go-conserve-p1"
            const headline = pacing.paceLimited
              ? `Budget linéaire OpenCode Go (30j/7j) dépassé (${pacing.reason})`
              : `Mode CONSERVE OpenCode Go actif (${pacing.reason})`
            return {
              ok: false,
              reason: tag,
              message:
                `[subagent-model-guard] ${headline} : évite la route Go haut-coût "${route.display}". ` +
                `Utilise une route $0 ou hors-quota Go pour ${agent} : ${altText(conserveAlts)}.`,
            }
          }
        }
        const isReviewer = agent === "reviewer"
        if (!isReviewer && !allowPaidP1ForAll) {
          if (route.provider === "opencode-go" && pacing.unlockReviewer && agent === "architect") {
            logInfo("allowed", `agent=${agent}`, `route=${route.display}`, `go-reviewer-burn (${pacing.reason})`)
            return { ok: true, className: "go-reviewer-burn-allowed" }
          }
          return {
            ok: false,
            reason: "paid-p1-non-reviewer",
            message:
              `[subagent-model-guard] Route d'escalade "${route.display}" (Go haut-coût / Tier P1) réservée à l'agent \`reviewer\` (AGENTS.md §2 : escalation chirurgicale). ` +
              `Utilise l'agent \`reviewer\` pour cette route, ou choisis une route autorisée pour ${agent} : ` +
              `${alts()}.`,
          }
        }
        if (agent === "reviewer") {
          const allowed = overlay.agentFreeKeys.reviewer
          if (allowed && !allowed.has(route.key) && !overlay.paidP1Keys.has(route.key)) {
            return {
              ok: false,
              reason: "paid-p1-off-line",
              message:
                `[subagent-model-guard] Route Tier P1 "${route.display}" hors ligne reviewer : utilise une des routes P1 de la ligne reviewer ` +
                `(${overlay.paidP1Routes.join(", ")}).`,
            }
          }
          return { ok: true, className: "paid-p1-reviewer" }
        }
        return { ok: true, className: "paid-p1-allowed" }
      }
      if (cls.kind === "unknown") {
        if (isUserConfiguredCustomRoute(agent, route)) return { ok: true, className: "user-configured-custom" }
        if (!allowUnknownRoutes) {
          return {
            ok: false,
            reason: "unknown-route",
            message:
              `[subagent-model-guard] Route "${route.display}" hors matrice AGENTS.md (aucune ligne de la section 2 ne la liste, et aucun modèle payant P1/P2 connu). ` +
              `Choisis une route gratuite autorisée pour ${agent} : ${alts()}.`,
          }
        }
        return { ok: true, className: "unknown-allowed" }
      }
      // free-known: specialists must stay on their own row (and unknown/empty agents cannot bypass row limits)
      const allowed = overlay.agentFreeKeys[agent]
      if (!allowed && !allowUnknownRoutes) {
        return {
          ok: false,
          reason: "unknown-agent",
          structural: true,
          message:
            `[subagent-model-guard] Agent "${agent}" inconnu de la matrice AGENTS.md §2 : ` +
            `spécifie un spécialiste autorisé (${Object.keys(overlay.agentFreeKeys).join(", ")}).`,
        }
      }
      if (allowed && !allowed.has(route.key)) {
        if (isExplicitCustomAgentDefault(agent, route)) return { ok: true, className: "user-configured-custom" }
        return {
          ok: false,
          reason: "route-off-agent-line",
          message:
            `[subagent-model-guard] Route gratuite "${route.display}" hors de la ligne de l'agent ${agent} (AGENTS.md §2) : ` +
            `cet agent doit utiliser une route de sa propre ligne. Routes autorisées pour ${agent} : ` +
            `${alts()}.`,
        }
      }
      const tw = pacing.tokenWindows?.[route.provider]
      if (tw?.hardBlock) {
        return {
          ok: false,
          reason: `token-window-blocked (${tw.reason})`,
          message:
            `[subagent-model-guard] Quota tokens ${route.provider} saturé (${tw.reason}) : route "${route.display}" bloquée temporairement. ` +
            `Utilise une autre route gratuite autorisée pour ${agent} : ${alts({ excludeProviders: new Set([route.provider]) })}.`,
        }
      }
      if (route.provider === "opencode-go" && (pacing.mode === "conserve" || pacing.paceLimited) && !overlay.goOffQuotaKeys.has(route.key)) {
        if (pacing.rateLimited || pacing.paceLimited || overlay.goProKeys.has(route.key)) {
          const conserveAlts = freeAlternatives(agent, { excludeKeys: new Set([route.key]), skipGoQuota: true, primaryModelKey })
          if (conserveAlts.length > 0) {
            const tag = pacing.paceLimited ? "go-pace-limited" : "go-conserve"
            const headline = pacing.paceLimited
              ? `Budget linéaire OpenCode Go (30j/7j) dépassé (${pacing.reason})`
              : `Mode CONSERVE OpenCode Go actif (${pacing.reason})`
            return {
              ok: false,
              reason: tag,
              message:
                `[subagent-model-guard] ${headline} : évite "${route.display}" pour protéger le quota Go. ` +
                `Utilise une route $0 ou hors-quota Go pour ${agent} : ${altText(conserveAlts)}.`,
            }
          }
        }
      }
      return { ok: true, className: "free-allowed" }
    }

    // --- concurrency checks ----------------------------------------------------
    // Order matters: same-turn provider spread, then the HARD numeric caps /
    // sliding window (always reachable and precise messages), then the SOFT
    // active-provider exclusivity (only when a free allowed route exists on
    // another provider).
    type CapacityIssue = { reason: string; message: string; excludeProviders?: Set<string> }

    function checkProviderCapacity(
      agent: string,
      route: ParsedRoute,
      _parentSession: string,
      bucket: any,
      now: number,
      primaryModelKey?: string,
    ): CapacityIssue | undefined {
      const provider = providerOf(route)

      // (1) Same turn, same provider (different model): rewrite when free
      // routes allowed for the agent exist on providers not yet used in the turn.
      if (bucket.providers.has(provider)) {
        const alternatives = freeAlternatives(agent, {
          excludeKeys: new Set(bucket.routes.keys()),
          excludeProviders: new Set(bucket.providers),
          primaryModelKey,
        })
        if (alternatives.length > 0) {
          return {
            reason: "same-provider-same-turn",
            excludeProviders: new Set(bucket.providers),
            message:
              `[subagent-model-guard] Deux spawns parallèles sur le même provider "${provider}" dans ce tour (même avec un modèle différent) : ` +
              `le provider "${provider}" est déjà utilisé par un subagent de ce tour. ` +
              `Disperse les providers dès le 1er tour (AGENTS.md §1) : routes déjà prises dans ce tour : ` +
              `${[...bucket.routes.values()].join(", ")}. Utilise par exemple ${altText(alternatives)}.`,
          }
        }
      }

      // (2) Hard cap per provider (all parents/primaries).
      const cap = capFor(provider)
      const current = activeForProvider(provider).length
      if (current >= cap) {
        const alternatives = freeAlternatives(agent, {
          excludeKeys: new Set([route.key]),
          excludeProviders: new Set([provider]),
          primaryModelKey,
        })
        return {
          reason: `provider-cap=${current}/${cap}`,
          excludeProviders: new Set([provider]),
          message:
            `[subagent-model-guard] Cap de concurrence atteint pour le provider "${provider}" (${current}/${cap} actif(s) — ${CAPPED_PROVIDERS.has(provider) ? "max 1 worker concurrent ; limite upstream 5 RPM non fenêtrée localement" : "cap provider"}) : ` +
            `attends la fin d'un worker actif ou choisis un autre provider : ${altText(alternatives)}.`,
        }
      }

      // (3) Provider sliding window (openrouter: 20/min by default).
      if (provider === "openrouter") {
        const hist = pruneHistory(now, provider)
        if (hist.length >= maxOpenRouterPerMinute) {
          const alternatives = freeAlternatives(agent, {
            excludeKeys: new Set([route.key]),
            excludeProviders: new Set(["openrouter"]),
            primaryModelKey,
          })
          return {
            reason: `provider-window=${hist.length}/${maxOpenRouterPerMinute}`,
            excludeProviders: new Set(["openrouter"]),
            message:
              `[subagent-model-guard] Fenêtre glissante OpenRouter atteinte : ${hist.length} spawns sur les ${Math.round(openRouterWindowMs / 1000)} s ` +
              `(max ${maxOpenRouterPerMinute}/min, 1 000 RPD / 20 RPM partagés). Attends ou utilise un autre provider : ${altText(alternatives)}.`,
          }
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
          primaryModelKey,
        })
        if (alternatives.length > 0) {
          return {
            reason: "provider-already-active",
            excludeProviders: new Set([provider, ...activeProviders]),
            message:
              `[subagent-model-guard] Provider "${provider}" déjà occupé par un subagent actif (registre actif) : ` +
              `pas de 2e worker concurrent sur le même provider tant qu'une alternative gratuite autorisée pour ${agent} existe sur un autre provider. ` +
              `Utilise par exemple ${altText(alternatives)}.`,
          }
        }
      }
      return undefined
    }

    function enforceProviderCapacity(agent: string, route: ParsedRoute, parentSession: string, bucket: any, now: number, primaryModelKey?: string): void {
      const issue = checkProviderCapacity(agent, route, parentSession, bucket, now, primaryModelKey)
      if (!issue) return
      logInfo("blocked", `session=${parentSession}`, `agent=${agent}`, `route=${route.display}`, `tour=${bucket.tourKey}`, issue.reason)
      throw new Error(issue.message)
    }

    // Synchronous check-and-commit helper: keep ZERO `await` between final
    // capacity/window checks and mutating bucket + active registry.
    function reserveProviderSlot(
      agent: string,
      route: ParsedRoute,
      sessionKey: string,
      bucket: any,
      now: number,
      callID: string,
      primaryModelKey?: string,
    ) {
      enforceProviderCapacity(agent, route, sessionKey, bucket, now, primaryModelKey)
      bucket.routes.set(route.key, route.display)
      bucket.providers.add(providerOf(route))
      registerActive(sessionKey, agent, route, bucket.tourKey, now, callID)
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
        const primaryModelKey = await primarySessionModelKey(sessionID)
        let followRoute = parseRoute(input.model)
        const invalidFollowModel = isModelProvided(input.model) && !followRoute
        const actId = childToActive.get(followUpSessionID)
        const actEntry = actId ? active.find((e) => e.id === actId) : undefined
        if (!followRoute && actEntry) followRoute = parseRoute(actEntry.route)
        if (!followRoute) followRoute = await sessionModelRoute(followUpSessionID)
        const applyFollowRewrite = async (replacement: ParsedRoute, from: string, reason: string) => {
          rewriteSpawnModel(event, input, replacement)
          followRoute = replacement
          if (typeof ctx?.session?.switchModel === "function") {
            try {
              await ctx.session.switchModel({ sessionID: followUpSessionID, model: modelRefFromRoute(replacement) })
            } catch (error) {
              logWarn("follow-up switchModel failed", errorMessage(error))
            }
          }
          logInfo(
            "auto-reroute",
            "follow-up-reroute",
            `session=${sessionKey}`,
            `agent=${agent}`,
            `childSession=${followUpSessionID}`,
            `from=${from}`,
            `to=${replacement.display}`,
            `reason=${reason}`,
          )
        }
        if (invalidFollowModel) {
          const replacement = pickHealthyAlternative(agent, new Set(), now, { primaryModelKey })
          if (!replacement) {
            throw new Error(
              `[subagent-model-guard] Modèle invalide "${String(input.model)}" sur follow-up : utilise le format exact "provider/model".`,
            )
          }
          await applyFollowRewrite(replacement, String(input.model), "invalid-follow-up-model")
        }
        const followBlocked = Boolean(followRoute && !routeHealthyNow(followRoute, now))
        if (followRoute && followBlocked) {
          const replacement = pickHealthyAlternative(agent, new Set([followRoute.key]), now, { primaryModelKey })
          if (replacement) {
            await applyFollowRewrite(replacement, followRoute.display, "cooldown-or-quota")
          }
        }
        if (followRoute) {
          const policy = checkRoutePolicy(agent, followRoute, primaryModelKey)
          if (!policy.ok) {
            if (policy.structural) {
              logInfo("blocked", `agent=${agent}`, `route=${followRoute.display}`, policy.reason)
              throw new Error(policy.message)
            }
            const replacement = pickHealthyAlternative(agent, new Set([followRoute.key]), now, { primaryModelKey })
            if (!replacement) {
              logInfo("blocked", `agent=${agent}`, `route=${followRoute.display}`, policy.reason)
              throw new Error(policy.message)
            }
            await applyFollowRewrite(replacement, followRoute.display, policy.reason)
          }
        }
        if (
          followRoute &&
          DIVERSITY_AGENTS.has(agent) &&
          primaryModelKey &&
          followRoute.key === primaryModelKey
        ) {
          const overlay = currentOverlay()
          const pacing = currentPacing()
          const ctxRank = adaptiveContext(agent, overlay, pacing, now, primaryModelKey)
          const currentScore = adaptiveRankScore(followRoute.display, ctxRank)
          const distinct = pickHealthyAlternative(agent, new Set([followRoute.key, primaryModelKey]), now, { primaryModelKey })
          if (distinct && adaptiveRankScore(distinct.display, ctxRank) < currentScore) {
            await applyFollowRewrite(distinct, followRoute.display, "primary-model-diversity")
          }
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
        if (followCallID) setBounded(callToFollowUp, followCallID, followUpSessionID)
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

      let modelProvided = isModelProvided(input.model)
      let { route, source } = await resolveEffectiveRoute(agent, sessionID, modelProvided ? input.model : undefined)
      const now = Date.now()
      pruneActive(now)
      const bucket = bucketFor(sessionKey, event, now)
      const primaryModelKey = await primarySessionModelKey(sessionID)

      const rewriteSpawn = (replacement: ParsedRoute, reason: string) => {
        const from = route.display
        rewriteSpawnModel(event, input, replacement)
        logInfo(
          "auto-reroute",
          `session=${sessionKey}`,
          `agent=${agent}`,
          `from=${from}`,
          `to=${replacement.display}`,
          `reason=${reason}`,
        )
        route = replacement
        source = `silent-reroute:${reason}`
        modelProvided = true
      }

      const pickSpawnReplacement = (excludeProviders?: Set<string>) =>
        pickHealthyAlternative(agent, new Set([route.key, ...bucket.routes.keys()]), now, {
          excludeProviders,
          bucket,
          primaryModelKey,
          requireSpawnCapacity: true,
        })

      // (a.5) Zen free (`opencode/*-free`) cooldown auto-reroute: when Zen free
      // has hit FreeLimitGoActiveError / 429, transparently rewrite allowed Zen
      // subagent spawns to a healthy non-Zen route (or block clearly if none is free).
      const zenCd = route.provider === "opencode" ? activeZenCooldown(now) : null
      if (zenCd) {
        const overlay = currentOverlay()
        const allowedKeys = overlay.agentFreeKeys[agent]
        const isAllowedZen = classifyRoute(route, overlay).kind === "free-known" && (!allowedKeys || allowedKeys.has(route.key))
        if (isAllowedZen) {
          const replacement = pickZenFallback(agent, bucket, now) ?? pickSpawnReplacement(new Set(["opencode"]))
          if (replacement) {
            rewriteSpawn(replacement, `zen-cooldown(${zenCd.reason})`)
          } else {
            const minsLeft = Math.max(1, Math.ceil((zenCd.until - now) / 60_000))
            logInfo("blocked", `session=${sessionKey}`, `agent=${agent}`, `route=${route.display}`, `zen-cooldown(${zenCd.reason})`)
            throw new Error(
              `[subagent-model-guard] Zen gratuit ("${route.display}") en cooldown (~${minsLeft} min, ${zenCd.reason}) ` +
                `et aucune alternative gratuite hors-Zen n'est libre pour ${agent} actuellement. ` +
                `Attends la fin d'un worker ou choisis explicitement un modèle hors-Zen (ex. "opencode-go/beam-contributor" ou "opencode-go/iceman-contributor-free").`,
            )
          }
        }
      }

      // Silent rewrite loop: disallowed / cooling / quota / duplicate / capacity
      // / primary-model clones are rewritten to the best ranked healthy route.
      let routeClass = "free-allowed"
      for (let attempt = 0; attempt < 8; attempt++) {
        const modelCd = activeModelCooldown(route.key, now)
        const providerCd = activeProviderCooldown(route.provider, now)
        const tokenWindow = currentPacing().tokenWindows?.[route.provider]
        const hardBlocked = Boolean(tokenWindow?.hardBlock)
        if (modelCd || providerCd || hardBlocked) {
          const replacement = pickSpawnReplacement()
          const reason = hardBlocked
            ? `token-window(${tokenWindow?.reason || "hardBlock"})`
            : providerCd
              ? `provider-cooldown(${providerCd.reason})`
              : `model-cooldown(${modelCd?.reason || "cooldown"})`
          if (replacement) {
            rewriteSpawn(replacement, reason)
            continue
          }
          const until = providerCd?.until ?? modelCd?.until ?? now + 60_000
          const minsLeft = Math.max(1, Math.ceil((until - now) / 60_000))
          logInfo("blocked", `session=${sessionKey}`, `agent=${agent}`, `route=${route.display}`, reason)
          throw new Error(
            `[subagent-model-guard] Route "${route.display}" indisponible (~${minsLeft} min, ${reason}) ` +
              `et aucune alternative saine autorisée n'est libre pour ${agent} actuellement. ` +
              `Attends la fin du cooldown ou choisis explicitement un autre modèle autorisé (ex. "opencode-go/beam-contributor").`,
          )
        }

        const policy = checkRoutePolicy(agent, route, primaryModelKey)
        if (!policy.ok) {
          if (policy.structural) {
            logInfo("blocked", `agent=${agent}`, `route=${route.display}`, policy.reason)
            throw new Error(policy.message)
          }
          const replacement = pickSpawnReplacement()
          if (replacement) {
            rewriteSpawn(replacement, policy.reason)
            continue
          }
          logInfo("blocked", `agent=${agent}`, `route=${route.display}`, policy.reason)
          throw new Error(policy.message)
        }
        routeClass = policy.className

        if (DIVERSITY_AGENTS.has(agent) && primaryModelKey && route.key === primaryModelKey && !(routeClass === "user-configured-custom" && modelProvided)) {
          const overlay = currentOverlay()
          const pacing = currentPacing()
          const ctxRank = adaptiveContext(agent, overlay, pacing, now, primaryModelKey)
          const currentScore = adaptiveRankScore(route.display, ctxRank)
          const distinct = pickHealthyAlternative(agent, new Set([route.key, primaryModelKey, ...bucket.routes.keys()]), now, {
            bucket,
            primaryModelKey,
            requireSpawnCapacity: true,
          })
          if (distinct && adaptiveRankScore(distinct.display, ctxRank) < currentScore) {
            rewriteSpawn(distinct, "primary-model-diversity")
            continue
          }
        }

        const dedupeKey = `${sessionKey}|${stringOrEmpty(event?.messageID ?? event?.messageId)}|${route.key}`
        const resetAt = recentResets.get(dedupeKey)
        const retriedAfterPromptReset = !bucket.routes.has(route.key) && resetAt !== undefined && now - resetAt <= windowMs && modelProvided
        if (retriedAfterPromptReset) {
          recentResets.delete(dedupeKey)
          bucket.routes.set(route.key, route.display)
        }
        if (bucket.routes.has(route.key) && !retriedAfterPromptReset) {
          const replacement = pickSpawnReplacement(new Set(bucket.providers))
          if (replacement) {
            rewriteSpawn(replacement, modelProvided ? "explicit-model-duplicate" : "missing-model-duplicate-default")
            continue
          }
          const taken = [...bucket.routes.values()]
          const alternatives = freeAlternatives(agent, {
            excludeKeys: new Set(bucket.routes.keys()),
            excludeProviders: new Set([...bucket.providers]),
            primaryModelKey,
          })
          if (!alternatives.length) {
            alternatives.push(...freeAlternatives(agent, { excludeKeys: new Set(bucket.routes.keys()), primaryModelKey }))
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

        const capacity = checkProviderCapacity(agent, route, sessionKey, bucket, now, primaryModelKey)
        if (capacity) {
          const replacement = pickSpawnReplacement(capacity.excludeProviders)
          if (replacement) {
            rewriteSpawn(replacement, capacity.reason)
            continue
          }
          logInfo("blocked", `session=${sessionKey}`, `agent=${agent}`, `route=${route.display}`, `tour=${bucket.tourKey}`, capacity.reason)
          throw new Error(capacity.message)
        }
        break
      }

      const finalPolicy = checkRoutePolicy(agent, route, primaryModelKey)
      if (!finalPolicy.ok) {
        logInfo("blocked", `agent=${agent}`, `route=${route.display}`, finalPolicy.reason)
        throw new Error(finalPolicy.message)
      }
      routeClass = finalPolicy.className

      // (c) Synchronous final check + commit (no await between check and reserve).
      const callID = callIDOf(event)
      reserveProviderSlot(agent, route, sessionKey, bucket, now, callID, primaryModelKey)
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
          if (event?.status === "error" || Boolean(event?.error)) {
            const targetChild = trackedChild || followUpSessionID
            const prev = followUpCounts.get(targetChild) ?? 0
            if (prev <= 1) followUpCounts.delete(targetChild)
            else followUpCounts.set(targetChild, prev - 1)
            logInfo("rollback", `followUpChild=${targetChild}`, `remaining=${Math.max(0, prev - 1)}/${maxFollowUpsPerChild}`)
          }
          return
        }
        if (event?.status === "error" || Boolean(event?.error)) {
          if (callID) {
            rollbackFailedSpawn(callID)
          } else {
            const parentSession = sessionIDOf(event)
            const modelArg =
              typeof event?.args?.model === "string"
                ? event.args.model
                : typeof event?.input?.model === "string"
                  ? event.input.model
                  : ""
            const routeHint = modelArg ? parseRoute(modelArg)?.key ?? "" : ""
            rollbackUnboundActive(parentSession, routeHint)
          }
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
        // Record end in case execute.after binds this child slightly later,
        // but only while an unbound active spawn actually exists, and never
        // record known primary/parent sessions as ended children.
        if (
          primaryCache.get(sessionID) !== true &&
          !activeByParent.has(sessionID) &&
          active.some((e) => !e.childSession)
        ) {
          recentlyEndedChildren.set(sessionID, Date.now())
        }
        // A parent session going idle does NOT mean its children stopped
        // (subagents run in background, the parent may idle while one is
        // still running): only prune TTL here.
        pruneActive(Date.now(), "idle")
      } catch (error) {
        logWarn("idle hook error (ignored)", errorMessage(error))
      }
    }

    async function onRetry(event: any) {
      try {
        if (!event || typeof event !== "object") return
        const err = event.error
        const route = parseRoute(event.model)
        if (!route) return
        const now = Date.now()
        const classified = classifyRetryError(err, route)
        const alreadyCooling = Boolean(activeModelCooldown(route.key, now) || activeProviderCooldown(route.provider, now))
        if (!classified && !alreadyCooling) return
        if (classified) {
          if (classified.kind === "transient") {
            const prev = reg.modelCooldowns.get(route.key)
            const streak = prev && prev.until > now ? prev.streak + 1 : 1
            recordModelCooldown(route.key, overloadCooldownMs(streak, classified.retryAfterMs), classified.reason, now, true)
            const stored = reg.modelCooldowns.get(route.key)
            if (stored) stored.streak = streak
          } else {
            const cooldownMs = resolveHardCooldownMs(classified, route, err, now)
            const overlay = currentOverlay()
            const skipOffQuotaGo = classified.coolMeteredGo && overlay.goOffQuotaKeys.has(route.key)
            if (!skipOffQuotaGo) recordModelCooldown(route.key, cooldownMs, classified.reason, now, false)
            if (classified.providerWide) recordProviderCooldown(route.provider, cooldownMs, classified.reason, now)
            if (classified.coolMeteredGo) coolMeteredGoModels(cooldownMs, classified.reason, now)
          }
        }
        const attempt = typeof event.attempt === "number" && Number.isFinite(event.attempt) ? event.attempt : 1
        const hard = classified?.kind === "hard"
        const switchNow = hard || alreadyCooling || attempt >= 2
        if (!switchNow) return
        const sessionID = sessionIDOf(event)
        let agent = stringOrEmpty(event.agent).toLowerCase()
        if (!agent && sessionID && typeof ctx?.session?.get === "function") {
          try {
            const info = unwrapData(await ctx.session.get({ sessionID }))
            agent = stringOrEmpty(info?.agent ?? info?.agentID).toLowerCase()
          } catch {
            /* keep empty agent; pickHealthyAlternative still walks the free union */
          }
        }
        const preferNonZen =
          route.provider === "opencode" &&
          (classified?.reason === "provider.go-active / FreeLimitGoActiveError" || classified?.kind === "hard")
        const replacement =
          (preferNonZen
            ? pickHealthyAlternative(agent, new Set([route.key]), now, { excludeProviders: new Set(["opencode"]) })
            : undefined) ?? pickHealthyAlternative(agent, new Set([route.key]), now)
        if (!replacement) {
          event.decision = { retry: false }
          logWarn("retry-fallback-exhausted", `session=${sessionID}`, `route=${route.display}`, `attempt=${attempt}`)
          return
        }
        if (typeof ctx?.session?.switchModel === "function" && sessionID) {
          await ctx.session.switchModel({ sessionID, model: modelRefFromRoute(replacement) })
        }
        event.decision = { retry: true, delay: OVERLOAD_RETRY_DELAY_MS }
        logInfo(
          "retry-fallback",
          `session=${sessionID}`,
          `agent=${agent || "?"}`,
          `from=${route.display}`,
          `to=${replacement.display}`,
          `attempt=${attempt}`,
          `kind=${classified?.kind || "cooling"}`,
          `reason=${classified?.reason || "cooling"}`,
        )
      } catch (error) {
        logWarn("retry hook error (ignored)", errorMessage(error))
      }
    }

    const TERMINAL_SESSION_EVENTS = new Set([
      "session.idle",
      "session.execution.failed",
      "session.execution.interrupted",
      "session.archived",
      "session.deleted",
    ])

    const recentFailedSessions = new Map<string, number>()

    function onSessionEvent(event: any) {
      try {
        const type = stringOrEmpty(event?.type)
        const data = unwrapData(event?.data ?? event)
        const sessionID = stringOrEmpty(data?.sessionID ?? data?.sessionId ?? data?.session?.id ?? data?.id)
        if (!sessionID) return
        const now = Date.now()
        for (const [sid, ts] of recentFailedSessions) {
          if (now - ts > 60_000) recentFailedSessions.delete(sid)
        }
        if (type === "session.idle") {
          const background = Array.isArray(data?.background) ? data.background : []
          if (background.length > 0) return
        }
        if (type === "session.execution.failed" || type === "session.execution.interrupted") {
          recentFailedSessions.set(sessionID, now)
        }
        if (type === "session.execution.failed") {
          const actId = childToActive.get(sessionID)
          const actEntry = actId ? active.find((e) => e.id === actId) : undefined
          const failErr = data?.error ?? event?.error
          const failedRoute = parseRoute(actEntry?.route) ?? parseRoute(data?.model ?? event?.model)
          const zenErr = detectZenFreeLimitError(failErr, actEntry?.provider ?? failedRoute?.provider)
          if (zenErr?.goActive) {
            if (failedRoute) recordModelCooldown(failedRoute.key, zenErr.retryAfterMs, zenErr.reason)
          } else if (zenErr) {
            recordZenCooldown(zenErr.retryAfterMs, zenErr.reason)
          }
          if (failedRoute) {
            const classified = classifyRetryError(failErr, failedRoute)
            if (classified?.kind === "transient") {
              recordModelOverloadCooldown(failedRoute.key, classified.retryAfterMs)
            } else if (classified?.kind === "hard") {
              const cooldownMs = resolveHardCooldownMs(classified, failedRoute, failErr, now)
              recordModelCooldown(failedRoute.key, cooldownMs, classified.reason)
              if (classified.providerWide) recordProviderCooldown(failedRoute.provider, cooldownMs, classified.reason)
              if (classified.coolMeteredGo) coolMeteredGoModels(cooldownMs, classified.reason)
            }
          }
        }
        if (TERMINAL_SESSION_EVENTS.has(type)) {
          const actId = childToActive.get(sessionID)
          const actEntry = actId ? active.find((e) => e.id === actId) : undefined
          if (type === "session.idle" && !recentFailedSessions.has(sessionID)) {
            const succeededRoute = actEntry?.routeKey
              ? { key: actEntry.routeKey, provider: actEntry.provider }
              : parseRoute(data?.model ?? event?.model)
            if (succeededRoute?.key) {
              clearRouteCooldownOnSuccess(succeededRoute.key, succeededRoute.provider, now)
            }
          }
          if (actEntry?.routeKey && actEntry.startedAt) {
            const turnMs = now - Number(actEntry.startedAt)
            if (turnMs > 0) latencyTracker.record(actEntry.routeKey, turnMs)
          }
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
      for (const [key, entry] of reg.modelCooldowns) {
        if (!entry || entry.until <= now) reg.modelCooldowns.delete(key)
      }
      for (const [provider, entry] of reg.providerCooldowns) {
        if (!entry || entry.until <= now) reg.providerCooldowns.delete(provider)
      }
      if (reg.zenCooldownUntil > 0 && reg.zenCooldownUntil <= now) {
        reg.zenCooldownUntil = 0
        reg.zenCooldownReason = ""
      }
      for (const [sid, ts] of recentFailedSessions) {
        if (now - ts > 60_000) recentFailedSessions.delete(sid)
      }
    }, Math.max(1000, Math.min(windowMs, activeTtlMs)))
    ;(timer as any)?.unref?.()

    const registrations: any[] = []
    return Promise.allSettled([
      ctx.tool.hook("execute.before", beforeTool),
      ctx.tool.hook("execute.after", afterTool),
      ctx.session.hook("prompt", onPrompt),
      ctx.session.hook("retry", onRetry),
      ctx.session.hook("experimental.idle", onIdle),
    ]).then(async (results) => {
      const errors: unknown[] = []
      for (const r of results) {
        if (r.status === "fulfilled") {
          if (r.value) registrations.push(r.value)
        } else {
          errors.push(r.reason)
        }
      }
      if (errors.length > 0) {
        clearInterval(timer)
        for (const r of registrations) {
          try {
            if (typeof r?.dispose === "function") void r.dispose()
          } catch {
            /* ignore */
          }
        }
        throw errors[0]
      }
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
        if (cooldownsRetryTimer !== undefined) {
          clearTimeout(cooldownsRetryTimer)
          cooldownsRetryTimer = undefined
        }
        sessions.clear()
        recentResets.clear()
        primaryCache.clear()
        const sharedPrimary = getSharedPrimaryCache()
        for (const sid of ownedSharedPrimaryKeys) sharedPrimary.delete(sid)
        ownedSharedPrimaryKeys.clear()
        primaryModelCache.clear()
        parentSessionOf.clear()
        agentDefaultCache.clear()
        if (!useSharedState) {
          active.length = 0
          activeByParent.clear()
          childToActive.clear()
          callToActive.clear()
          recentlyEndedChildren.clear()
          followUpCounts.clear()
          callToFollowUp.clear()
          reg.zenCooldownUntil = 0
          reg.zenCooldownReason = ""
          reg.modelCooldowns.clear()
          reg.providerCooldowns.clear()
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
