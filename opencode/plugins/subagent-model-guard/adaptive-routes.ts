// Adaptive speed + quota-cost ranking for subagent-model-guard.
// High-volume agents prefer Inferaft / fast Zen / cheap Go Eco while Go pace is
// healthy, and fall back to off-quota Go when conserve/pace-limited. Slow models
// (median TTFT > 8s or turn > 15s over >= 5 recent turns) are temporarily
// demoted, then re-probed after a 30–60 minute cooldown.

import { readFileSync, statSync } from "node:fs"
import { createRequire } from "node:module"

export const SLOW_TTFT_MS = 8_000
export const SLOW_TURN_MS = 15_000
export const MIN_SLOW_SAMPLES = 5
export const SLOW_DEMOTE_MS = 45 * 60_000
export const RECENT_SAMPLE_LIMIT = 12
export const LATENCY_CACHE_TTL_MS = 15_000

export const HIGH_VOLUME_AGENTS = new Set([
  "worker",
  "general",
  "explore",
  "fast",
  "summarizer",
  "compaction",
  "build",
  "plan",
  "mega",
  "(unknown agent)",
])

export const SPECIALIST_AGENTS = new Set(["architect", "reviewer", "boss", "vision", "uncensored"])

export const FAST_ZEN_FREE = [
  "opencode/muse-ember-1.1-free",
  "opencode/hy4-flash-free",
  "opencode/deepseek-v4.1-flash-free",
]

export const PREFERRED_GO_ECO = [
  "opencode-go/hy4-flash",
  "opencode-go/deepseek-v4.1-flash",
  "opencode-go/muse-ember-1.1",
  "opencode-go/subq-savant-1.5",
]

export const HEALTHY_GO_ECO_FALLBACKS = [
  "opencode-go/glm-5.3-flash",
  "opencode-go/claude-haiku-5-5",
  "opencode-go/glm-5.3",
  "opencode-go/mimo-v2.6-flash",
  "opencode-go/gpt-6-luna",
  "opencode-go/minimax-m3.1-flash",
  "opencode-go/longcat-2.5",
  "opencode-go/minimax-m3",
  "opencode-go/qwen3.7-plus",
  "opencode-go/hy4",
]

export const OFF_QUOTA_ROUTES = ["opencode-go/beam-contributor", "opencode-go/iceman-contributor-free"]
export const LAST_RESORT_GO = "opencode-go/hy4-flash"
export const WEAK_TOP_PRIORITY = new Set([
  "opencode-go/qwen3.8-flash",
  "tokenlab/gemma-4-31b-it",
  "opencode/nemotron-3.5-super-vl-free",
  "tokenlab/deepseek-v4-flash",
])

// Soft tie-breaker: prefer a distinct healthy worker route over cloning the
// primary session's exact provider/model. Smaller than slow/weak penalties so
// the primary model still wins when every other good candidate is worse.
export const PRIMARY_MODEL_DIVERSITY_PENALTY = 5
export const DIVERSITY_AGENTS = new Set(["worker", "explore", "fast", "general"])

export interface LatencySample {
  turnMs: number
  ttftMs?: number
  at: number
}

export interface AdaptiveRankContext {
  agent?: string
  mode?: string
  paceLimited?: boolean
  goActive?: boolean
  zenBlocked?: boolean
  inferaftBlocked?: boolean
  nowMs?: number
  peakMultiplier?: (routeKey: string) => number
  slowDemoted?: (routeKey: string) => boolean
  primaryModelKey?: string
}

function median(values: number[]): number {
  if (values.length === 0) return 0
  const sorted = [...values].sort((a, b) => a - b)
  const mid = Math.floor(sorted.length / 2)
  return sorted.length % 2 === 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid]
}

export class LatencyTracker {
  samples = new Map<string, LatencySample[]>()
  dbSamples = new Map<string, LatencySample[]>()
  demotedUntil = new Map<string, number>()
  reprobeAfter = new Map<string, number>()
  private dbCacheAt = 0
  private dbCacheKey = ""

  private allSamples(routeKey: string): LatencySample[] {
    return [...(this.samples.get(routeKey) ?? []), ...(this.dbSamples.get(routeKey) ?? [])]
  }

  record(routeKey: string, turnMs: number, ttftMs?: number, nowMs: number = Date.now()): void {
    const key = routeKey.trim().toLowerCase()
    if (!key || !(turnMs > 0)) return
    const list = this.samples.get(key) ?? []
    list.push({ turnMs, ttftMs: ttftMs && ttftMs > 0 ? ttftMs : undefined, at: nowMs })
    while (list.length > RECENT_SAMPLE_LIMIT) list.shift()
    this.samples.set(key, list)
    this.refreshDemotion(key, nowMs)
  }

  refreshDemotion(routeKey: string, nowMs: number = Date.now()): void {
    const key = routeKey.trim().toLowerCase()
    const until = this.demotedUntil.get(key) ?? 0
    if (until > nowMs) return
    if (until > 0 && until <= nowMs) {
      this.demotedUntil.delete(key)
      this.reprobeAfter.set(key, until)
    }
    const since = this.reprobeAfter.get(key) ?? 0
    const recent = this.allSamples(key).filter((s) => s.at > since && nowMs - s.at <= 6 * 3600_000)
    if (recent.length < MIN_SLOW_SAMPLES) return
    const turns = recent.map((s) => s.turnMs)
    const ttfts = recent.map((s) => s.ttftMs).filter((v): v is number => typeof v === "number" && v > 0)
    const slowTurn = median(turns) > SLOW_TURN_MS
    const slowTtft = ttfts.length >= MIN_SLOW_SAMPLES && median(ttfts) > SLOW_TTFT_MS
    if (slowTurn || slowTtft) this.demotedUntil.set(key, nowMs + SLOW_DEMOTE_MS)
  }

  isSlowDemoted(routeKey: string, nowMs: number = Date.now()): boolean {
    const key = routeKey.trim().toLowerCase()
    this.refreshDemotion(key, nowMs)
    return (this.demotedUntil.get(key) ?? 0) > nowMs
  }

  ingestPersisted(raw: unknown, nowMs: number = Date.now()): void {
    if (!raw || typeof raw !== "object") return
    const models = (raw as any).models && typeof (raw as any).models === "object" ? (raw as any).models : raw
    if (!models || typeof models !== "object") return
    for (const [label, entry] of Object.entries<any>(models)) {
      const key = String(label || "").trim().toLowerCase()
      if (!key || !entry || typeof entry !== "object") continue
      const rows = Array.isArray(entry.samples) ? entry.samples : Array.isArray(entry) ? entry : []
      for (const row of rows) {
        const turnMs = Number(row?.turnMs ?? row?.turn_ms ?? row?.latency_ms ?? 0)
        const ttftMs = Number(row?.ttftMs ?? row?.ttft_ms ?? 0)
        const at = Number(row?.at ?? row?.ts ?? nowMs)
        if (turnMs > 0) this.record(key, turnMs, ttftMs > 0 ? ttftMs : undefined, at > 0 ? at : nowMs)
      }
      const until = Number(entry.demotedUntil ?? entry.demoted_until ?? 0)
      if (until > nowMs) this.demotedUntil.set(key, until)
    }
  }

  ingestOpenCodeDb(dbPath: string, nowMs: number = Date.now()): void {
    if (!dbPath) return
    try {
      const st = statSync(dbPath)
      const cacheKey = `${dbPath}:${st.mtimeMs}:${st.size}`
      if (cacheKey === this.dbCacheKey && nowMs - this.dbCacheAt < LATENCY_CACHE_TTL_MS) return
      this.dbCacheKey = cacheKey
      this.dbCacheAt = nowMs
    } catch {
      return
    }
    try {
      const require = createRequire(import.meta.url)
      const sqlite = require("node:sqlite") as { DatabaseSync: new (path: string, opts?: { readOnly?: boolean }) => any }
      const db = new sqlite.DatabaseSync(dbPath, { readOnly: true })
      try {
        const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all() as Array<{ name: string }>
        const names = new Set(tables.map((t) => String(t.name)))
        const sql = names.has("session_message")
          ? "SELECT data FROM session_message WHERE type IN ('assistant','message') ORDER BY time_created DESC LIMIT 80"
          : names.has("message")
            ? "SELECT data FROM message ORDER BY time_created DESC LIMIT 80"
            : ""
        if (!sql) return
        const rows = db.prepare(sql).all() as Array<{ data: string }>
        const rebuilt = new Map<string, LatencySample[]>()
        for (const row of rows) {
          let payload: any
          try {
            payload = JSON.parse(String(row.data || ""))
          } catch {
            continue
          }
          const provider = String(payload?.model?.providerID ?? payload?.providerID ?? "").trim()
          const model = String(payload?.model?.id ?? payload?.modelID ?? "").trim()
          if (!provider || !model) continue
          const created = Number(payload?.time?.created ?? 0)
          const completed = Number(payload?.time?.completed ?? 0)
          const first = Number(payload?.time?.first ?? payload?.time?.firstToken ?? payload?.time?.ttft ?? 0)
          if (!(created > 0) || !(completed >= created)) continue
          const turnMs = completed - created
          const ttftMs = first > created ? first - created : undefined
          const key = `${provider}/${model}`.toLowerCase()
          const list = rebuilt.get(key) ?? []
          list.push({ turnMs, ttftMs, at: completed })
          rebuilt.set(key, list.slice(-RECENT_SAMPLE_LIMIT))
        }
        this.dbSamples = rebuilt
        for (const key of rebuilt.keys()) this.refreshDemotion(key, nowMs)
      } finally {
        try {
          db.close()
        } catch {
          /* ignore */
        }
      }
    } catch {
      /* fail open: missing sqlite / locked db must never block routing */
    }
  }

  loadFile(filePath: string, nowMs: number = Date.now()): void {
    try {
      this.ingestPersisted(JSON.parse(readFileSync(filePath, "utf8")), nowMs)
    } catch {
      /* missing or corrupt stats fail open */
    }
  }
}

function routeKey(route: string): string {
  return route.trim().toLowerCase()
}

function isWeak(route: string): boolean {
  const key = routeKey(route)
  if (WEAK_TOP_PRIORITY.has(key)) return true
  if (key.startsWith("cheapllm/")) return true
  return false
}

function isOffQuota(route: string): boolean {
  return OFF_QUOTA_ROUTES.includes(routeKey(route))
}

function isZenFree(route: string): boolean {
  const key = routeKey(route)
  return key.startsWith("opencode/") && (key.endsWith("-free") || key.endsWith("/big-pickle"))
}

function isInferaft(route: string): boolean {
  return routeKey(route) === "inferaft/deepseek-v4.1-flash"
}

function isTokenlabFlash(route: string): boolean {
  return routeKey(route) === "tokenlab/deepseek-v4.1-flash"
}

function isMeteredGo(route: string): boolean {
  const key = routeKey(route)
  return key.startsWith("opencode-go/") && !isOffQuota(key)
}

function conserveMode(ctx: AdaptiveRankContext): boolean {
  return ctx.mode === "conserve" || ctx.paceLimited === true
}

export function adaptiveRankScore(route: string, ctx: AdaptiveRankContext = {}): number {
  const key = routeKey(route)
  const nowMs = ctx.nowMs ?? Date.now()
  const slow = ctx.slowDemoted?.(key) === true
  const peak = ctx.peakMultiplier?.(key) ?? 1
  const specialist = SPECIALIST_AGENTS.has(String(ctx.agent || "").toLowerCase())
  let score = 50

  if (specialist) {
    score = 20
  } else if (conserveMode(ctx)) {
    if (isInferaft(key) && !ctx.inferaftBlocked) score = 0
    else if (isZenFree(key) && !ctx.zenBlocked && !ctx.goActive) score = 1
    else if (isOffQuota(key)) score = 2
    else if (isTokenlabFlash(key)) score = 3
    else if (key === LAST_RESORT_GO) score = 4
    else if (isMeteredGo(key)) score = 8
    else score = 6
  } else {
    if (isInferaft(key) && !ctx.inferaftBlocked) score = 0
    else if (FAST_ZEN_FREE.includes(key) && !ctx.zenBlocked && !ctx.goActive) score = 1
    else if (isZenFree(key) && !ctx.zenBlocked && !ctx.goActive) score = 2
    else if (key === "opencode-go/hy4-flash") score = 3
    else if (key === "opencode-go/deepseek-v4.1-flash") score = peak > 1 ? 7 : 4
    else if (key === "opencode-go/muse-ember-1.1" || key === "opencode-go/subq-savant-1.5") score = 5
    else if (HEALTHY_GO_ECO_FALLBACKS.includes(key)) score = 6
    else if (isOffQuota(key)) score = 7
    else if (isTokenlabFlash(key)) score = 8
    else if (isMeteredGo(key)) score = 9
    else score = 10
  }

  if (isWeak(key)) score += 20
  if (slow) score += 30
  if (ctx.inferaftBlocked && isInferaft(key)) score += 25
  if ((ctx.zenBlocked || ctx.goActive) && isZenFree(key)) score += 25
  const primaryKey = ctx.primaryModelKey ? routeKey(ctx.primaryModelKey) : ""
  if (primaryKey && key === primaryKey && DIVERSITY_AGENTS.has(String(ctx.agent || "").toLowerCase())) {
    score += PRIMARY_MODEL_DIVERSITY_PENALTY
  }
  void nowMs
  return score
}

export function rankAdaptiveRoutes(routes: readonly string[], ctx: AdaptiveRankContext = {}): string[] {
  return [...routes]
    .map((route, index) => ({ route, index, score: adaptiveRankScore(route, ctx) }))
    .sort((a, b) => a.score - b.score || a.index - b.index)
    .map((row) => row.route)
}

export const DEFAULT_LATENCY_STATS_PATH = `${process.env.HOME ?? ""}/.gemini/config/free-router/opencode-latency.json`
export const DEFAULT_OPENCODE_DB_PATH = `${process.env.HOME ?? ""}/.local/share/opencode/opencode.db`
