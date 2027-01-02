// Adaptive speed + quota-cost ranking for subagent-model-guard.
// High-volume agents prefer fast Zen / cheap Go Eco while Go pace is healthy,
// falling back to off-quota Go when conserve/pace-limited. Slow models
// (median TTFT > 8s or turn > 15s over >= 5 recent turns) are temporarily demoted.

import { readFileSync, statSync } from "node:fs"
import { createRequire } from "node:module"

export const SLOW_TTFT_MS = 8_000
export const SLOW_TURN_MS = 15_000
export const MIN_SLOW_SAMPLES = 5
export const SLOW_DEMOTE_MS = 45 * 60_000
export const RECENT_SAMPLE_LIMIT = 12
export const LATENCY_CACHE_TTL_MS = 15_000
export const STALE_SAMPLE_AGE_MS = 24 * 3600_000
export const MAX_TRACKED_MODELS = 200
const DB_SCAN_ROW_LIMIT = 500

export const HIGH_VOLUME_AGENTS = new Set([
  "worker", "general", "explore", "fast", "summarizer", "compaction", "build", "plan", "mega", "(unknown agent)",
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
  nowMs?: number
  peakMultiplier?: (routeKey: string) => number
  slowDemoted?: (routeKey: string) => boolean
  primaryModelKey?: string
  preferredGoEco?: readonly string[]
  fastZenFree?: readonly string[]
  healthyGoEcoFallbacks?: readonly string[]
  offQuotaRoutes?: readonly string[]
}

function median(values: number[]): number {
  if (values.length === 0) return 0
  const sorted = [...values].sort((a, b) => a - b)
  const mid = Math.floor(sorted.length / 2)
  return sorted.length % 2 === 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid]
}

function capMapSize<K, V>(map: Map<K, V>, max = MAX_TRACKED_MODELS): void {
  while (map.size > max) {
    const oldest = map.keys().next().value as K | undefined
    if (oldest === undefined) break
    map.delete(oldest)
  }
}

export class LatencyTracker {
  samples = new Map<string, LatencySample[]>()
  persistedSamples = new Map<string, LatencySample[]>()
  dbSamples = new Map<string, LatencySample[]>()
  demotedUntil = new Map<string, number>()
  reprobeAfter = new Map<string, number>()
  private dbCacheAt = 0
  private dbCacheKey = ""

  private allSamples(routeKey: string): LatencySample[] {
    const merged = [
      ...(this.samples.get(routeKey) ?? []),
      ...(this.persistedSamples.get(routeKey) ?? []),
      ...(this.dbSamples.get(routeKey) ?? []),
    ]
    if (merged.length <= 1) return merged
    const seen = new Set<string>()
    const deduped: LatencySample[] = []
    for (const s of merged) {
      const id = `${s.at}:${s.turnMs}:${s.ttftMs ?? ""}`
      if (!seen.has(id)) {
        seen.add(id)
        deduped.push(s)
      }
    }
    return deduped
  }

  private trimSampleMap(map: Map<string, LatencySample[]>, cutoffMs: number): void {
    for (const [key, list] of map) {
      const fresh = list.filter((s) => s.at >= cutoffMs)
      if (fresh.length === 0) map.delete(key)
      else if (fresh.length !== list.length) map.set(key, fresh)
    }
    capMapSize(map)
  }

  pruneStale(nowMs: number = Date.now()): void {
    const cutoffMs = nowMs - STALE_SAMPLE_AGE_MS
    this.trimSampleMap(this.samples, cutoffMs)
    this.trimSampleMap(this.persistedSamples, cutoffMs)
    this.trimSampleMap(this.dbSamples, cutoffMs)
    for (const [key, until] of this.demotedUntil) {
      if (until <= nowMs) {
        this.demotedUntil.delete(key)
        if (until > 0 && nowMs - until <= STALE_SAMPLE_AGE_MS) this.reprobeAfter.set(key, until)
        else this.reprobeAfter.delete(key)
      }
    }
    for (const [key, since] of this.reprobeAfter) {
      if (nowMs - since > STALE_SAMPLE_AGE_MS && !this.demotedUntil.has(key)) this.reprobeAfter.delete(key)
    }
    capMapSize(this.demotedUntil)
    capMapSize(this.reprobeAfter)
  }

  record(routeKey: string, turnMs: number, ttftMs?: number, nowMs: number = Date.now()): void {
    const key = routeKey.trim().toLowerCase()
    if (!key || !(turnMs > 0)) return
    const list = this.samples.get(key) ?? []
    list.push({ turnMs, ttftMs: ttftMs && ttftMs > 0 ? ttftMs : undefined, at: nowMs })
    while (list.length > RECENT_SAMPLE_LIMIT) list.shift()
    this.samples.delete(key)
    this.samples.set(key, list)
    capMapSize(this.samples)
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
    const ttfts = recent.map((s) => s.ttftMs).filter((v): v is number => typeof v === "number" && v > 0)
    if (median(recent.map((s) => s.turnMs)) > SLOW_TURN_MS || (ttfts.length >= MIN_SLOW_SAMPLES && median(ttfts) > SLOW_TTFT_MS)) {
      this.demotedUntil.set(key, nowMs + SLOW_DEMOTE_MS)
    }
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
      const parsed: LatencySample[] = []
      for (const row of rows) {
        const turnMs = Number(row?.turnMs ?? row?.turn_ms ?? row?.latency_ms ?? 0)
        const ttftMs = Number(row?.ttftMs ?? row?.ttft_ms ?? 0)
        const at = Number(row?.at ?? row?.ts ?? nowMs)
        if (turnMs > 0) parsed.push({ turnMs, ttftMs: ttftMs > 0 ? ttftMs : undefined, at: at > 0 ? at : nowMs })
      }
      if (parsed.length > 0) {
        parsed.sort((a, b) => a.at - b.at)
        this.persistedSamples.delete(key)
        this.persistedSamples.set(key, parsed.slice(-RECENT_SAMPLE_LIMIT))
      }
      const until = Number(entry.demotedUntil ?? entry.demoted_until ?? 0)
      if (until > nowMs) this.demotedUntil.set(key, until)
      this.refreshDemotion(key, nowMs)
    }
    this.pruneStale(nowMs)
  }

  ingestOpenCodeDb(dbPath: string, nowMs: number = Date.now()): void {
    if (!dbPath) return
    this.pruneStale(nowMs)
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
        const names = new Set(
          (db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all() as Array<{ name: string }>).map((t) => String(t.name)),
        )
        const sql = names.has("session_message")
          ? `SELECT data FROM session_message WHERE type IN ('assistant','message') ORDER BY time_created DESC LIMIT ${DB_SCAN_ROW_LIMIT}`
          : names.has("message")
            ? `SELECT data FROM message ORDER BY time_created DESC LIMIT ${DB_SCAN_ROW_LIMIT}`
            : ""
        if (!sql) return
        const rebuilt = new Map<string, LatencySample[]>()
        for (const row of db.prepare(sql).all() as Array<{ data: string }>) {
          let payload: any
          try {
            payload = JSON.parse(String(row.data || ""))
          } catch {
            continue
          }
          const provider = String(payload?.model?.providerID ?? payload?.providerID ?? "").trim()
          const model = String(payload?.model?.id ?? payload?.modelID ?? "").trim()
          if (!provider || !model) continue
          const key = `${provider}/${model}`.toLowerCase()
          const list = rebuilt.get(key) ?? []
          if (list.length >= RECENT_SAMPLE_LIMIT) continue
          const created = Number(payload?.time?.created ?? 0)
          const completed = Number(payload?.time?.completed ?? 0)
          const first = Number(payload?.time?.first ?? payload?.time?.firstToken ?? payload?.time?.ttft ?? 0)
          if (!(created > 0) || !(completed >= created)) continue
          list.push({ turnMs: completed - created, ttftMs: first > created ? first - created : undefined, at: completed })
          if (!rebuilt.has(key)) rebuilt.set(key, list)
        }
        this.dbSamples = rebuilt
        this.pruneStale(nowMs)
        for (const key of this.dbSamples.keys()) this.refreshDemotion(key, nowMs)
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

const routeKey = (route: string) => route.trim().toLowerCase()
const isZenFree = (key: string) => key.startsWith("opencode/") && (key.endsWith("-free") || key.endsWith("/big-pickle"))

export function isForbiddenInfron(route: string): boolean {
  const key = routeKey(route)
  return key.startsWith("infron/") && (!key.endsWith(":free") || key === "infron/free" || key === "infron/:free")
}

export function isOpenRouterPaid(route: string): boolean {
  const key = routeKey(route)
  return key.startsWith("openrouter_paid/") || (key.startsWith("openrouter/") && !key.endsWith(":free"))
}

export function adaptiveRankScore(route: string, ctx: AdaptiveRankContext = {}): number {
  const key = routeKey(route)
  if (isForbiddenInfron(key)) return 10_000
  if (isOpenRouterPaid(key)) return 500
  const preferredGo = ctx.preferredGoEco?.length ? ctx.preferredGoEco : PREFERRED_GO_ECO
  const fastZen = ctx.fastZenFree?.length ? ctx.fastZenFree : FAST_ZEN_FREE
  const healthyFallback = ctx.healthyGoEcoFallbacks?.length ? ctx.healthyGoEcoFallbacks : HEALTHY_GO_ECO_FALLBACKS
  const offQuotaList = ctx.offQuotaRoutes?.length ? ctx.offQuotaRoutes : OFF_QUOTA_ROUTES
  const offQuotaMatch = offQuotaList.includes(key)
  const localFree = key.startsWith("ollama/") || key.startsWith("lmstudio/")
  const meteredGo = key.startsWith("opencode-go/") && !offQuotaMatch
  const agent = String(ctx.agent || "").toLowerCase()

  let score: number
  if (SPECIALIST_AGENTS.has(agent)) {
    score = 20
  } else if (ctx.mode === "conserve" || ctx.paceLimited === true) {
    if (isZenFree(key) && !ctx.zenBlocked) score = 0
    else if (offQuotaMatch || localFree) score = 1
    else if (key === "tokenlab/deepseek-v4.1-flash") score = 2
    else if (key === LAST_RESORT_GO) score = 3
    else if (meteredGo) score = 7
    else score = 9
  } else {
    if (fastZen.includes(key) && !ctx.zenBlocked) score = 0
    else if ((isZenFree(key) && !ctx.zenBlocked) || localFree) score = 1
    else if (key === preferredGo[0]) score = 2
    else if (key === preferredGo[1]) score = (ctx.peakMultiplier?.(key) ?? 1) > 1 ? 6 : 3
    else if (preferredGo.slice(2).includes(key)) score = 4
    else if (healthyFallback.includes(key)) score = 5
    else if (offQuotaMatch) score = 6
    else if (key === "tokenlab/deepseek-v4.1-flash") score = 7
    else if (meteredGo) score = 8
    else score = 9
  }

  if (WEAK_TOP_PRIORITY.has(key) || key.startsWith("cheapllm/")) score += 20
  if (ctx.slowDemoted?.(key) === true) score += 30
  if (ctx.zenBlocked && isZenFree(key)) score += 25
  const primaryKey = ctx.primaryModelKey ? routeKey(ctx.primaryModelKey) : ""
  if (primaryKey && key === primaryKey && DIVERSITY_AGENTS.has(agent)) score += PRIMARY_MODEL_DIVERSITY_PENALTY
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
