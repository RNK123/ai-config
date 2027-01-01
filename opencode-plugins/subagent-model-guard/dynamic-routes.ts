import { readFileSync, statSync } from "node:fs"
import { fileURLToPath } from "node:url"
import {
  PAID_P2_KEYS,
  PAID_P1_KEYS,
  PAID_P1_ROUTES,
  FREE_KEYS,
  FREE_UNION_ROUTES,
  GO_OFF_QUOTA_KEYS,
  GO_PRO_KEYS,
  AGENT_FREE_KEYS,
  SUGGESTION_POOLS,
  BUILTIN_AGENT_DEFAULTS,
} from "./routes.ts"

/** The models OpenCode may use, kept by hand in routes.json next to this file. */
export const DEFAULT_DYNAMIC_ROUTES_PATH = fileURLToPath(new URL("./routes.json", import.meta.url))

export interface PeakMultiplierRule {
  when?: Record<string, any>
  factor?: number
}

export interface DynamicRouteOverlay {
  paidP2Keys: ReadonlySet<string>
  paidP1Keys: ReadonlySet<string>
  paidP1Routes: readonly string[]
  freeKeys: ReadonlySet<string>
  freeUnionRoutes: readonly string[]
  goOffQuotaKeys: ReadonlySet<string>
  goProKeys: ReadonlySet<string>
  goPeakMultipliers: Readonly<Record<string, readonly PeakMultiplierRule[]>>
  agentFreeKeys: Readonly<Record<string, ReadonlySet<string>>>
  suggestionPools: Readonly<Record<string, readonly string[]>>
  builtinAgentDefaults: Readonly<Record<string, string>>
  stale: boolean
}

const DEFAULT_PEAK_RULES: readonly PeakMultiplierRule[] = [
  {
    when: {
      utc_days: { in: ["mon", "tue", "wed", "thu", "fri"] },
      any: [
        { all: [{ utc_hours: { gte: "01:00" } }, { utc_hours: { lt: "04:00" } }] },
        { all: [{ utc_hours: { gte: "06:00" } }, { utc_hours: { lt: "10:00" } }] },
      ],
    },
    factor: 2,
  },
]

const STATIC_GO_PEAK_MULTIPLIERS: Readonly<Record<string, readonly PeakMultiplierRule[]>> = {
  "opencode-go/deepseek-v4.1-flash": DEFAULT_PEAK_RULES,
  "opencode-go/deepseek-v4-pro": DEFAULT_PEAK_RULES,
  "opencode-go/deepseek-v4.1-flash-fast": DEFAULT_PEAK_RULES,
}

const STATIC_PAID_P2_ROUTES = [...PAID_P2_KEYS].map((k) => k)
const STATIC_PAID_P1_ROUTES = [...PAID_P1_ROUTES]

export const STATIC_ROUTE_OVERLAY: DynamicRouteOverlay = {
  paidP2Keys: PAID_P2_KEYS,
  paidP1Keys: PAID_P1_KEYS,
  paidP1Routes: PAID_P1_ROUTES,
  freeKeys: FREE_KEYS,
  freeUnionRoutes: FREE_UNION_ROUTES,
  goOffQuotaKeys: GO_OFF_QUOTA_KEYS,
  goProKeys: GO_PRO_KEYS,
  goPeakMultipliers: STATIC_GO_PEAK_MULTIPLIERS,
  agentFreeKeys: AGENT_FREE_KEYS,
  suggestionPools: SUGGESTION_POOLS,
  builtinAgentDefaults: BUILTIN_AGENT_DEFAULTS,
  stale: true,
}

const UTC_WEEKDAYS = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"] as const

function parseHhmmMin(raw: unknown): number | null {
  if (typeof raw !== "string" || !raw.includes(":")) return null
  const [h, m] = raw.split(":", 2).map((s) => Number(s))
  return Number.isFinite(h) && Number.isFinite(m) ? h * 60 + m : null
}

function evalWhenClause(clause: unknown, dayName: string, utcMin: number): boolean {
  if (!clause || typeof clause !== "object") return false
  for (const [k, v] of Object.entries(clause as Record<string, any>)) {
    if (k === "utc_days") {
      const allowed = Array.isArray(v) ? v : Array.isArray(v?.in) ? v.in : null
      if (allowed && !allowed.map((d: any) => String(d).toLowerCase()).includes(dayName)) return false
    } else if (k === "utc_hours" && v && typeof v === "object") {
      for (const [op, bound] of Object.entries(v)) {
        const bmin = parseHhmmMin(bound)
        if (bmin === null) return false
        if (op === "gte" && !(utcMin >= bmin)) return false
        if (op === "gt" && !(utcMin > bmin)) return false
        if (op === "lt" && !(utcMin < bmin)) return false
        if (op === "lte" && !(utcMin <= bmin)) return false
      }
    } else if (k === "any") {
      if (!Array.isArray(v) || !v.some((sub) => evalWhenClause(sub, dayName, utcMin))) return false
    } else if (k === "all") {
      if (!Array.isArray(v) || !v.every((sub) => evalWhenClause(sub, dayName, utcMin))) return false
    }
  }
  return true
}

export function getGoPeakMultiplier(routeKey: string, overlay: DynamicRouteOverlay, nowMs: number = Date.now()): number {
  const rules = overlay.goPeakMultipliers?.[routeKey.toLowerCase()]
  if (!Array.isArray(rules) || rules.length === 0) return 1
  const dt = new Date(nowMs)
  const dayName = UTC_WEEKDAYS[dt.getUTCDay()]
  const utcMin = dt.getUTCHours() * 60 + dt.getUTCMinutes()
  let best = 1
  for (const rule of rules) {
    const factor = Number(rule?.factor ?? 1)
    if (!(factor > 1) || !rule?.when) continue
    if (evalWhenClause(rule.when, dayName, utcMin)) best = Math.max(best, factor)
  }
  return best
}

let cachePath = ""
let cacheMtimeMs = -1
let cacheSize = -1
let cacheIno = -1
let cacheRaw: any = null

function loadJson(filePath: string): any {
  try {
    const st = statSync(filePath)
    if (
      filePath === cachePath &&
      st.mtimeMs === cacheMtimeMs &&
      st.size === cacheSize &&
      st.ino === cacheIno &&
      cacheRaw !== null
    ) {
      return cacheRaw
    }
    const parsed = JSON.parse(readFileSync(filePath, "utf8"))
    cachePath = filePath
    cacheMtimeMs = st.mtimeMs
    cacheSize = st.size
    cacheIno = st.ino
    cacheRaw = parsed
    return parsed
  } catch {
    return null
  }
}

function optArr(v: any): string[] | null {
  return Array.isArray(v) && v.every((x) => typeof x === "string")
    ? v.map((x) => String(x).trim().toLowerCase()).filter(Boolean)
    : null
}

function nonGo(routes: readonly string[], prefix: string): string[] {
  return routes.filter((r) => !r.toLowerCase().startsWith(prefix)).map((r) => r.trim().toLowerCase())
}

export function readDynamicRoutes(filePath?: string, nowMs: number = Date.now()): DynamicRouteOverlay {
  const target = filePath || DEFAULT_DYNAMIC_ROUTES_PATH
  const raw = loadJson(target)
  if (!raw || typeof raw !== "object") return STATIC_ROUTE_OVERLAY

  // A generated list expires after a week; the one kept by hand has no date.
  if ("generated_at" in raw && !((nowMs / 1000) - Number(raw.generated_at) <= 7 * 86400)) return STATIC_ROUTE_OVERLAY

  const staticPaidP1Routes = [...PAID_P1_ROUTES]
  const staticPaidP2RouteStrings = STATIC_PAID_P2_ROUTES

  const liveGoOff = optArr(raw.go_off_quota)
  const liveGoPro = optArr(raw.go_pro)
  const liveFreeRoutes = optArr(raw.free_routes)
  const liveGoEco = optArr(raw.go_eco)

  const goOff = new Set(liveGoOff ?? [])
  const goPro = new Set(liveGoPro ?? [])

  const goReviewer = optArr(raw.go_reviewer)
  const paidP1Routes = goReviewer !== null
    ? [...new Set([...goReviewer, ...nonGo(staticPaidP1Routes, "opencode-go/")])]
    : [...staticPaidP1Routes]
  const paidP1Keys = new Set(paidP1Routes.map((r) => r.toLowerCase()))

  const goHeavy = optArr(raw.go_heavy)
  const paidP2Routes = goHeavy !== null
    ? [...new Set([...goHeavy, ...nonGo(staticPaidP2RouteStrings, "opencode-go/")])]
    : [...staticPaidP2RouteStrings]
  const paidP2Keys = new Set(paidP2Routes.map((r) => r.toLowerCase()))

  const hasLivePool =
    (liveFreeRoutes !== null && liveFreeRoutes.length > 0) ||
    (liveGoOff !== null && liveGoOff.length > 0) ||
    (liveGoEco !== null && liveGoEco.length > 0) ||
    (liveGoPro !== null && liveGoPro.length > 0)
  if (!hasLivePool) return STATIC_ROUTE_OVERLAY

  // Fresh dynamic-routes.json is authoritative: do not union static FREE_UNION_ROUTES
  // so retired/removed models disappear automatically without editing routes.ts.
  const freeRoutes = liveFreeRoutes ?? []
  const goEco = liveGoEco ?? []
  const union = new Set<string>([
    ...freeRoutes,
    ...goOff,
    ...goEco,
    ...goPro,
  ])
  for (const k of [...union]) {
    if (paidP1Keys.has(k) || paidP2Keys.has(k) || k.startsWith("groq/")) union.delete(k)
  }
  if (union.size === 0) return STATIC_ROUTE_OVERLAY
  const freeUnionRoutes = [...union]
  const freeKeys = new Set(freeUnionRoutes)

  const rawPools =
    raw.suggestion_pools && typeof raw.suggestion_pools === "object" && !Array.isArray(raw.suggestion_pools)
      ? raw.suggestion_pools
      : null
  const safePoolKeys = Object.keys(rawPools ?? {}).filter((k) => /^[a-z0-9][a-z0-9_-]*$/.test(k))
  const poolAgents = new Set<string>([...Object.keys(SUGGESTION_POOLS), ...safePoolKeys])
  const suggestionPools: Record<string, string[]> = {}
  for (const agent of poolAgents) {
    const staticPool = SUGGESTION_POOLS[agent] ?? []
    const live = optArr(rawPools?.[agent])
    const fallbackPool = agent === "vision" || agent === "uncensored" ? [] : [...freeUnionRoutes]
    if (live !== null && live.length > 0) {
      const filteredLive = [...new Set(live.filter((r) => union.has(r) || (agent === "reviewer" && paidP1Keys.has(r))))]
      suggestionPools[agent] = filteredLive.length > 0 ? filteredLive : fallbackPool
    } else {
      const liveStatic = [...new Set(staticPool.map((r) => r.trim().toLowerCase()).filter((r) => union.has(r)))]
      suggestionPools[agent] = liveStatic.length > 0 ? liveStatic : fallbackPool
    }
  }

  const allAgents = new Set<string>([...Object.keys(AGENT_FREE_KEYS), ...Object.keys(suggestionPools)])
  const agentFreeKeys: Record<string, Set<string>> = {}
  for (const agent of allAgents) {
    const base = AGENT_FREE_KEYS[agent] ?? []
    const set = new Set<string>()
    // Keep specialized static capability hints (e.g. vision) only for routes still alive in union
    for (const r of base) {
      const norm = r.trim().toLowerCase()
      if (union.has(norm)) set.add(norm)
    }
    if (agent === "uncensored") {
      for (const r of union) if (r.includes("uncensored") || r.includes("abliterated") || r.includes("darksoul") || r.includes("chimerax")) set.add(r)
    } else if (agent === "vision") {
      for (const r of suggestionPools[agent] ?? []) if (union.has(r)) set.add(r)
    } else if (["general", "worker", "boss", "architect", "mega", "fast", "summarizer", "compaction", "explore", "reviewer"].includes(agent)) {
      for (const r of union) set.add(r)
    }
    for (const r of suggestionPools[agent] ?? []) if (union.has(r)) set.add(r)
    agentFreeKeys[agent] = set
  }

  const hasLiveDefaults =
    raw.builtin_agent_defaults && typeof raw.builtin_agent_defaults === "object" && !Array.isArray(raw.builtin_agent_defaults)
  const builtinAgentDefaults: Record<string, string> = {}
  if (hasLiveDefaults) {
    for (const [k, v] of Object.entries(raw.builtin_agent_defaults)) {
      if (typeof v === "string" && v.trim()) builtinAgentDefaults[k] = v.trim()
    }
  }
  for (const [k, v] of Object.entries(BUILTIN_AGENT_DEFAULTS)) {
    if (k in builtinAgentDefaults) continue
    const norm = v.trim().toLowerCase()
    if (!hasLiveDefaults || union.has(norm) || paidP1Keys.has(norm) || paidP2Keys.has(norm)) {
      builtinAgentDefaults[k] = v
    }
  }

  const hasLivePeakRules =
    raw.go_peak_multipliers && typeof raw.go_peak_multipliers === "object" && !Array.isArray(raw.go_peak_multipliers)
  const goPeakMultipliers: Record<string, readonly PeakMultiplierRule[]> = hasLivePeakRules
    ? {}
    : { ...STATIC_GO_PEAK_MULTIPLIERS }
  if (hasLivePeakRules) {
    for (const [k, v] of Object.entries(raw.go_peak_multipliers)) {
      if (Array.isArray(v)) goPeakMultipliers[k.trim().toLowerCase()] = v as PeakMultiplierRule[]
    }
  }

  return {
    paidP2Keys,
    paidP1Keys,
    paidP1Routes,
    freeKeys,
    freeUnionRoutes,
    goOffQuotaKeys: goOff,
    goProKeys: goPro,
    goPeakMultipliers,
    agentFreeKeys,
    suggestionPools,
    builtinAgentDefaults,
    stale: false,
  }
}
