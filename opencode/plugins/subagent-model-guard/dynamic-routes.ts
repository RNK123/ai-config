import { readFileSync, statSync } from "node:fs"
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

export const DEFAULT_DYNAMIC_ROUTES_PATH = `${process.env.HOME ?? ""}/.gemini/config/free-router/dynamic-routes.json`

export interface DynamicRouteOverlay {
  paidP2Keys: ReadonlySet<string>
  paidP1Keys: ReadonlySet<string>
  paidP1Routes: readonly string[]
  freeKeys: ReadonlySet<string>
  freeUnionRoutes: readonly string[]
  goOffQuotaKeys: ReadonlySet<string>
  goProKeys: ReadonlySet<string>
  agentFreeKeys: Readonly<Record<string, ReadonlySet<string>>>
  suggestionPools: Readonly<Record<string, readonly string[]>>
  builtinAgentDefaults: Readonly<Record<string, string>>
  stale: boolean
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
  agentFreeKeys: AGENT_FREE_KEYS,
  suggestionPools: SUGGESTION_POOLS,
  builtinAgentDefaults: BUILTIN_AGENT_DEFAULTS,
  stale: true,
}

let cachePath = ""
let cacheMtimeMs = -1
let cacheRaw: any = null

function loadJson(filePath: string): any {
  try {
    const st = statSync(filePath)
    if (filePath === cachePath && st.mtimeMs === cacheMtimeMs && cacheRaw !== null) return cacheRaw
    const parsed = JSON.parse(readFileSync(filePath, "utf8"))
    cachePath = filePath
    cacheMtimeMs = st.mtimeMs
    cacheRaw = parsed
    return parsed
  } catch {
    return null
  }
}

function arr(v: any): string[] | null {
  return Array.isArray(v) && v.every((x) => typeof x === "string") && v.length > 0 ? v.map((x) => String(x).trim().toLowerCase()) : null
}

function normSet(v: any): Set<string> | null {
  const a = arr(v)
  return a ? new Set(a) : null
}

function nonGo(routes: readonly string[], prefix: string): string[] {
  return routes.filter((r) => !r.toLowerCase().startsWith(prefix)).map((r) => r.trim().toLowerCase())
}

export function readDynamicRoutes(filePath?: string, nowMs: number = Date.now()): DynamicRouteOverlay {
  const target = filePath || DEFAULT_DYNAMIC_ROUTES_PATH
  const raw = loadJson(target)
  if (!raw || typeof raw !== "object") return STATIC_ROUTE_OVERLAY

  const generatedAt = Number(raw.generated_at || 0)
  if (!(generatedAt > 0) || (nowMs / 1000) - generatedAt > 7 * 86400) return STATIC_ROUTE_OVERLAY

  const staticPaidP1Routes = [...PAID_P1_ROUTES]
  const staticPaidP2RouteStrings = STATIC_PAID_P2_ROUTES

  const goOff = normSet(raw.go_off_quota) ?? new Set(GO_OFF_QUOTA_KEYS)
  const goPro = normSet(raw.go_pro) ?? new Set(GO_PRO_KEYS)

  const goReviewer = arr(raw.go_reviewer)
  const paidP1Routes = goReviewer
    ? [...new Set([...goReviewer, ...nonGo(staticPaidP1Routes, "opencode-go/")])]
    : [...staticPaidP1Routes]
  const paidP1Keys = new Set(paidP1Routes.map((r) => r.toLowerCase()))

  const goHeavy = arr(raw.go_heavy)
  const paidP2Routes = goHeavy
    ? [...new Set([...goHeavy, ...nonGo(staticPaidP2RouteStrings, "opencode-go/")])]
    : [...staticPaidP2RouteStrings]
  const paidP2Keys = new Set(paidP2Routes.map((r) => r.toLowerCase()))

  const freeRoutes = arr(raw.free_routes) ?? []
  const goEco = arr(raw.go_eco) ?? []
  const union = new Set<string>([
    ...freeRoutes,
    ...goOff,
    ...goEco,
    ...goPro,
    ...FREE_UNION_ROUTES.map((r) => r.trim().toLowerCase()),
  ])
  for (const k of [...union]) {
    if (paidP1Keys.has(k) || paidP2Keys.has(k) || k.startsWith("groq/")) union.delete(k)
  }
  const freeUnionRoutes = [...union]
  const freeKeys = new Set(freeUnionRoutes)

  const suggestionPools: Record<string, string[]> = {}
  for (const [agent, staticPool] of Object.entries(SUGGESTION_POOLS)) {
    const live = arr(raw?.suggestion_pools?.[agent])
    if (live) {
      const out = [...live]
      for (const r of staticPool) {
        const n = r.trim().toLowerCase()
        if (!out.includes(n) && union.has(n)) out.push(n)
      }
      suggestionPools[agent] = out
    } else {
      suggestionPools[agent] = [...staticPool]
    }
  }

  const agentFreeKeys: Record<string, Set<string>> = {}
  for (const [agent, base] of Object.entries(AGENT_FREE_KEYS)) {
    const set = new Set([...base].map((r) => r.toLowerCase()))
    const liveFree = [...union]
    const offQuota = [...goOff]
    const eco = [...goEco]
    const pro = [...goPro]
    if (agent === "uncensored") {
      for (const r of [...liveFree, ...offQuota, ...eco, ...pro]) if (r.includes("uncensored") || r.includes("abliterated") || r.includes("darksoul") || r.includes("chimerax")) set.add(r)
    } else if (agent === "vision") {
      for (const r of suggestionPools[agent] ?? []) set.add(r.toLowerCase())
    } else if (["general", "worker", "boss", "architect", "mega", "fast", "summarizer", "compaction", "explore", "reviewer"].includes(agent)) {
      for (const r of [...liveFree, ...offQuota, ...eco, ...pro]) set.add(r)
    }
    for (const r of suggestionPools[agent] ?? []) set.add(r.toLowerCase())
    agentFreeKeys[agent] = set
  }

  const builtinAgentDefaults = { ...BUILTIN_AGENT_DEFAULTS }
  if (raw.builtin_agent_defaults && typeof raw.builtin_agent_defaults === "object") {
    for (const [k, v] of Object.entries(raw.builtin_agent_defaults)) {
      if (typeof v === "string") builtinAgentDefaults[k] = v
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
    agentFreeKeys,
    suggestionPools,
    builtinAgentDefaults,
    stale: false,
  }
}
