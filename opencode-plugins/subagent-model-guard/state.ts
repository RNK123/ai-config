// Shared registry state, opencode.json custom-route config cache, and active
// spawn lifecycle helpers for subagent-model-guard.

import { readFileSync, statSync } from "node:fs"
import { MAX_TRACKED_SESSIONS, errorMessage, logInfo, logWarn, parseRoute, stringOrEmpty, type ParsedRoute } from "./errors.ts"

export const MANAGED_POLICY_PROVIDERS = new Set(["infron", "openrouter", "opencode", "opencode-go", "groq", "routeway", "apinex", "tokenlab", "cheapllm"])
const SHARED_STATE_KEY = Symbol.for("opencode.subagent-model-guard.state.v1")
const SHARED_PRIMARY_CACHE_KEY = Symbol.for("opencode.primary-session-cache.v1")
const MAX_ACTIVE_ENTRIES = 500
const RECENT_ENDED_TTL_MS = 30_000
const CLEANUP_THROTTLE_MS = 5_000

function isLocalBaseUrl(rawUrl: any): boolean {
  const url = String(rawUrl ?? "").trim()
  if (!url) return false
  try {
    const host = new URL(url).hostname.toLowerCase()
    return host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]" || host === "0.0.0.0"
  } catch {
    return false
  }
}

function isPlaceholderSecret(rawKey: any): boolean {
  const key = String(rawKey ?? "").trim()
  return Boolean(key && (/^__YOUR_[A-Z0-9_]+__$/i.test(key) || /^<YOUR_[^>]+>$/i.test(key) || /^(?:changeme|replace[_-]?me|placeholder|todo|none|null)$/i.test(key)))
}

export function getSharedPrimaryCache(): Map<string, { primary: boolean; parentID: string }> {
  const g = globalThis as any
  if (!(g[SHARED_PRIMARY_CACHE_KEY] instanceof Map)) g[SHARED_PRIMARY_CACHE_KEY] = new Map()
  return g[SHARED_PRIMARY_CACHE_KEY]
}

export function createConfigLoader(configPath: string, allowCustomConfiguredRoutes: boolean) {
  let cache:
    | { mtimeMs: number; size: number; agents: Record<string, any>; customProviderRoutes: Set<string>; customAgentDefaults: Map<string, string> }
    | undefined

  function load() {
    try {
      const st = statSync(configPath)
      if (cache && cache.mtimeMs === st.mtimeMs && cache.size === st.size) return cache
      const parsed = JSON.parse(readFileSync(configPath, "utf8"))
      const agents = parsed?.agents && typeof parsed.agents === "object" ? parsed.agents : {}
      const customProviderRoutes = new Set<string>()
      const customAgentDefaults = new Map<string, string>()
      const blockedCustomProviders = new Set<string>()
      const deprecatedCustomRoutes = new Set<string>()
      for (const [pname, pcfg] of Object.entries<any>(parsed?.provider ?? {})) {
        const provider = pname.toLowerCase()
        if (MANAGED_POLICY_PROVIDERS.has(provider)) continue
        const opts = pcfg?.options && typeof pcfg.options === "object" ? pcfg.options : {}
        const baseURL = stringOrEmpty(opts.baseURL ?? opts.baseUrl ?? opts.apiBase)
        const apiKey = stringOrEmpty(opts.apiKey ?? opts.key ?? opts.token)
        if (!isLocalBaseUrl(baseURL) && isPlaceholderSecret(apiKey)) {
          blockedCustomProviders.add(provider)
          continue
        }
        const isLocalProv = isLocalBaseUrl(baseURL) || provider === "ollama" || provider === "lmstudio"
        for (const [mid, mdata] of Object.entries<any>(pcfg?.models ?? {})) {
          const key = `${provider}/${mid}`.toLowerCase()
          if (mdata && typeof mdata === "object" && String(mdata.status ?? "").toLowerCase() === "deprecated") {
            deprecatedCustomRoutes.add(key)
            continue
          }
          if (!isLocalProv && mdata?.cost && typeof mdata.cost === "object") {
            const cin = Number(mdata.cost.input ?? 0)
            const cout = Number(mdata.cost.output ?? 0)
            const explicitlyFree = mdata.free === true || pcfg?.free === true
            if (!explicitlyFree && ((Number.isFinite(cin) && cin > 0) || (Number.isFinite(cout) && cout > 0))) continue
          }
          customProviderRoutes.add(key)
        }
      }
      for (const [role, cfg] of Object.entries<any>(agents)) {
        const route = cfg && typeof cfg === "object" ? parseRoute(cfg.model) : undefined
        if (!route || MANAGED_POLICY_PROVIDERS.has(route.provider)) continue
        if (blockedCustomProviders.has(route.provider) || deprecatedCustomRoutes.has(route.key)) continue
        customAgentDefaults.set(role, route.key)
      }
      return (cache = { mtimeMs: st.mtimeMs, size: st.size, agents, customProviderRoutes, customAgentDefaults })
    } catch (error) {
      logWarn("cannot read opencode.json agent defaults (fail-open to fallbacks)", errorMessage(error))
      return (cache = { mtimeMs: -1, size: -1, agents: {}, customProviderRoutes: new Set(), customAgentDefaults: new Map() })
    }
  }

  const isExplicitCustomAgentDefault = (agent: string, route: ParsedRoute) =>
    allowCustomConfiguredRoutes && Boolean(agent && route) && !MANAGED_POLICY_PROVIDERS.has(route.provider) && load().customAgentDefaults.get(agent) === route.key
  const isUserConfiguredCustomRoute = (agent: string, route: ParsedRoute) =>
    allowCustomConfiguredRoutes &&
    Boolean(route) &&
    !MANAGED_POLICY_PROVIDERS.has(route.provider) &&
    (load().customProviderRoutes.has(route.key) || isExplicitCustomAgentDefault(agent, route))

  return { load, isExplicitCustomAgentDefault, isUserConfiguredCustomRoute }
}

export type SharedRegistryState = {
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

const createRegistryState = (): SharedRegistryState => ({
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
})

export function getRegistryState(shared: boolean): SharedRegistryState {
  if (!shared) return createRegistryState()
  const g = globalThis as Record<PropertyKey, any>
  let state = g[SHARED_STATE_KEY]
  if (!state || typeof state !== "object" || !Array.isArray(state.active)) state = g[SHARED_STATE_KEY] = createRegistryState()
  const defaults = createRegistryState()
  for (const k of ["childToActive", "callToActive", "activeByParent", "recentlyEndedChildren", "followUpCounts", "callToFollowUp", "modelCooldowns", "providerCooldowns"] as const) {
    if (!(state[k] instanceof Map)) state[k] = defaults[k]
  }
  if (!state.spawnHistory || typeof state.spawnHistory !== "object") state.spawnHistory = {}
  if (typeof state.zenCooldownUntil !== "number" || !Number.isFinite(state.zenCooldownUntil)) state.zenCooldownUntil = 0
  if (typeof state.zenCooldownReason !== "string") state.zenCooldownReason = ""
  return state
}

export function createActiveRegistry(opts: {
  reg: SharedRegistryState
  sessions: Map<string, any>
  recentResets: Map<string, number>
  windowMs: number
  activeTtlMs: number
  openRouterWindowMs: number
}) {
  const { reg, sessions, recentResets, windowMs, activeTtlMs, openRouterWindowMs } = opts
  const { active, childToActive, callToActive, spawnHistory, activeByParent, recentlyEndedChildren } = reg
  let lastCleanupAt = 0

  const cleanup = (now: number) => {
    lastCleanupAt = now
    for (const [sid, entry] of sessions) if (now - entry.lastSeenAt > windowMs) sessions.delete(sid)
    while (sessions.size > MAX_TRACKED_SESSIONS) {
      const oldest = sessions.keys().next().value as string | undefined
      if (oldest === undefined) break
      sessions.delete(oldest)
    }
    for (const [k, at] of recentResets) if (now - at > windowMs) recentResets.delete(k)
  }

  const bucketFor = (sessionKey: string, event: any, now: number) => {
    if (sessions.size > MAX_TRACKED_SESSIONS || now - lastCleanupAt >= CLEANUP_THROTTLE_MS) cleanup(now)
    const messageID = stringOrEmpty(event?.messageID ?? event?.messageId)
    let entry = sessions.get(sessionKey)
    const tourKey = messageID ? `msg:${messageID}` : ""
    if (messageID ? !entry || entry.tourKey !== tourKey : !entry || now - entry.firstSeenAt > windowMs || entry.tourKey.startsWith("msg:")) {
      entry = { tourKey: tourKey || `win:${now}`, routes: new Map<string, string>(), providers: new Set<string>(), firstSeenAt: now, lastSeenAt: now, messageID }
      sessions.set(sessionKey, entry)
    }
    entry.lastSeenAt = now
    return entry
  }

  const removeActive = (id: string, reason: string) => {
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

  const pruneActive = (now: number, reason = "ttl") => {
    for (const entry of [...active]) if (now >= entry.expiresAt) removeActive(entry.id, `${reason}-expired`)
    while (active.length > MAX_ACTIVE_ENTRIES) removeActive(active[0].id, "max-entries")
    for (const [child, endedAt] of recentlyEndedChildren) if (now - endedAt > RECENT_ENDED_TTL_MS) recentlyEndedChildren.delete(child)
  }

  const pruneHistory = (now: number, provider: string) => {
    const hist = spawnHistory[provider]
    if (!hist) return []
    const kept = hist.filter((ts) => now - ts < openRouterWindowMs)
    if (kept.length > 0) spawnHistory[provider] = kept
    else delete spawnHistory[provider]
    return kept
  }

  const activeForProvider = (provider: string) => active.filter((e) => e.provider === provider)
  const providersWithActive = (now: number) => {
    pruneActive(now)
    return new Set<string>(active.map((e) => e.provider))
  }

  const registerActive = (parentSession: string, agent: string, route: ParsedRoute, tourKey: string, now: number, callID = "") => {
    const id = `act_${++reg.activeSeq}`
    const entry = { id, parentSession, agent, route: route.display, routeKey: route.key, provider: route.provider, tourKey, callID, startedAt: now, expiresAt: now + activeTtlMs }
    active.push(entry)
    const list = activeByParent.get(parentSession)
    if (list) list.push(id)
    else activeByParent.set(parentSession, [id])
    const hist = pruneHistory(now, route.provider)
    hist.push(now)
    spawnHistory[route.provider] = hist
    if (callID) callToActive.set(callID, { activeId: id, sessionKey: parentSession, tourKey, routeKey: route.key, provider: route.provider, startedAt: now })
    return entry
  }

  const bindChildToActive = (entry: any, childSessionID: string, source: string) => {
    if (!entry || !childSessionID) return false
    entry.childSession = childSessionID
    childToActive.set(childSessionID, entry.id)
    if (recentlyEndedChildren.has(childSessionID)) {
      recentlyEndedChildren.delete(childSessionID)
      removeActive(entry.id, `${source}-already-ended`)
    }
    return true
  }

  const rollbackEntry = (activeId: string, provider: string, startedAt: number, sessionKey: string, tourKey: string, routeKey: string) => {
    removeActive(activeId, "tool-error-rollback")
    const hist = spawnHistory[provider]
    const hIdx = hist ? hist.lastIndexOf(startedAt) : -1
    if (hist && hIdx >= 0) hist.splice(hIdx, 1)
    const bucket = sessions.get(sessionKey)
    if (bucket && bucket.tourKey === tourKey) {
      bucket.routes.delete(routeKey)
      bucket.providers = new Set<string>()
      for (const r of bucket.routes.values()) {
        const parsed = parseRoute(r)
        if (parsed) bucket.providers.add(parsed.provider)
      }
    }
  }

  const refreshFollowUp = (parentSession: string, route: ParsedRoute | undefined, sessionID: string, now: number) => {
    const mine = active.filter((e) => e.parentSession === parentSession)
    const target = (route?.key ? mine.find((e) => e.routeKey === route.key) : undefined) ?? mine[mine.length - 1]
    if (!target) return false
    target.expiresAt = now + activeTtlMs
    if (!target.childSession) {
      target.childSession = sessionID
      childToActive.set(sessionID, target.id)
    }
    return true
  }

  const releaseByChildSession = (childSessionID: string, reason: string) => {
    const direct = childToActive.get(childSessionID)
    if (direct) {
      removeActive(direct, reason)
      return true
    }
    recentlyEndedChildren.set(childSessionID, Date.now())
    return false
  }

  const activeEntryForChild = (childSessionID: string) => {
    const actId = childToActive.get(childSessionID)
    return actId ? active.find((e) => e.id === actId) : undefined
  }

  return {
    cleanup,
    bucketFor,
    pruneActive,
    pruneHistory,
    activeForProvider,
    providersWithActive,
    registerActive,
    bindChildToActive,
    rollbackEntry,
    refreshFollowUp,
    releaseByChildSession,
    activeEntryForChild,
  }
}
