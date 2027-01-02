// Subagent model guard for OpenCode V2.
// Enforces delegation & routing rules for `subagent` (and V1 alias `task`):
//  1. Anti-nested spawn: sessions with a parentID cannot spawn subagents (fail-closed on lookup errors).
//  2. Route policy: blocks paid Infron & Groq, enforces P2/P1/agent-row/quota rules, silently reroutes when possible.
//  3. Turn duplicates & provider capacity: avoids duplicate models/providers in a turn, enforces caps & OpenRouter window.
//  4. Retry fallback: classifies hard vs transient limits, persists cooldowns across processes, switches models on retry.
//  5. Worker diversity: soft ranking penalty against cloning the primary session's model on worker/explore/fast/general.
//  6. Follow-ups (`input.sessionID`): validate/reroute model, refresh TTL, cap cumulative follow-ups per child.
//
// Hooks: execute.before, execute.after, prompt, retry, experimental.idle + session lifecycle event stream.
// Options: enabled, windowMs, activeTtlMs, maxPerProvider, maxOpenRouterPerMinute, openRouterWindowMs,
// maxFollowUpsPerChild, allowPaidP2, allowPaidP1ForAll, allowUnknownRoutes, allowCustomConfiguredRoutes,
// dynamicQuota, quotaStatePath, routerStatePath, opencodeCooldownsPath, dynamicRoutes, dynamicRoutesPath,
// configPath, latencyStatsPath, opencodeDbPath, latencyTracker, latencySamples, sharedState, sessionLookupTimeoutMs.

import { closeSync, mkdirSync, openSync, readFileSync, statSync, unlinkSync, writeFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { DEFAULT_LATENCY_STATS_PATH, DEFAULT_OPENCODE_DB_PATH, LatencyTracker } from "./adaptive-routes.ts"
import { createCooldownManager, emptyCooldownSnapshot, snapshotFromParsed, type SharedCooldownSnapshot } from "./cooldowns.ts"
import { readDynamicRoutes, STATIC_ROUTE_OVERLAY, type DynamicRouteOverlay } from "./dynamic-routes.ts"
import { errorMessage, logInfo, logWarn, nonNegativeInt, parseRoute, positiveInt, setBounded, stringOrEmpty, unwrapData, type ParsedRoute } from "./errors.ts"
import { TERMINAL_SESSION_EVENTS, createHooks } from "./hooks.ts"
import { createPolicyEngine, sanitizeOverlay } from "./policy.ts"
import { NORMAL_PACING, readQuotaPacing } from "./quota.ts"
import { PROVIDER_CAPS_DEFAULT } from "./routes.ts"
import { createActiveRegistry, createConfigLoader, getRegistryState, getSharedPrimaryCache } from "./state.ts"

const DEFAULT_CONFIG_PATH = `${process.env.HOME ?? ""}/.config/opencode/opencode.json`
const DEFAULT_ROUTER_STATE_PATH = `${process.env.HOME ?? ""}/.gemini/config/free-router/router-state.json`
const DEFAULT_OPENCODE_COOLDOWNS_PATH = `${process.env.HOME ?? ""}/.gemini/config/free-router/opencode-cooldowns.json`
const DEFAULT_WINDOW_MS = 180_000
const DEFAULT_ACTIVE_TTL_MS = 600_000
const DEFAULT_MAX_PER_PROVIDER = 2
const DEFAULT_OPENROUTER_PER_MINUTE = 20
const DEFAULT_OPENROUTER_WINDOW_MS = 60_000
const DEFAULT_MAX_FOLLOW_UPS_PER_CHILD = 1
const ROUTER_STATE_CACHE_TTL_MS = 10_000
const FALLBACK_ROUTE = "opencode-go/beam-contributor"
const OPENCODE_COOLDOWNS_LOCK_WAIT_MS = 25
const OPENCODE_COOLDOWNS_LOCK_STALE_MS = 10_000
const SESSION_LOOKUP_TIMEOUT_MS = 4_000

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
    return { ino: st.ino, mtimeMs: st.mtimeMs, raw: readFileSync(lockPath, "utf8").trim() }
  } catch {
    return null
  }
}

function unlinkIfSameInode(filePath: string, expectedIno: number): boolean {
  try {
    if (statSync(filePath).ino !== expectedIno) return false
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
        const pid = Number.parseInt(info.raw.split(":")[0] || "", 10)
        const ownerDead = Number.isInteger(pid) && pid > 0 && !isPidAlive(pid)
        if (ownerDead || Date.now() - info.mtimeMs > OPENCODE_COOLDOWNS_LOCK_STALE_MS) {
          // Serialize stale-lock reclaim via O_EXCL mutex and recheck inode + token before unlink.
          const reclaimPath = `${lockPath}.reclaim`
          let reclaimFd: number | null = null
          try {
            reclaimFd = openSync(reclaimPath, "wx", 0o600)
          } catch (rErr: any) {
            if (rErr?.code === "EEXIST") {
              try {
                const rst = statSync(reclaimPath)
                if (Date.now() - rst.mtimeMs > OPENCODE_COOLDOWNS_LOCK_STALE_MS) unlinkIfSameInode(reclaimPath, rst.ino)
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
                const pid2 = Number.parseInt(info2.raw.split(":")[0] || "", 10)
                const ownerDead2 = Number.isInteger(pid2) && pid2 > 0 && !isPidAlive(pid2)
                if (info2.ino === info.ino && info2.raw === info.raw && (ownerDead2 || Date.now() - info2.mtimeMs > OPENCODE_COOLDOWNS_LOCK_STALE_MS)) {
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
      if (readFileSync(lockPath, "utf8").trim() === token) unlinkSync(lockPath)
    } catch {
      /* already removed */
    }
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
  if (cache && now - cache.checkedAt < ROUTER_STATE_CACHE_TTL_MS) return { snapshot: cache, cache }
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const mtimeMs = statSync(filePath).mtimeMs
      if (cache && cache.mtimeMs === mtimeMs) {
        cache.checkedAt = now
        return { snapshot: cache, cache }
      }
      const snapshot = snapshotFromParsed(JSON.parse(readFileSync(filePath, "utf8")), now, mtimeMs)
      return { snapshot, cache: snapshot }
    } catch (err: any) {
      if (err?.code === "ENOENT") {
        const empty = emptyCooldownSnapshot(now)
        return { snapshot: empty, cache: empty }
      }
      if (cache) return { snapshot: cache, cache: { ...cache, checkedAt: now - ROUTER_STATE_CACHE_TTL_MS + 1_000 } }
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
      typeof options.routerStatePath === "string" ? options.routerStatePath || undefined : dynamicQuota ? DEFAULT_ROUTER_STATE_PATH : undefined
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
      typeof options.latencyStatsPath === "string" ? options.latencyStatsPath || undefined : dynamicQuota ? DEFAULT_LATENCY_STATS_PATH : undefined
    const opencodeDbPath =
      typeof options.opencodeDbPath === "string" ? options.opencodeDbPath || undefined : dynamicQuota ? DEFAULT_OPENCODE_DB_PATH : undefined
    const latencyTracker = options.latencyTracker instanceof LatencyTracker ? options.latencyTracker : new LatencyTracker()
    if (options.latencySamples && typeof options.latencySamples === "object") latencyTracker.ingestPersisted({ models: options.latencySamples })

    const currentPacing = () => (dynamicQuota ? readQuotaPacing(quotaStatePath) : NORMAL_PACING)
    const currentOverlay = (): DynamicRouteOverlay => sanitizeOverlay(dynamicRoutes ? readDynamicRoutes(dynamicRoutesPath) : STATIC_ROUTE_OVERLAY)
    const refreshLatencySources = (now = Date.now()) => {
      if (latencyStatsPath) latencyTracker.loadFile(latencyStatsPath, now)
      if (opencodeDbPath) latencyTracker.ingestOpenCodeDb(opencodeDbPath, now)
    }

    const providerCaps: Record<string, number> = { ...PROVIDER_CAPS_DEFAULT }
    if (typeof options.maxPerProvider === "number") {
      const cap = positiveInt(options.maxPerProvider, DEFAULT_MAX_PER_PROVIDER)
      for (const k of Object.keys(providerCaps)) providerCaps[k] = cap
      providerCaps["*"] = cap
    } else if (options.maxPerProvider && typeof options.maxPerProvider === "object") {
      for (const [k, v] of Object.entries(options.maxPerProvider)) providerCaps[k.toLowerCase()] = positiveInt(v, DEFAULT_MAX_PER_PROVIDER)
    }
    const defaultProviderCap = typeof providerCaps["*"] === "number" ? providerCaps["*"] : DEFAULT_MAX_PER_PROVIDER
    const capFor = (provider: string) => providerCaps[provider] ?? defaultProviderCap

    const recentResets = new Map<string, number>()
    const sessions = new Map<string, any>()
    const agentDefaultCache = new Map<string, ParsedRoute>()
    const primaryCache = new Map<string, boolean>()
    const primaryModelCache = new Map<string, string>()
    const parentSessionOf = new Map<string, string>()
    const recentFailedSessions = new Map<string, number>()
    const ownedSharedPrimaryKeys = new Set<string>()
    const useSharedState = options.sharedState !== false && Boolean(ctx?.location?.directory)
    const reg = getRegistryState(useSharedState)
    const config = createConfigLoader(configPath, allowCustomConfiguredRoutes)
    const registry = createActiveRegistry({ reg, sessions, recentResets, windowMs, activeTtlMs, openRouterWindowMs })
    const cooldowns = createCooldownManager({
      reg,
      routerStatePath,
      opencodeCooldownsPath,
      currentOverlay,
      withFileLock: withCooldownsFileLock,
      readJsonFile: readJsonCooldownFile,
    })
    cooldowns.hydratePersistedCooldowns()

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

    const sweepRecentFailed = (now: number) => {
      for (const [sid, ts] of recentFailedSessions) if (now - ts > 60_000) recentFailedSessions.delete(sid)
    }

    async function sessionModelRoute(sessionID: string): Promise<ParsedRoute | undefined> {
      if (!sessionID || typeof ctx?.session?.get !== "function") return undefined
      try {
        const s = unwrapData(await ctx.session.get({ sessionID }))
        if (!s || typeof s !== "object") return undefined
        const direct = parseRoute(s.model)
        if (direct) return direct
        const p = stringOrEmpty(s.providerID ?? s.providerId ?? s.model?.providerID)
        const m = stringOrEmpty(s.modelID ?? s.modelId ?? s.model?.id)
        return p && m ? parseRoute(`${p}/${m}`) : undefined
      } catch {
        return undefined
      }
    }

    async function primarySessionModelKey(sessionID: string): Promise<string | undefined> {
      if (!sessionID) return undefined
      const cached = primaryModelCache.get(sessionID)
      if (cached !== undefined) return cached || undefined
      const key = (await sessionModelRoute(sessionID))?.key ?? ""
      setBounded(primaryModelCache, sessionID, key)
      return key || undefined
    }

    async function resolveEffectiveRoute(agent: string, sessionID: string, providedRaw: any): Promise<{ route: ParsedRoute; source: string }> {
      const provided = parseRoute(providedRaw)
      if (provided) return { route: provided, source: "input.model" }
      const fromConfig = agent ? parseRoute(config.load().agents[agent]?.model) : undefined
      if (fromConfig) return { route: fromConfig, source: `agents[${agent}].model (opencode.json)` }
      if (agent && typeof ctx?.agent?.get === "function") {
        const cached = agentDefaultCache.get(agent)
        if (cached) return { route: cached, source: `agent default (${agent})` }
        try {
          const fromCtx = parseRoute(unwrapData(await ctx.agent.get({ agentID: agent }))?.model)
          if (fromCtx) {
            setBounded(agentDefaultCache, agent, fromCtx)
            return { route: fromCtx, source: `agent default (${agent})` }
          }
        } catch {
          /* ignore */
        }
      }
      const builtin = currentOverlay().builtinAgentDefaults[agent] ? parseRoute(currentOverlay().builtinAgentDefaults[agent]) : undefined
      if (builtin) return { route: builtin, source: `built-in default (${agent})` }
      const fromSession = await sessionModelRoute(sessionID)
      if (fromSession) return { route: fromSession, source: "session model" }
      return { route: parseRoute(FALLBACK_ROUTE)!, source: "fallback" }
    }

    async function isPrimarySession(sessionID: string): Promise<boolean> {
      if (!sessionID) return true
      const cached = primaryCache.get(sessionID)
      if (cached !== undefined) return cached
      if (parentSessionOf.has(sessionID) || reg.childToActive.has(sessionID)) {
        setBounded(getSharedPrimaryCache(), sessionID, { primary: false, parentID: parentSessionOf.get(sessionID) ?? "" })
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
      const timeoutMs =
        typeof options.sessionLookupTimeoutMs === "number" && options.sessionLookupTimeoutMs > 0
          ? options.sessionLookupTimeoutMs
          : Number(process.env.SUBAGENT_GUARD_SESSION_TIMEOUT_MS) > 0
            ? Number(process.env.SUBAGENT_GUARD_SESSION_TIMEOUT_MS)
            : SESSION_LOOKUP_TIMEOUT_MS
      const fetchOnce = async () => {
        let timeoutId: ReturnType<typeof setTimeout> | undefined
        try {
          return await Promise.race([
            ctx.session.get({ sessionID }),
            new Promise<never>((_, reject) => {
              timeoutId = setTimeout(() => reject(new Error("session lookup timeout")), timeoutMs)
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
          res = await fetchOnce()
        } catch (firstErr) {
          if (/timeout/i.test(errorMessage(firstErr))) res = await fetchOnce()
          else throw firstErr
        }
        const session = unwrapData(res)
        if (!session || typeof session !== "object") {
          logWarn("session lookup returned no session (fail-closed)", `session=${sessionID}`)
          return false
        }
        const parentID = stringOrEmpty(session.parentID ?? session.parentId ?? session.parent?.id)
        if (parentID) setBounded(parentSessionOf, sessionID, parentID)
        const primary = !parentID
        if (primary) reg.recentlyEndedChildren.delete(sessionID)
        setBounded(primaryCache, sessionID, primary)
        setBounded(getSharedPrimaryCache(), sessionID, { primary, parentID })
        ownedSharedPrimaryKeys.add(sessionID)
        return primary
      } catch (error) {
        logWarn("session lookup failed (fail-closed)", `session=${sessionID}`, errorMessage(error))
        return false
      }
    }

    const policy = createPolicyEngine({
      allowPaidP2,
      allowPaidP1ForAll,
      allowUnknownRoutes,
      maxOpenRouterPerMinute,
      openRouterWindowMs,
      latencyTracker,
      currentOverlay,
      currentPacing,
      refreshLatencySources,
      activeZenCooldown: cooldowns.activeZenCooldown,
      activeProviderCooldown: cooldowns.activeProviderCooldown,
      activeModelCooldown: cooldowns.activeModelCooldown,
      isExplicitCustomAgentDefault: config.isExplicitCustomAgentDefault,
      isUserConfiguredCustomRoute: config.isUserConfiguredCustomRoute,
      capFor,
      activeForProvider: registry.activeForProvider,
      providersWithActive: registry.providersWithActive,
      pruneHistory: registry.pruneHistory,
      registerActive: registry.registerActive,
    })

    const hooks = createHooks({
      ctx,
      windowMs,
      maxFollowUpsPerChild,
      reg,
      sessions,
      recentResets,
      primaryCache,
      parentSessionOf,
      recentFailedSessions,
      latencyTracker,
      currentOverlay,
      currentPacing,
      capFor,
      isPrimarySession,
      primarySessionModelKey,
      sessionModelRoute,
      resolveEffectiveRoute,
      sweepRecentFailed,
      registry,
      cooldowns,
      policy,
    })

    const timer = setInterval(() => {
      const now = Date.now()
      registry.cleanup(now)
      registry.pruneActive(now, "timer")
      for (const provider of Object.keys(reg.spawnHistory)) registry.pruneHistory(now, provider)
      cooldowns.sweepExpired(now)
      sweepRecentFailed(now)
    }, Math.max(1000, Math.min(windowMs, activeTtlMs)))
    ;(timer as any)?.unref?.()

    const registrations: any[] = []
    return Promise.allSettled([
      ctx.tool.hook("execute.before", hooks.beforeTool),
      ctx.tool.hook("execute.after", hooks.afterTool),
      ctx.session.hook("prompt", hooks.onPrompt),
      ctx.session.hook("retry", hooks.onRetry),
      ctx.session.hook("experimental.idle", hooks.onIdle),
    ]).then(async (results) => {
      const errors: unknown[] = []
      for (const r of results) {
        if (r.status === "fulfilled") {
          if (r.value) registrations.push(r.value)
        } else errors.push(r.reason)
      }
      if (errors.length > 0) {
        clearInterval(timer)
        for (const r of registrations) try { if (typeof r?.dispose === "function") void r.dispose() } catch { /* ignore */ }
        throw errors[0]
      }
      if (typeof ctx?.event?.subscribe === "function") {
        try {
          const controller = new AbortController()
          const iterable = ctx.event.subscribe({ types: [...TERMINAL_SESSION_EVENTS], signal: controller.signal })
          registrations.push({ dispose: async () => controller.abort() })
          void (async () => {
            try {
              for await (const event of iterable) hooks.onSessionEvent(event)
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
        cooldowns.dispose()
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
          reg.active.length = 0
          reg.activeByParent.clear()
          reg.childToActive.clear()
          reg.callToActive.clear()
          reg.recentlyEndedChildren.clear()
          reg.followUpCounts.clear()
          reg.callToFollowUp.clear()
          reg.zenCooldownUntil = 0
          reg.zenCooldownReason = ""
          reg.modelCooldowns.clear()
          reg.providerCooldowns.clear()
        }
        for (const r of registrations) try { if (typeof r?.dispose === "function") void r.dispose() } catch { /* ignore */ }
      }
    })
  },
}
