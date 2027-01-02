// Tool, prompt, idle, retry, and session lifecycle hook handlers
// for subagent-model-guard.

import { DIVERSITY_AGENTS, adaptiveRankScore, type LatencyTracker } from "./adaptive-routes.ts"
import type { DynamicRouteOverlay } from "./dynamic-routes.ts"
import {
  callIDOf,
  classifyRetryError,
  classifyRoute,
  errorMessage,
  extractChildSessionIDFromResult,
  inputOf,
  isModelProvided,
  logInfo,
  logWarn,
  modelRefFromRoute,
  overloadCooldownMs,
  parseRoute,
  resolveHardCooldownMs,
  sessionIDOf,
  setBounded,
  stringOrEmpty,
  toolName,
  unwrapData,
  type ParsedRoute,
} from "./errors.ts"
import { altText, rewriteSpawnModel } from "./policy.ts"
import type { QuotaPacing } from "./quota.ts"
import type { SharedRegistryState } from "./state.ts"

const GUARDED_TOOLS = new Set(["subagent", "task"])
const OVERLOAD_RETRY_DELAY_MS = 250
export const TERMINAL_SESSION_EVENTS = ["session.idle", "session.execution.failed", "session.execution.interrupted", "session.archived", "session.deleted"] as const
const TERMINAL_EVENT_SET = new Set<string>(TERMINAL_SESSION_EVENTS)

export interface HookDeps {
  ctx: any
  windowMs: number
  maxFollowUpsPerChild: number
  reg: SharedRegistryState
  sessions: Map<string, any>
  recentResets: Map<string, number>
  primaryCache: Map<string, boolean>
  parentSessionOf: Map<string, string>
  recentFailedSessions: Map<string, number>
  latencyTracker: LatencyTracker
  currentOverlay: () => DynamicRouteOverlay
  currentPacing: () => QuotaPacing
  capFor: (provider: string) => number
  isPrimarySession: (sessionID: string) => Promise<boolean>
  primarySessionModelKey: (sessionID: string) => Promise<string | undefined>
  sessionModelRoute: (sessionID: string) => Promise<ParsedRoute | undefined>
  resolveEffectiveRoute: (agent: string, sessionID: string, providedRaw: any) => Promise<{ route: ParsedRoute; source: string }>
  sweepRecentFailed: (now: number) => void
  registry: {
    cleanup: (now: number) => void
    bucketFor: (sessionKey: string, event: any, now: number) => any
    pruneActive: (now: number, reason?: string) => void
    activeForProvider: (provider: string) => any[]
    bindChildToActive: (entry: any, childSessionID: string, source: string) => boolean
    rollbackEntry: (activeId: string, provider: string, startedAt: number, sessionKey: string, tourKey: string, routeKey: string) => void
    refreshFollowUp: (parentSession: string, route: ParsedRoute | undefined, sessionID: string, now: number) => boolean
    releaseByChildSession: (childSessionID: string, reason: string) => boolean
    activeEntryForChild: (childSessionID: string) => any
  }
  cooldowns: {
    activeZenCooldown: (now: number) => { until: number; reason: string } | null
    activeProviderCooldown: (provider: string, now: number) => { until: number; reason: string } | null
    activeModelCooldown: (routeKey: string, now: number) => { until: number; reason: string; streak: number } | null
    recordProviderCooldown: (provider: string, cooldownMs: number, reason: string, now?: number) => void
    recordZenCooldown: (retryAfterMs: number, reason: string, now?: number) => void
    recordModelCooldown: (routeKey: string, cooldownMs: number, reason: string, now?: number, escalate?: boolean) => void
    recordModelOverloadCooldown: (routeKey: string, retryAfterMs: number, now?: number) => void
    coolMeteredGoModels: (cooldownMs: number, reason: string, now?: number) => void
    clearRouteCooldownOnSuccess: (routeKey: string, provider: string, now?: number) => void
  }
  policy: {
    adaptiveContext: (agent: string, overlay: DynamicRouteOverlay, pacing: QuotaPacing, now: number, primaryModelKey?: string) => any
    freeAlternatives: (agent: string, opts?: any) => string[]
    pickZenFallback: (agent: string, bucket: any, now: number) => ParsedRoute | undefined
    routeHealthyNow: (route: ParsedRoute, now: number) => boolean
    pickHealthyAlternative: (agent: string, excludeKeys: Set<string>, now: number, opts?: any) => ParsedRoute | undefined
    checkRoutePolicy: (agent: string, route: ParsedRoute, primaryModelKey?: string) => any
    checkProviderCapacity: (agent: string, route: ParsedRoute, bucket: any, now: number, primaryModelKey?: string) => any
    reserveProviderSlot: (agent: string, route: ParsedRoute, sessionKey: string, bucket: any, now: number, callID: string, primaryModelKey?: string) => void
  }
}

export function createHooks(deps: HookDeps) {
  const { ctx, windowMs, maxFollowUpsPerChild, reg, sessions, recentResets, primaryCache, parentSessionOf, recentFailedSessions, latencyTracker, currentOverlay, currentPacing, capFor, isPrimarySession, primarySessionModelKey, sessionModelRoute, resolveEffectiveRoute, sweepRecentFailed, registry, cooldowns, policy } = deps
  const { active, childToActive, callToActive, activeByParent, recentlyEndedChildren, followUpCounts, callToFollowUp } = reg

  async function beforeTool(event: any) {
    if (!GUARDED_TOOLS.has(toolName(event))) return
    const input = inputOf(event)
    const sessionID = sessionIDOf(event)
    const sessionKey = sessionID || "__unknown__"
    const rawAgent = stringOrEmpty(input.agent ?? input.agentID) || stringOrEmpty(event?.agent)
    const agent = rawAgent ? rawAgent.toLowerCase() : "(unknown agent)"

    if (!(await isPrimarySession(sessionID))) {
      logInfo("blocked", `session=${sessionKey}`, `agent=${agent}`, "nested-spawn-denied", `parent=${parentSessionOf.get(sessionID) ?? "?"}`)
      throw new Error(
        `[subagent-model-guard] Spawn imbriqué refusé : la session ${sessionKey} est une session subagent (parentID=${parentSessionOf.get(sessionID) ?? "?"}) ; seuls les agents primaires orchestrateurs peuvent appeler \`subagent\`. Ne délègue jamais depuis un subagent : rends ton résultat à l'agent primaire.`,
      )
    }

    const followUpSessionID = stringOrEmpty(input.sessionID ?? input.sessionId)
    if (followUpSessionID) {
      const now = Date.now()
      registry.pruneActive(now)
      const primaryModelKey = await primarySessionModelKey(sessionID)
      let followRoute = parseRoute(input.model)
      const invalidFollowModel = isModelProvided(input.model) && !followRoute
      const actEntry = registry.activeEntryForChild(followUpSessionID)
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
        logInfo("auto-reroute", "follow-up-reroute", `session=${sessionKey}`, `agent=${agent}`, `childSession=${followUpSessionID}`, `from=${from}`, `to=${replacement.display}`, `reason=${reason}`)
      }
      if (invalidFollowModel) {
        const replacement = policy.pickHealthyAlternative(agent, new Set(), now, { primaryModelKey })
        if (!replacement) throw new Error(`[subagent-model-guard] Modèle invalide "${String(input.model)}" sur follow-up : utilise le format exact "provider/model".`)
        await applyFollowRewrite(replacement, String(input.model), "invalid-follow-up-model")
      }
      if (followRoute && !policy.routeHealthyNow(followRoute, now)) {
        const replacement = policy.pickHealthyAlternative(agent, new Set([followRoute.key]), now, { primaryModelKey })
        if (replacement) await applyFollowRewrite(replacement, followRoute.display, "cooldown-or-quota")
      }
      if (followRoute) {
        const res = policy.checkRoutePolicy(agent, followRoute, primaryModelKey)
        if (!res.ok) {
          const replacement = res.structural ? undefined : policy.pickHealthyAlternative(agent, new Set([followRoute.key]), now, { primaryModelKey })
          if (!replacement) {
            logInfo("blocked", `agent=${agent}`, `route=${followRoute.display}`, res.reason)
            throw new Error(res.message)
          }
          await applyFollowRewrite(replacement, followRoute.display, res.reason)
        }
      }
      if (followRoute && DIVERSITY_AGENTS.has(agent) && primaryModelKey && followRoute.key === primaryModelKey) {
        const ctxRank = policy.adaptiveContext(agent, currentOverlay(), currentPacing(), now, primaryModelKey)
        const distinct = policy.pickHealthyAlternative(agent, new Set([followRoute.key, primaryModelKey]), now, { primaryModelKey })
        if (distinct && adaptiveRankScore(distinct.display, ctxRank) < adaptiveRankScore(followRoute.display, ctxRank)) {
          await applyFollowRewrite(distinct, followRoute.display, "primary-model-diversity")
        }
      }
      const usedFollowUps = followUpCounts.get(followUpSessionID) ?? 0
      if (usedFollowUps >= maxFollowUpsPerChild) {
        logInfo("blocked", `session=${sessionKey}`, `agent=${agent}`, "follow-up-cap", `childSession=${followUpSessionID}`, `${usedFollowUps}/${maxFollowUpsPerChild}`)
        throw new Error(
          `[subagent-model-guard] Limite de reprises atteinte pour le sous-agent ${followUpSessionID} (${usedFollowUps}/${maxFollowUpsPerChild}) : empiler des follow-ups via \`sessionID\` contourne le plafond d'étapes (AGENTS.md §1) et provoque des compactions internes. Résume ce qu'il a trouvé et lance un NOUVEAU sous-agent frais et borné (sans \`sessionID\`), ou escalade une fois à \`architect\`.`,
        )
      }
      setBounded(followUpCounts, followUpSessionID, usedFollowUps + 1)
      const followCallID = callIDOf(event)
      if (followCallID) setBounded(callToFollowUp, followCallID, followUpSessionID)
      const refreshed = registry.refreshFollowUp(sessionKey, followRoute, followUpSessionID, now)
      logInfo("allow", `session=${sessionKey}`, `agent=${agent}`, "follow-up", `childSession=${followUpSessionID}`, `count=${usedFollowUps + 1}/${maxFollowUpsPerChild}`, refreshed ? "ttl-refreshed" : "no-active-match")
      return
    }

    let modelProvided = isModelProvided(input.model)
    let { route, source } = await resolveEffectiveRoute(agent, sessionID, modelProvided ? input.model : undefined)
    const now = Date.now()
    registry.pruneActive(now)
    const bucket = registry.bucketFor(sessionKey, event, now)
    const primaryModelKey = await primarySessionModelKey(sessionID)

    const rewriteSpawn = (replacement: ParsedRoute, reason: string) => {
      rewriteSpawnModel(event, input, replacement)
      logInfo("auto-reroute", `session=${sessionKey}`, `agent=${agent}`, `from=${route.display}`, `to=${replacement.display}`, `reason=${reason}`)
      route = replacement
      source = `silent-reroute:${reason}`
      modelProvided = true
    }
    const pickSpawnReplacement = (excludeProviders?: Set<string>) =>
      policy.pickHealthyAlternative(agent, new Set([route.key, ...bucket.routes.keys()]), now, { excludeProviders, bucket, primaryModelKey, requireSpawnCapacity: true })

    const zenCd = route.provider === "opencode" ? cooldowns.activeZenCooldown(now) : null
    if (zenCd) {
      const overlay = currentOverlay()
      const allowedKeys = overlay.agentFreeKeys[agent]
      if (classifyRoute(route, overlay).kind === "free-known" && (!allowedKeys || allowedKeys.has(route.key))) {
        const replacement = policy.pickZenFallback(agent, bucket, now) ?? pickSpawnReplacement(new Set(["opencode"]))
        if (replacement) rewriteSpawn(replacement, `zen-cooldown(${zenCd.reason})`)
        else {
          const minsLeft = Math.max(1, Math.ceil((zenCd.until - now) / 60_000))
          logInfo("blocked", `session=${sessionKey}`, `agent=${agent}`, `route=${route.display}`, `zen-cooldown(${zenCd.reason})`)
          throw new Error(
            `[subagent-model-guard] Zen gratuit ("${route.display}") en cooldown (~${minsLeft} min, ${zenCd.reason}) et aucune alternative gratuite hors-Zen n'est libre pour ${agent} actuellement. Attends la fin d'un worker ou choisis explicitement un modèle hors-Zen (ex. "opencode-go/beam-contributor" ou "opencode-go/iceman-contributor-free").`,
          )
        }
      }
    }

    for (let attempt = 0; attempt < 8; attempt++) {
      const modelCd = cooldowns.activeModelCooldown(route.key, now)
      const providerCd = cooldowns.activeProviderCooldown(route.provider, now)
      const tokenWindow = currentPacing().tokenWindows?.[route.provider]
      if (modelCd || providerCd || tokenWindow?.hardBlock) {
        const replacement = pickSpawnReplacement()
        const reason = tokenWindow?.hardBlock
          ? `token-window(${tokenWindow.reason || "hardBlock"})`
          : providerCd
            ? `provider-cooldown(${providerCd.reason})`
            : `model-cooldown(${modelCd?.reason || "cooldown"})`
        if (replacement) {
          rewriteSpawn(replacement, reason)
          continue
        }
        const minsLeft = Math.max(1, Math.ceil(((providerCd?.until ?? modelCd?.until ?? now + 60_000) - now) / 60_000))
        logInfo("blocked", `session=${sessionKey}`, `agent=${agent}`, `route=${route.display}`, reason)
        throw new Error(
          `[subagent-model-guard] Route "${route.display}" indisponible (~${minsLeft} min, ${reason}) et aucune alternative saine autorisée n'est libre pour ${agent} actuellement. Attends la fin du cooldown ou choisis explicitement un autre modèle autorisé (ex. "opencode-go/beam-contributor").`,
        )
      }
      const res = policy.checkRoutePolicy(agent, route, primaryModelKey)
      if (!res.ok) {
        const replacement = res.structural ? undefined : pickSpawnReplacement()
        if (replacement) {
          rewriteSpawn(replacement, res.reason)
          continue
        }
        logInfo("blocked", `agent=${agent}`, `route=${route.display}`, res.reason)
        throw new Error(res.message)
      }
      if (DIVERSITY_AGENTS.has(agent) && primaryModelKey && route.key === primaryModelKey && !(res.className === "user-configured-custom" && modelProvided)) {
        const ctxRank = policy.adaptiveContext(agent, currentOverlay(), currentPacing(), now, primaryModelKey)
        const distinct = policy.pickHealthyAlternative(agent, new Set([route.key, primaryModelKey, ...bucket.routes.keys()]), now, { bucket, primaryModelKey, requireSpawnCapacity: true })
        if (distinct && adaptiveRankScore(distinct.display, ctxRank) < adaptiveRankScore(route.display, ctxRank)) {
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
        const taken = [...bucket.routes.values()].join(", ")
        let alternatives = policy.freeAlternatives(agent, { excludeKeys: new Set(bucket.routes.keys()), excludeProviders: new Set([...bucket.providers]), primaryModelKey })
        if (!alternatives.length) alternatives = policy.freeAlternatives(agent, { excludeKeys: new Set(bucket.routes.keys()), primaryModelKey })
        logInfo("blocked", `session=${sessionKey}`, `agent=${agent}`, `route=${route.display}`, `tour=${bucket.tourKey}`, modelProvided ? "explicit-model-duplicate" : "missing-model-duplicate-default")
        throw new Error(
          !modelProvided
            ? `[subagent-model-guard] Tu lances un second subagent dans le même tour sur la route "${route.display}" (défaut de l'agent ${agent} : ${source}), déjà utilisée dans ce tour. Le champ \`model\` est maintenant OBLIGATOIRE : repasse ce spawn avec un \`model\` explicite différent, au format exact "provider/model" (variante optionnelle : "provider/model#variant"), par exemple ${altText(alternatives)}. Routes déjà prises dans ce tour : ${taken}.`
            : `[subagent-model-guard] Route "${route.display}" déjà utilisée dans ce tour par un autre subagent : deux spawns ne peuvent pas partager le même provider/model dans un même tour. Routes déjà prises dans ce tour : ${taken}. Choisis une route différente au format exact "provider/model", par exemple ${altText(alternatives)}.`,
        )
      }
      const capacity = policy.checkProviderCapacity(agent, route, bucket, now, primaryModelKey)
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

    const finalPolicy = policy.checkRoutePolicy(agent, route, primaryModelKey)
    if (!finalPolicy.ok) {
      logInfo("blocked", `agent=${agent}`, `route=${route.display}`, finalPolicy.reason)
      throw new Error(finalPolicy.message)
    }
    policy.reserveProviderSlot(agent, route, sessionKey, bucket, now, callIDOf(event), primaryModelKey)
    logInfo("allow", `session=${sessionKey}`, `agent=${agent}`, `route=${route.display}`, `tour=${bucket.tourKey}`, `source=${source}`, modelProvided ? "explicit-model" : "implicit-default", `class=${finalPolicy.className}`, `active=${registry.activeForProvider(route.provider).length}/${capFor(route.provider)}`)
  }

  function afterTool(event: any) {
    try {
      if (!GUARDED_TOOLS.has(toolName(event))) return
      const callID = callIDOf(event)
      const input = inputOf(event)
      const followUpSessionID = stringOrEmpty(input.sessionID ?? input.sessionId)
      if (followUpSessionID) {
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
          const meta = callToActive.get(callID)
          if (meta) {
            callToActive.delete(callID)
            registry.rollbackEntry(meta.activeId, meta.provider, meta.startedAt, meta.sessionKey, meta.tourKey, meta.routeKey)
          }
        } else {
          const parentSession = sessionIDOf(event)
          const modelArg = typeof event?.args?.model === "string" ? event.args.model : typeof event?.input?.model === "string" ? event.input.model : ""
          const routeHint = modelArg ? parseRoute(modelArg)?.key ?? "" : ""
          const entry = [...active].reverse().find((e) => e.parentSession === parentSession && !e.childSession && (!routeHint || e.routeKey === routeHint))
          if (entry) registry.rollbackEntry(entry.id, entry.provider, entry.startedAt, entry.parentSession, entry.tourKey, entry.routeKey)
        }
        return
      }
      const childSessionID = extractChildSessionIDFromResult(event?.result)
      const meta = callID ? callToActive.get(callID) : undefined
      if (callID) callToActive.delete(callID)
      if (!childSessionID) return
      const entry =
        (meta ? active.find((e) => e.id === meta.activeId) : undefined) ??
        (!childToActive.has(childSessionID) ? active.filter((e) => e.parentSession === sessionIDOf(event) && !e.childSession).at(-1) : undefined)
      if (entry) {
        registry.bindChildToActive(entry, childSessionID, "execute.after")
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
      registry.cleanup(Date.now())
    } catch (error) {
      logWarn("prompt hook error (ignored)", errorMessage(error))
    }
  }

  function onIdle(event: any) {
    try {
      const sessionID = sessionIDOf(event)
      if (!sessionID) return
      const background = Array.isArray(event?.background) ? event.background : []
      for (const job of background) {
        const jobAgent = typeof job?.agent === "string" ? job.agent.trim().toLowerCase() : ""
        if (job?.kind === "subagent" && typeof job.childSessionID === "string" && job.childSessionID && !childToActive.has(job.childSessionID)) {
          const unbound = active.find((e) => e.parentSession === sessionID && !e.childSession && (!jobAgent || e.agent === jobAgent))
          if (unbound) registry.bindChildToActive(unbound, job.childSessionID, "idle-bg")
        }
      }
      if (background.length > 0) return
      if (childToActive.has(sessionID)) {
        registry.releaseByChildSession(sessionID, "child-idle")
        return
      }
      if (primaryCache.get(sessionID) !== true && !activeByParent.has(sessionID) && active.some((e) => !e.childSession)) {
        recentlyEndedChildren.set(sessionID, Date.now())
      }
      registry.pruneActive(Date.now(), "idle")
    } catch (error) {
      logWarn("idle hook error (ignored)", errorMessage(error))
    }
  }

  async function onRetry(event: any) {
    try {
      if (!event || typeof event !== "object") return
      const route = parseRoute(event.model)
      if (!route) return
      const now = Date.now()
      const classified = classifyRetryError(event.error, route)
      const alreadyCooling = Boolean(cooldowns.activeModelCooldown(route.key, now) || cooldowns.activeProviderCooldown(route.provider, now))
      if (!classified && !alreadyCooling) return
      if (classified) {
        if (classified.kind === "transient") {
          const prev = reg.modelCooldowns.get(route.key)
          const streak = prev && prev.until > now ? prev.streak + 1 : 1
          cooldowns.recordModelCooldown(route.key, overloadCooldownMs(streak, classified.retryAfterMs), classified.reason, now, true)
          const stored = reg.modelCooldowns.get(route.key)
          if (stored) stored.streak = streak
        } else {
          const cooldownMs = resolveHardCooldownMs(classified, route, event.error, currentPacing(), now)
          if (!(classified.coolMeteredGo && currentOverlay().goOffQuotaKeys.has(route.key))) {
            cooldowns.recordModelCooldown(route.key, cooldownMs, classified.reason, now, false)
          }
          if (classified.providerWide) cooldowns.recordProviderCooldown(route.provider, cooldownMs, classified.reason, now)
          if (classified.coolMeteredGo) cooldowns.coolMeteredGoModels(cooldownMs, classified.reason, now)
        }
      }
      const attempt = typeof event.attempt === "number" && Number.isFinite(event.attempt) ? event.attempt : 1
      if (classified?.kind !== "hard" && !alreadyCooling && attempt < 2) return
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
      const preferNonZen = route.provider === "opencode" && classified?.kind === "hard"
      const replacement =
        (preferNonZen ? policy.pickHealthyAlternative(agent, new Set([route.key]), now, { excludeProviders: new Set(["opencode"]) }) : undefined) ??
        policy.pickHealthyAlternative(agent, new Set([route.key]), now)
      if (!replacement) {
        event.decision = { retry: false }
        logWarn("retry-fallback-exhausted", `session=${sessionID}`, `route=${route.display}`, `attempt=${attempt}`)
        return
      }
      if (typeof ctx?.session?.switchModel === "function" && sessionID) {
        await ctx.session.switchModel({ sessionID, model: modelRefFromRoute(replacement) })
      }
      event.decision = { retry: true, delay: OVERLOAD_RETRY_DELAY_MS }
      logInfo("retry-fallback", `session=${sessionID}`, `agent=${agent || "?"}`, `from=${route.display}`, `to=${replacement.display}`, `attempt=${attempt}`, `kind=${classified?.kind || "cooling"}`, `reason=${classified?.reason || "cooling"}`)
    } catch (error) {
      logWarn("retry hook error (ignored)", errorMessage(error))
    }
  }

  function onSessionEvent(event: any) {
    try {
      const type = stringOrEmpty(event?.type)
      const data = unwrapData(event?.data ?? event)
      const sessionID = stringOrEmpty(data?.sessionID ?? data?.sessionId ?? data?.session?.id ?? data?.id)
      if (!sessionID) return
      const now = Date.now()
      sweepRecentFailed(now)
      if (type === "session.idle" && Array.isArray(data?.background) && data.background.length > 0) return
      if (type === "session.execution.failed" || type === "session.execution.interrupted") recentFailedSessions.set(sessionID, now)
      const actEntry = registry.activeEntryForChild(sessionID)
      if (type === "session.execution.failed") {
        const failErr = data?.error ?? event?.error
        const failedRoute = parseRoute(actEntry?.route) ?? parseRoute(data?.model ?? event?.model)
        if (failedRoute) {
          const classified = classifyRetryError(failErr, failedRoute)
          if (classified?.kind === "transient") {
            cooldowns.recordModelOverloadCooldown(failedRoute.key, classified.retryAfterMs, now)
          } else if (classified?.kind === "hard") {
            const cooldownMs = resolveHardCooldownMs(classified, failedRoute, failErr, currentPacing(), now)
            cooldowns.recordModelCooldown(failedRoute.key, cooldownMs, classified.reason, now)
            if (classified.providerWide) {
              if (failedRoute.provider === "opencode") cooldowns.recordZenCooldown(cooldownMs, classified.reason, now)
              else cooldowns.recordProviderCooldown(failedRoute.provider, cooldownMs, classified.reason, now)
            }
            if (classified.coolMeteredGo) cooldowns.coolMeteredGoModels(cooldownMs, classified.reason, now)
          }
        }
      }
      if (TERMINAL_EVENT_SET.has(type)) {
        if (type === "session.idle" && !recentFailedSessions.has(sessionID)) {
          const succeededRoute = actEntry?.routeKey ? { key: actEntry.routeKey, provider: actEntry.provider } : parseRoute(data?.model ?? event?.model)
          if (succeededRoute?.key) cooldowns.clearRouteCooldownOnSuccess(succeededRoute.key, succeededRoute.provider, now)
        }
        if (actEntry?.routeKey && actEntry.startedAt) {
          const turnMs = now - Number(actEntry.startedAt)
          if (turnMs > 0) latencyTracker.record(actEntry.routeKey, turnMs)
        }
        registry.releaseByChildSession(sessionID, type)
      }
    } catch (error) {
      logWarn("event handler error (ignored)", errorMessage(error))
    }
  }

  return { beforeTool, afterTool, onPrompt, onIdle, onRetry, onSessionEvent }
}
