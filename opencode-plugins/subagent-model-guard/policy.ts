// Route policy, healthy alternative ranking, overlay sanitization, and
// provider capacity enforcement for subagent-model-guard.

import { DIVERSITY_AGENTS, LAST_RESORT_GO, rankAdaptiveRoutes, type LatencyTracker } from "./adaptive-routes.ts"
import { getGoPeakMultiplier, type DynamicRouteOverlay } from "./dynamic-routes.ts"
import {
  classifyRoute,
  isForbiddenInfronRoute,
  isOpenRouterPaidRoute,
  logInfo,
  parseRoute,
  type ParsedRoute,
} from "./errors.ts"
import type { QuotaPacing } from "./quota.ts"
import { CAPPED_PROVIDERS } from "./routes.ts"

export type RoutePolicyResult =
  | { ok: true; className: string }
  | { ok: false; reason: string; message: string; structural?: boolean }

export type CapacityIssue = { reason: string; message: string; excludeProviders?: Set<string> }

const sanitizeCache = new WeakMap<any, DynamicRouteOverlay>()

function isForbiddenEntry(v: any): boolean {
  const parsed = parseRoute(v)
  return Boolean(parsed && isForbiddenInfronRoute(parsed.provider, parsed.key))
}

function stripSet(set: Iterable<any> | undefined): Set<string> {
  const out = new Set<string>()
  for (const v of set ?? []) if (!isForbiddenEntry(v)) out.add(v)
  return out
}

function stripArr(arr: readonly any[] | undefined): string[] {
  return (arr ?? []).filter((v) => !isForbiddenEntry(v))
}

export function sanitizeOverlay(rawOverlay: any): DynamicRouteOverlay {
  if (!rawOverlay || typeof rawOverlay !== "object") return rawOverlay
  const cached = sanitizeCache.get(rawOverlay)
  if (cached) return cached

  const agentFreeKeys: Record<string, Set<string>> = {}
  for (const [agent, set] of Object.entries<any>(rawOverlay.agentFreeKeys ?? {})) agentFreeKeys[agent] = stripSet(set)

  const suggestionPools: Record<string, string[]> = {}
  for (const [agent, arr] of Object.entries<any>(rawOverlay.suggestionPools ?? {})) suggestionPools[agent] = stripArr(arr)

  const builtinAgentDefaults: Record<string, string> = {}
  for (const [agent, route] of Object.entries<any>(rawOverlay.builtinAgentDefaults ?? {})) {
    const parsed = parseRoute(route)
    if (parsed && isForbiddenInfronRoute(parsed.provider, parsed.key)) continue
    if (isOpenRouterPaidRoute(parsed ? parsed.provider : String(route).split("/")[0], parsed ? parsed.key : route)) continue
    builtinAgentDefaults[agent] = route
  }

  const result: DynamicRouteOverlay = {
    ...rawOverlay,
    paidP2Keys: stripSet(rawOverlay.paidP2Keys),
    paidP1Keys: stripSet(rawOverlay.paidP1Keys),
    paidP1Routes: stripArr(rawOverlay.paidP1Routes),
    freeKeys: stripSet(rawOverlay.freeKeys),
    freeUnionRoutes: stripArr(rawOverlay.freeUnionRoutes),
    goOffQuotaKeys: stripSet(rawOverlay.goOffQuotaKeys),
    goProKeys: stripSet(rawOverlay.goProKeys),
    agentFreeKeys,
    suggestionPools,
    builtinAgentDefaults,
  }
  sanitizeCache.set(rawOverlay, result)
  return result
}

export function altText(alternatives: string[]): string {
  return alternatives.length
    ? alternatives.map((a) => `"${a}"`).join(", ")
    : "(aucune alternative gratuite autorisée pour cet agent — attends la fin d'un worker ou change d'agent)"
}

export function rewriteSpawnModel(event: any, input: any, replacement: ParsedRoute): void {
  if (!event || typeof event !== "object") return
  if (event.input !== undefined || event.args === undefined) event.input = { ...input, model: replacement.display }
  else event.args = { ...input, model: replacement.display }
}

export interface PolicyDeps {
  allowPaidP2: boolean
  allowPaidP1ForAll: boolean
  allowUnknownRoutes: boolean
  maxOpenRouterPerMinute: number
  openRouterWindowMs: number
  latencyTracker: LatencyTracker
  currentOverlay: () => DynamicRouteOverlay
  currentPacing: () => QuotaPacing
  refreshLatencySources: (now: number) => void
  activeZenCooldown: (now: number) => { until: number; reason: string } | null
  activeProviderCooldown: (provider: string, now: number) => { until: number; reason: string } | null
  activeModelCooldown: (routeKey: string, now: number) => { until: number; reason: string; streak: number } | null
  isExplicitCustomAgentDefault: (agent: string, route: ParsedRoute) => boolean
  isUserConfiguredCustomRoute: (agent: string, route: ParsedRoute) => boolean
  capFor: (provider: string) => number
  activeForProvider: (provider: string) => any[]
  providersWithActive: (now: number) => Set<string>
  pruneHistory: (now: number, provider: string) => number[]
  registerActive: (parentSession: string, agent: string, route: ParsedRoute, tourKey: string, now: number, callID: string) => any
}

export function createPolicyEngine(deps: PolicyDeps) {
  const {
    allowPaidP2,
    allowPaidP1ForAll,
    allowUnknownRoutes,
    maxOpenRouterPerMinute,
    openRouterWindowMs,
    latencyTracker,
    currentOverlay,
    currentPacing,
    refreshLatencySources,
    activeZenCooldown,
    activeProviderCooldown,
    activeModelCooldown,
    isExplicitCustomAgentDefault,
    isUserConfiguredCustomRoute,
    capFor,
    activeForProvider,
    providersWithActive,
    pruneHistory,
    registerActive,
  } = deps

  function adaptiveContext(agent: string, overlay: DynamicRouteOverlay, pacing: QuotaPacing, now: number, primaryModelKey?: string) {
    refreshLatencySources(now)
    return {
      agent,
      mode: pacing.mode,
      paceLimited: pacing.paceLimited,
      goActive: pacing.goActive === true,
      zenBlocked: Boolean(activeZenCooldown(now)),
      nowMs: now,
      peakMultiplier: (routeKey: string) => getGoPeakMultiplier(routeKey, overlay, now),
      slowDemoted: (routeKey: string) => latencyTracker.isSlowDemoted(routeKey, now),
      primaryModelKey: DIVERSITY_AGENTS.has(agent) ? primaryModelKey : undefined,
    }
  }

  const goConserveSkip = (parsed: ParsedRoute, overlay: DynamicRouteOverlay, pacing: QuotaPacing, checkPeak = true) => {
    if (pacing.mode !== "conserve" && !pacing.paceLimited) return false
    if (parsed.provider !== "opencode-go" || overlay.goOffQuotaKeys.has(parsed.key) || parsed.key === LAST_RESORT_GO) return false
    return pacing.rateLimited || pacing.paceLimited || overlay.goProKeys.has(parsed.key) || (checkPeak && getGoPeakMultiplier(parsed.key, overlay) > 1)
  }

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
    const pacing = currentPacing()
    const now = Date.now()
    const adaptive = rankAdaptiveRoutes(
      overlay.suggestionPools[agent] ?? overlay.freeUnionRoutes,
      adaptiveContext(agent, overlay, pacing, now, opts.primaryModelKey),
    )
    const peakPenalty = (routeStr: string): number => {
      const p = parseRoute(routeStr)
      if (!p) return 0
      if (pacing.tokenWindows?.[p.provider]?.demotePrimary) return 1
      return p.provider === "opencode-go" && !overlay.goOffQuotaKeys.has(p.key) && getGoPeakMultiplier(p.key, overlay) > 1 ? 1 : 0
    }
    const burn = pacing.mode === "burn" || pacing.mode === "burn_heavy"
    const pool = [...adaptive].sort((a, b) => {
      if (!burn) return peakPenalty(a) - peakPenalty(b)
      const pa = parseRoute(a)
      const pb = parseRoute(b)
      const ra = pa && pa.provider === "opencode-go" && !overlay.goOffQuotaKeys.has(pa.key) ? peakPenalty(a) : 2
      const rb = pb && pb.provider === "opencode-go" && !overlay.goOffQuotaKeys.has(pb.key) ? peakPenalty(b) : 2
      return ra - rb
    })

    const seen = new Set<string>()
    const out: string[] = []
    for (const candidate of pool) {
      const parsed = parseRoute(candidate)
      if (!parsed || isOpenRouterPaidRoute(parsed.provider, parsed.key)) continue
      if (activeProviderCooldown(parsed.provider, now) || activeModelCooldown(parsed.key, now)) continue
      if (excludeKeys.has(parsed.key) || excludeProviders.has(parsed.provider)) continue
      if (pacing.tokenWindows?.[parsed.provider]?.hardBlock) continue
      const isGoQuota = parsed.provider === "opencode-go" && !overlay.goOffQuotaKeys.has(parsed.key)
      const lastResortGo = parsed.key === LAST_RESORT_GO
      if (opts.skipGoQuota && isGoQuota && !lastResortGo) continue
      if (goConserveSkip(parsed, overlay, pacing)) continue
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

  function pickZenFallback(agent: string, bucket: any, now: number): ParsedRoute | undefined {
    const pacing = currentPacing()
    const skipGoQuota = pacing.mode === "conserve" || pacing.paceLimited
    const excludeKeys = new Set<string>(bucket.routes.keys())
    for (const excludeProviders of [new Set<string>([...bucket.providers, "opencode"]), new Set<string>(["opencode"])]) {
      for (const cand of freeAlternatives(agent, { excludeKeys, excludeProviders, skipGoQuota, limit: 8 })) {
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
    if (cls.kind === "free-known") return !agent ? true : !allowedKeys ? allowUnknownRoutes : allowedKeys.has(route.key)
    if (cls.kind === "unknown") return allowUnknownRoutes || isUserConfiguredCustomRoute(agent, route)
    return true
  }

  function routeHealthyNow(route: ParsedRoute, now: number): boolean {
    return (
      !activeProviderCooldown(route.provider, now) &&
      !activeModelCooldown(route.key, now) &&
      !currentPacing().tokenWindows?.[route.provider]?.hardBlock &&
      !(route.provider === "opencode" && activeZenCooldown(now))
    )
  }

  function pickHealthyAlternative(
    agent: string,
    excludeKeys: Set<string>,
    now: number,
    opts: { excludeProviders?: Set<string>; bucket?: any; primaryModelKey?: string; requireSpawnCapacity?: boolean } = {},
  ): ParsedRoute | undefined {
    const overlay = currentOverlay()
    const pacing = currentPacing()
    const ranked = rankAdaptiveRoutes(
      overlay.suggestionPools[agent] ?? overlay.freeUnionRoutes,
      adaptiveContext(agent, overlay, pacing, now, opts.primaryModelKey),
    )
    const excludeProviders = opts.excludeProviders ?? new Set<string>()
    const bucket = opts.bucket
    const eligible = (candidate: string, strict: boolean): ParsedRoute | undefined => {
      const parsed = parseRoute(candidate)
      if (!parsed || isOpenRouterPaidRoute(parsed.provider, parsed.key)) return undefined
      if (excludeKeys.has(parsed.key) || excludeProviders.has(parsed.provider)) return undefined
      if (!routeHealthyNow(parsed, now) || !routeAllowedForAgent(agent, parsed)) return undefined
      const kind = classifyRoute(parsed, overlay).kind
      if (kind !== "free-known" && kind !== "paid-p1") return undefined
      if (kind === "paid-p1" && agent !== "reviewer" && !allowPaidP1ForAll) return undefined
      if (strict && goConserveSkip(parsed, overlay, pacing)) return undefined
      if (opts.requireSpawnCapacity) {
        if (activeForProvider(parsed.provider).length >= capFor(parsed.provider)) return undefined
        if (parsed.provider === "openrouter" && pruneHistory(now, "openrouter").length >= maxOpenRouterPerMinute) return undefined
        if (strict && bucket?.providers?.has(parsed.provider)) return undefined
        if (bucket?.routes?.has(parsed.key)) return undefined
      }
      return parsed
    }
    for (const candidate of ranked) {
      const found = eligible(candidate, true)
      if (found) return found
    }
    if (opts.requireSpawnCapacity && bucket) {
      for (const candidate of ranked) {
        const found = eligible(candidate, false)
        if (found) return found
      }
    }
    return undefined
  }

  function checkRoutePolicy(agent: string, route: ParsedRoute, primaryModelKey?: string): RoutePolicyResult {
    const overlay = currentOverlay()
    const cls = classifyRoute(route, overlay)
    const pacing = currentPacing()
    const alts = (extra: { skipGoQuota?: boolean; excludeProviders?: Set<string> } = {}) =>
      altText(freeAlternatives(agent, { excludeKeys: new Set([route.key]), primaryModelKey, ...extra }))

    const conserveDenied = (tag: string, note: string): RoutePolicyResult | undefined => {
      const conserveAlts = freeAlternatives(agent, { excludeKeys: new Set([route.key]), skipGoQuota: true, primaryModelKey })
      if (!conserveAlts.length) return undefined
      const headline = pacing.paceLimited
        ? `Budget linéaire OpenCode Go (30j/7j) dépassé (${pacing.reason})`
        : `Mode CONSERVE OpenCode Go actif (${pacing.reason})`
      return { ok: false, reason: tag, message: `[subagent-model-guard] ${headline} : évite ${note} : ${altText(conserveAlts)}.` }
    }

    if (cls.kind === "forbidden") {
      return { ok: false, reason: "forbidden-provider-or-paid-infron", message: `[subagent-model-guard] Route "${route.display}" INTERDITE pour l'agent ${agent} : ${cls.reason}` }
    }
    if (cls.kind === "paid-p2") {
      if (allowPaidP2) return { ok: true, className: "paid-p2-allowed" }
      if (route.provider === "opencode-go" && pacing.unlockHeavy && (agent === "architect" || agent === "reviewer")) {
        logInfo("allowed", `agent=${agent}`, `route=${route.display}`, `go-heavy-burn (${pacing.reason})`)
        return { ok: true, className: "go-heavy-burn-allowed" }
      }
      const message =
        route.provider === "opencode-go"
          ? `[subagent-model-guard] Route OpenCode Go lourde "${route.display}" (< 90 tours/5 h) refusée en auto-spawn : réservée à une demande explicite utilisateur (ou mode BURN_HEAVY proche du reset Go). Utilise une route gratuite ou Go Eco/Pro autorisée pour ${agent} : ${alts()}.`
          : `[subagent-model-guard] Route Tier P2 payante "${route.display}" refusée : Tier P2 = "EXPLICIT USER REQUEST ONLY" (AGENTS.md §2) — demande explicite utilisateur requise, jamais d'auto-spawn en boucle subagent. Reste sur une route gratuite ou Go autorisée pour ${agent} : ${alts()}.`
      return { ok: false, reason: "paid-p2-or-go-heavy-denied", message }
    }
    if (cls.kind === "paid-p1") {
      if (route.provider === "openrouter" && pacing.openrouterPaidBlocked) {
        return { ok: false, reason: "openrouter-paid-cap-low", message: `[subagent-model-guard] Crédit OpenRouter payant proche du plafond ($5) : route "${route.display}" bloquée. Utilise une route gratuite ou Go autorisée pour ${agent} : ${alts()}.` }
      }
      if (route.provider === "opencode-go" && (pacing.mode === "conserve" || pacing.paceLimited)) {
        const denied = conserveDenied(pacing.paceLimited ? "go-pace-limited-p1" : "go-conserve-p1", `la route Go haut-coût "${route.display}". Utilise une route $0 ou hors-quota Go pour ${agent}`)
        if (denied) return denied
      }
      if (agent !== "reviewer" && !allowPaidP1ForAll) {
        if (route.provider === "opencode-go" && pacing.unlockReviewer && agent === "architect") {
          logInfo("allowed", `agent=${agent}`, `route=${route.display}`, `go-reviewer-burn (${pacing.reason})`)
          return { ok: true, className: "go-reviewer-burn-allowed" }
        }
        return {
          ok: false,
          reason: "paid-p1-non-reviewer",
          message: `[subagent-model-guard] Route d'escalade "${route.display}" (Go haut-coût / Tier P1) réservée à l'agent \`reviewer\` (AGENTS.md §2 : escalation chirurgicale). Utilise l'agent \`reviewer\` pour cette route, ou choisis une route autorisée pour ${agent} : ${alts()}.`,
        }
      }
      if (agent === "reviewer") {
        const allowed = overlay.agentFreeKeys.reviewer
        if (allowed && !allowed.has(route.key) && !overlay.paidP1Keys.has(route.key)) {
          return { ok: false, reason: "paid-p1-off-line", message: `[subagent-model-guard] Route Tier P1 "${route.display}" hors ligne reviewer : utilise une des routes P1 de la ligne reviewer (${overlay.paidP1Routes.join(", ")}).` }
        }
        return { ok: true, className: "paid-p1-reviewer" }
      }
      return { ok: true, className: "paid-p1-allowed" }
    }
    if (cls.kind === "unknown") {
      if (isUserConfiguredCustomRoute(agent, route)) return { ok: true, className: "user-configured-custom" }
      if (allowUnknownRoutes) return { ok: true, className: "unknown-allowed" }
      return {
        ok: false,
        reason: "unknown-route",
        message: `[subagent-model-guard] Route "${route.display}" hors matrice AGENTS.md (aucune ligne de la section 2 ne la liste, et aucun modèle payant P1/P2 connu). Choisis une route gratuite autorisée pour ${agent} : ${alts()}.`,
      }
    }

    const allowed = overlay.agentFreeKeys[agent]
    if (!allowed && !allowUnknownRoutes) {
      return {
        ok: false,
        reason: "unknown-agent",
        structural: true,
        message: `[subagent-model-guard] Agent "${agent}" inconnu de la matrice AGENTS.md §2 : spécifie un spécialiste autorisé (${Object.keys(overlay.agentFreeKeys).join(", ")}).`,
      }
    }
    if (allowed && !allowed.has(route.key)) {
      if (isExplicitCustomAgentDefault(agent, route)) return { ok: true, className: "user-configured-custom" }
      return {
        ok: false,
        reason: "route-off-agent-line",
        message: `[subagent-model-guard] Route gratuite "${route.display}" hors de la ligne de l'agent ${agent} (AGENTS.md §2) : cet agent doit utiliser une route de sa propre ligne. Routes autorisées pour ${agent} : ${alts()}.`,
      }
    }
    const tw = pacing.tokenWindows?.[route.provider]
    if (tw?.hardBlock) {
      return {
        ok: false,
        reason: `token-window-blocked (${tw.reason})`,
        message: `[subagent-model-guard] Quota tokens ${route.provider} saturé (${tw.reason}) : route "${route.display}" bloquée temporairement. Utilise une autre route gratuite autorisée pour ${agent} : ${alts({ excludeProviders: new Set([route.provider]) })}.`,
      }
    }
    if (
      route.provider === "opencode-go" &&
      (pacing.mode === "conserve" || pacing.paceLimited) &&
      !overlay.goOffQuotaKeys.has(route.key) &&
      (pacing.rateLimited || pacing.paceLimited || overlay.goProKeys.has(route.key))
    ) {
      const denied = conserveDenied(pacing.paceLimited ? "go-pace-limited" : "go-conserve", `"${route.display}" pour protéger le quota Go. Utilise une route $0 ou hors-quota Go pour ${agent}`)
      if (denied) return denied
    }
    return { ok: true, className: "free-allowed" }
  }

  function checkProviderCapacity(
    agent: string,
    route: ParsedRoute,
    bucket: any,
    now: number,
    primaryModelKey?: string,
  ): CapacityIssue | undefined {
    const provider = route.provider
    if (bucket.providers.has(provider)) {
      const alternatives = freeAlternatives(agent, { excludeKeys: new Set(bucket.routes.keys()), excludeProviders: new Set(bucket.providers), primaryModelKey })
      if (alternatives.length > 0) {
        return {
          reason: "same-provider-same-turn",
          excludeProviders: new Set(bucket.providers),
          message: `[subagent-model-guard] Deux spawns parallèles sur le même provider "${provider}" dans ce tour (même avec un modèle différent) : le provider "${provider}" est déjà utilisé par un subagent de ce tour. Disperse les providers dès le 1er tour (AGENTS.md §1) : routes déjà prises dans ce tour : ${[...bucket.routes.values()].join(", ")}. Utilise par exemple ${altText(alternatives)}.`,
        }
      }
    }
    const cap = capFor(provider)
    const current = activeForProvider(provider).length
    if (current >= cap) {
      const alternatives = freeAlternatives(agent, { excludeKeys: new Set([route.key]), excludeProviders: new Set([provider]), primaryModelKey })
      return {
        reason: `provider-cap=${current}/${cap}`,
        excludeProviders: new Set([provider]),
        message: `[subagent-model-guard] Cap de concurrence atteint pour le provider "${provider}" (${current}/${cap} actif(s) — ${CAPPED_PROVIDERS.has(provider) ? "max 1 worker concurrent ; limite upstream 5 RPM non fenêtrée localement" : "cap provider"}) : attends la fin d'un worker actif ou choisis un autre provider : ${altText(alternatives)}.`,
      }
    }
    if (provider === "openrouter") {
      const hist = pruneHistory(now, provider)
      if (hist.length >= maxOpenRouterPerMinute) {
        const alternatives = freeAlternatives(agent, { excludeKeys: new Set([route.key]), excludeProviders: new Set(["openrouter"]), primaryModelKey })
        return {
          reason: `provider-window=${hist.length}/${maxOpenRouterPerMinute}`,
          excludeProviders: new Set(["openrouter"]),
          message: `[subagent-model-guard] Fenêtre glissante OpenRouter atteinte : ${hist.length} spawns sur les ${Math.round(openRouterWindowMs / 1000)} s (max ${maxOpenRouterPerMinute}/min, 1 000 RPD / 20 RPM partagés). Attends ou utilise un autre provider : ${altText(alternatives)}.`,
        }
      }
    }
    const activeProviders = providersWithActive(now)
    if (activeProviders.has(provider)) {
      const alternatives = freeAlternatives(agent, { excludeKeys: new Set([...bucket.routes.keys(), route.key]), excludeProviders: new Set([provider, ...activeProviders]), primaryModelKey })
      if (alternatives.length > 0) {
        return {
          reason: "provider-already-active",
          excludeProviders: new Set([provider, ...activeProviders]),
          message: `[subagent-model-guard] Provider "${provider}" déjà occupé par un subagent actif (registre actif) : pas de 2e worker concurrent sur le même provider tant qu'une alternative gratuite autorisée pour ${agent} existe sur un autre provider. Utilise par exemple ${altText(alternatives)}.`,
        }
      }
    }
    return undefined
  }

  function reserveProviderSlot(agent: string, route: ParsedRoute, sessionKey: string, bucket: any, now: number, callID: string, primaryModelKey?: string) {
    const issue = checkProviderCapacity(agent, route, bucket, now, primaryModelKey)
    if (issue) {
      logInfo("blocked", `session=${sessionKey}`, `agent=${agent}`, `route=${route.display}`, `tour=${bucket.tourKey}`, issue.reason)
      throw new Error(issue.message)
    }
    bucket.routes.set(route.key, route.display)
    bucket.providers.add(route.provider)
    registerActive(sessionKey, agent, route, bucket.tourKey, now, callID)
  }

  return {
    adaptiveContext,
    freeAlternatives,
    pickZenFallback,
    routeHealthyNow,
    pickHealthyAlternative,
    checkRoutePolicy,
    checkProviderCapacity,
    reserveProviderSlot,
  }
}
