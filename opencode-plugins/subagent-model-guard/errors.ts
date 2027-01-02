// Shared route parsing, error/retry classification, and event helpers
// for subagent-model-guard.

import { STATIC_ROUTE_OVERLAY, type DynamicRouteOverlay } from "./dynamic-routes.ts"
import { isConcurrency429, isDailyQuotaText, isTransientCapacity429, knownResetMsForProvider, type QuotaPacing } from "./quota.ts"

export const LOG_PREFIX = "[subagent-model-guard]"
export const MAX_TRACKED_SESSIONS = 500
export const OVERLOAD_COOLDOWN_STEPS_MS = [60_000, 120_000, 300_000, 600_000] as const
export const MAX_OVERLOAD_COOLDOWN_MS = 600_000
export const HARD_LIMIT_DEFAULT_MS = 3_600_000
export const APINEX_402_COOLDOWN_MS = 18 * 3_600_000
export const ZEN_GO_ACTIVE_FALLBACK_MS = 75 * 60_000
export const MODEL_UNAVAILABLE_COOLDOWN_MS = 21_600_000
export const DEFAULT_ZEN_COOLDOWN_MS = 3_600_000
export const MIN_ZEN_COOLDOWN_MS = 300_000
export const MAX_ZEN_COOLDOWN_MS = 14_400_000

export const logInfo = (...args: any[]) => console.log(LOG_PREFIX, ...args)
export const logWarn = (...args: any[]) => console.warn(LOG_PREFIX, ...args)
export const errorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error))
export const positiveInt = (v: unknown, fallback: number) => (typeof v === "number" && Number.isInteger(v) && v > 0 ? v : fallback)
export const nonNegativeInt = (v: unknown, fallback: number) => (typeof v === "number" && Number.isInteger(v) && v >= 0 ? v : fallback)
export const stringOrEmpty = (v: unknown) => (typeof v === "string" ? v.trim() : "")
export const unwrapData = (result: any) => result?.data ?? result

export function setBounded<K, V>(map: Map<K, V>, key: K, value: V, max = MAX_TRACKED_SESSIONS): void {
  if (map.has(key)) map.delete(key)
  else if (map.size >= max) {
    const oldest = map.keys().next().value as K | undefined
    if (oldest !== undefined) map.delete(oldest)
  }
  map.set(key, value)
}

export function toolName(event: any): string {
  const raw = event?.tool ?? event?.name ?? event?.info?.name ?? event?.info?.id
  return typeof raw === "string" && raw ? raw.toLowerCase() : ""
}

export function sessionIDOf(event: any): string {
  const raw = event?.sessionID ?? event?.sessionId ?? event?.session?.id
  return typeof raw === "string" && raw ? raw : ""
}

export function inputOf(event: any): any {
  const raw = event?.input ?? event?.args ?? event?.arguments ?? event?.parameters
  return raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {}
}

export function callIDOf(event: any): string {
  const raw = event?.id ?? event?.callID ?? event?.callId
  return typeof raw === "string" && raw ? raw : ""
}

export function extractChildSessionIDFromResult(result: any): string {
  const direct = stringOrEmpty(result?.metadata?.sessionID ?? result?.metadata?.sessionId ?? result?.sessionID ?? result?.sessionId)
  if (direct) return direct
  const content = Array.isArray(result?.content) ? result.content : []
  for (const part of content) {
    const text = typeof part?.text === "string" ? part.text : ""
    const match = text ? text.match(/\(sessionID:\s*([A-Za-z0-9_.:-]+)\)/) : null
    if (match?.[1]) return match[1]
  }
  return ""
}

export type ParsedRoute = { display: string; key: string; provider: string }

export function parseRoute(raw: any): ParsedRoute | undefined {
  if (typeof raw === "string") {
    const trimmed = raw.trim()
    const slash = trimmed.indexOf("/")
    if (!trimmed || slash <= 0 || slash === trimmed.length - 1) return undefined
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

export function isModelProvided(raw: any): boolean {
  return typeof raw === "string" ? raw.trim().length > 0 : parseRoute(raw) !== undefined
}

export function modelRefFromRoute(route: ParsedRoute): { providerID: string; id: string } {
  const slash = route.display.indexOf("/")
  return { providerID: route.display.slice(0, slash), id: route.display.slice(slash + 1) }
}

export function isForbiddenInfronRoute(provider: any, key: any): boolean {
  if (String(provider ?? "").trim().toLowerCase() !== "infron") return false
  const k = String(key ?? "").trim().toLowerCase()
  return k === "infron/free" || k === "infron/:free" || !k.endsWith(":free")
}

export function isOpenRouterPaidRoute(provider: any, key: any): boolean {
  const p = String(provider ?? "").trim().toLowerCase()
  const k = String(key ?? "").trim().toLowerCase()
  return p === "openrouter_paid" || (p === "openrouter" && !k.endsWith(":free"))
}

export type RouteClass =
  | { kind: "forbidden"; reason: string }
  | { kind: "paid-p2" }
  | { kind: "paid-p1" }
  | { kind: "free-known" }
  | { kind: "unknown" }

export function classifyRoute(route: ParsedRoute, overlay: DynamicRouteOverlay = STATIC_ROUTE_OVERLAY): RouteClass {
  if (route.provider === "groq") {
    return {
      kind: "forbidden",
      reason: "Groq est interdit (7–8K TPM < prompt agent ~9.5K tokens, HTTP 413/429) ; réserve Groq aux micro-appels directs hors subagent.",
    }
  }
  if (isForbiddenInfronRoute(route.provider, route.key)) {
    return {
      kind: "forbidden",
      reason: "budget Infron strictement $0 : seuls les modèles `infron/...:free` sont autorisés (jamais de modèle Infron payant).",
    }
  }
  if (overlay.paidP2Keys.has(route.key)) return { kind: "paid-p2" }
  if (overlay.paidP1Keys.has(route.key)) return { kind: "paid-p1" }
  if (overlay.freeKeys.has(route.key)) return { kind: "free-known" }
  return { kind: "unknown" }
}

const UNIT_MS: Record<string, number> = {
  ms: 1, millisecond: 1, milliseconds: 1,
  s: 1000, sec: 1000, secs: 1000, second: 1000, seconds: 1000,
  m: 60_000, min: 60_000, mins: 60_000, minute: 60_000, minutes: 60_000,
  h: 3_600_000, hr: 3_600_000, hrs: 3_600_000, hour: 3_600_000, hours: 3_600_000,
  d: 86_400_000, day: 86_400_000, days: 86_400_000,
}

export function parseDurationToMs(raw: string): number | undefined {
  const s = String(raw || "").trim().toLowerCase()
  if (!s) return undefined
  const parts = [...s.matchAll(/(\d+(?:\.\d+)?)\s*(ms|milliseconds?|s|secs?|seconds?|m|mins?|minutes?|h|hrs?|hours?|d|days?)/g)]
  if (parts.length > 0) {
    const total = parts.reduce((acc, part) => acc + Number(part[1]) * (UNIT_MS[part[2]] ?? 1000), 0)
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
    const target = name.toLowerCase()
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === target && v != null) return String(v)
    }
  }
  return undefined
}

const RESET_HEADERS = [
  "x-ratelimit-reset-requests",
  "x-ratelimit-reset-tokens",
  "x-ratelimit-reset-day",
  "x-ratelimit-reset",
  "x-ratelimit-reset-requests-day",
]

export function collectErrorSignals(err: any): { combined: string; status?: number; retryAfterMs?: number } {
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
    for (const hdr of RESET_HEADERS) {
      const raw = headerValue(headers, hdr)
      if (raw) chunks.push(`${hdr}: ${raw}`)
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
    const m =
      low.match(/retryafterms["']?\s*[:=]\s*(\d+)/) ??
      low.match(/retry-after["']?\s*[:=]\s*([^\s,;]+)/) ??
      low.match(/(?:try\s+again|retry)\s+(?:after|in)\s+(\d+(?:\.\d+)?)\s*(ms|milliseconds?|s|secs?|seconds?|m|mins?|minutes?|h|hrs?|hours?|d|days?)?/)
    if (m) {
      retryAfterMs =
        m.length >= 3 ? parseDurationToMs(`${m[1]}${m[2] || "s"}`) : m[0].startsWith("retryafterms") ? Number(m[1]) : parseDurationToMs(m[1])
    }
  }
  return { combined, status, retryAfterMs }
}

export function detectZenFreeLimitError(
  err: any,
  childProvider?: string,
): { retryAfterMs: number; reason: string; goActive: boolean } | null {
  if (!err) return null
  const { combined, status, retryAfterMs } = collectErrorSignals(err)
  const low = combined.toLowerCase()
  const isGoActive = low.includes("provider.go-active") || low.includes("freelimitgoactiveerror")
  const isZenLimit =
    childProvider === "opencode" &&
    (status === 429 || /daily token limit reached|quotaexceeded|rate limit|too many requests|free usage limit reached|freeusagelimiterror/.test(low))
  if (!isGoActive && !isZenLimit) return null
  const serverMs = retryAfterMs !== undefined && Number.isFinite(retryAfterMs) && retryAfterMs > 0 ? Math.round(retryAfterMs) : 0
  return {
    retryAfterMs: isGoActive ? serverMs || ZEN_GO_ACTIVE_FALLBACK_MS : serverMs > 0 ? Math.max(MIN_ZEN_COOLDOWN_MS, serverMs) : DEFAULT_ZEN_COOLDOWN_MS,
    reason: isGoActive ? "provider.go-active / FreeLimitGoActiveError" : "opencode-zen-429",
    goActive: isGoActive,
  }
}

export function overloadCooldownMs(streak: number, retryAfterMs: number): number {
  const stepped = OVERLOAD_COOLDOWN_STEPS_MS[Math.min(Math.max(streak, 1) - 1, OVERLOAD_COOLDOWN_STEPS_MS.length - 1)]
  const retry = Number.isFinite(retryAfterMs) && retryAfterMs > 0 ? retryAfterMs : 0
  return Math.min(MAX_OVERLOAD_COOLDOWN_MS, Math.max(retry, stepped))
}

export function cooldownUntilMs(rawUntil: unknown): number {
  const n = typeof rawUntil === "number" && Number.isFinite(rawUntil) ? rawUntil : 0
  return n <= 0 ? 0 : n < 1e12 ? Math.round(n * 1000) : Math.round(n)
}

export type RetryErrorClass = {
  kind: "hard" | "transient"
  providerWide: boolean
  coolMeteredGo: boolean
  reason: string
  retryAfterMs: number
}

const PROVIDER_WIDE_HARD = new Set(["groq", "opencode", "apinex", "routeway", "tokenlab"])

export function classifyRetryError(err: any, route: ParsedRoute): RetryErrorClass | null {
  if (!err || !route) return null
  const { combined, status, retryAfterMs } = collectErrorSignals(err)
  const low = combined.toLowerCase()
  const retry = retryAfterMs && Number.isFinite(retryAfterMs) && retryAfterMs > 0 ? retryAfterMs : 0
  const is429 = status === 429 || /\bhttp\s*429\b|provider\.rate-limit|rate limit|too many requests/.test(low)
  const is402 = status === 402 || /\bhttp\s*402\b|payment required|top[- ]?up/.test(low)
  const is404 = status === 404 || /\bhttp\s*404\b|model not found|model_not_found|no endpoints found|not a valid model|model unavailable/.test(low)
  const goQuota =
    /gousagelimiterror|go usage limit|go-usage-limit/.test(low) ||
    (route.provider === "opencode-go" &&
      (/weekly (?:limit|usage)/.test(low) || (/(?:5h|5-hour|5 hour|per 5 hours)/.test(low) && /limit|quota|usage/.test(low))))
  if (goQuota) return { kind: "hard", providerWide: false, coolMeteredGo: true, reason: "opencode-go-quota", retryAfterMs: retry }

  const zen = detectZenFreeLimitError(err, route.provider)
  if (zen) return { kind: "hard", providerWide: !zen.goActive, coolMeteredGo: false, reason: zen.reason, retryAfterMs: zen.retryAfterMs }

  if (is402) {
    const accountLevel =
      route.provider === "apinex" || /top[- ]?up|insufficient credits|out of credits|account balance/.test(low)
    return {
      kind: "hard",
      providerWide: accountLevel,
      coolMeteredGo: false,
      reason: "http_402",
      retryAfterMs: retry || (route.provider === "apinex" || /top[- ]?up/.test(low) ? APINEX_402_COOLDOWN_MS : HARD_LIMIT_DEFAULT_MS),
    }
  }
  if (is404) return { kind: "hard", providerWide: false, coolMeteredGo: false, reason: "http_404", retryAfterMs: retry || MODEL_UNAVAILABLE_COOLDOWN_MS }

  if (is429 && isConcurrency429(low)) {
    return { kind: "transient", providerWide: false, coolMeteredGo: false, reason: "transient-429-concurrency", retryAfterMs: retry > 0 ? Math.min(15_000, Math.max(1_000, retry)) : 10_000 }
  }
  if (is429 && isTransientCapacity429(low)) {
    return { kind: "transient", providerWide: false, coolMeteredGo: false, reason: "transient-429-capacity", retryAfterMs: retry > 0 ? Math.min(60_000, Math.max(5_000, retry)) : 15_000 }
  }

  const groqDaily = route.provider === "groq" && /per day|\brpd\b|\btpd\b|tokens per day|requests per day|daily/.test(low)
  if (route.provider === "groq" && is429) {
    return { kind: "hard", providerWide: true, coolMeteredGo: false, reason: groqDaily ? "groq-daily-limit" : "groq-short-limit", retryAfterMs: retry }
  }

  const hardQuota =
    isDailyQuotaText(low) ||
    /requests per day|\brpd\b|\btpd\b|\btpm\b|tokens per day|token[- ]window|token limit|\b5h\b|5-hour|5 hour|quota ?exceeded|free[- ]limit/.test(low) ||
    (is429 && /quota|limit reached/.test(low))
  if (hardQuota) {
    const providerWide =
      PROVIDER_WIDE_HARD.has(route.provider) ||
      ((route.provider === "openrouter" || route.provider === "infron") &&
        (route.key.endsWith(":free") || isDailyQuotaText(low) || /\brpd\b|per day/.test(low)))
    return { kind: "hard", providerWide, coolMeteredGo: route.provider === "opencode-go", reason: groqDaily ? "groq-daily-limit" : "hard-quota", retryAfterMs: retry }
  }

  const is5xx = (typeof status === "number" && status >= 500 && status <= 599) || /\bhttp\s*5\d\d\b/.test(low)
  const isTransport = /econnreset|etimedout|econnrefused|enotfound|provider\.transport|upstream_unavailable|socket hang up|fetch failed|network/.test(low)
  if (is429 || low.includes("overloaded") || is5xx || isTransport) {
    return { kind: "transient", providerWide: false, coolMeteredGo: false, reason: isTransport ? "transport" : is5xx ? "http_5xx" : "transient-429", retryAfterMs: retry }
  }
  return null
}

export function resolveHardCooldownMs(
  classified: RetryErrorClass,
  route: ParsedRoute,
  err: any,
  pacing: QuotaPacing,
  now = Date.now(),
): number {
  if (classified.retryAfterMs > 0) return classified.retryAfterMs
  const hint = `${classified.reason} ${collectErrorSignals(err).combined}`
  const knownMs = knownResetMsForProvider(pacing, route.provider, now, hint)
  if (knownMs > 0) return knownMs
  if (classified.reason === "groq-short-limit") return 60_000
  if (classified.reason === "hard-quota" || classified.reason === "groq-daily-limit" || classified.reason === "opencode-go-quota") {
    if (classified.reason !== "opencode-go-quota") {
      const d = new Date(now)
      const midnight = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1)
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
