// Dynamic quota pacing reader for subagent-model-guard.
// Reads ~/.gemini/config/free-router/quota-state.json written by free-router's
// router/usage.py. Always fails open to `normal` when missing, stale (> 2h), or corrupt.

import { readFileSync, statSync } from "node:fs"

export type GoPacingMode = "burn_heavy" | "burn" | "normal" | "conserve"

export interface TokenWindowPacing {
  mode: "normal" | "conserve" | "blocked"
  hardBlock: boolean
  demotePrimary: boolean
  reason: string
  rolling5hPct: number
  dailyPct: number
  deferUntil: number
  rolling5hResetAt: number
  dailyResetAt: number
  blockedUntil: number
}

export interface QuotaPacing {
  mode: GoPacingMode
  unlockReviewer: boolean
  unlockHeavy: boolean
  rateLimited: boolean
  paceLimited: boolean
  monthlyPaceCap: number | null
  weeklyPaceCap: number | null
  openrouterPaidBlocked: boolean
  tokenWindows: Record<string, TokenWindowPacing>
  reason: string
  stale: boolean
  goActive: boolean
  goResets: { rolling: number; weekly: number; monthly: number }
  headers: Record<string, Record<string, unknown>>
  openrouterDailyResetAt: number
}

export const DEFAULT_QUOTA_STATE_PATH = `${process.env.HOME ?? ""}/.gemini/config/free-router/quota-state.json`
const MAX_STATE_AGE_SEC = 7200
const TOKEN_WINDOW_ROLLING_SEC = 5 * 3600
const TOKEN_WINDOW_CONSERVE_PCT = 85
const TOKEN_WINDOW_HARD_BLOCK_PCT = 97
const TOKEN_WINDOW_MIN_REMAINING = 32_000
const TOKEN_WINDOW_MIN_REMAINING_RATIO = 0.03
const QUOTA_CACHE_MAX_TTL_MS = 5_000
const OPENROUTER_SHARED_DAILY_RESET_PROVIDERS = new Set(["openrouter", "infron", "routeway"])
const GO_MONTHLY_CYCLE_HOURS = 720
const GO_WEEKLY_CYCLE_HOURS = 168
const GO_MONTHLY_PACE_MARGIN_PCT = 8
const GO_WEEKLY_PACE_MARGIN_PCT = 10
const GO_ROLLING_CONSERVE_PCT = 80
const GO_WEEKLY_HARD_CONSERVE_PCT = 93
const GO_MONTHLY_HARD_CONSERVE_PCT = 95
const GO_SUSTAINABLE_MIN_DAILY_PCT = 2.2
const GO_SUSTAINABLE_MIN_DAYS_LEFT = 2.0
const GO_SUSTAINABLE_MAX_MONTHLY_PCT = 85
const GO_SUSTAINABLE_MAX_WEEKLY_PCT = 85
const GO_SUSTAINABLE_MAX_ROLLING_PCT = 70

function tokenWindowMinRemaining(limit: number): number {
  if (!(limit > 0)) return 0
  return Math.min(Math.floor(limit * TOKEN_WINDOW_MIN_REMAINING_RATIO), TOKEN_WINDOW_MIN_REMAINING)
}

function normalizeEpochSec(value: unknown): number {
  const n = Number(value || 0)
  if (!Number.isFinite(n) || n <= 0) return 0
  return n > 1e11 ? n / 1000 : n
}

const TRANSIENT_CAPACITY_429_PATTERNS = [
  "free_daily_busy",
  "at capacity right now",
  "free requests are at capacity",
  "temporarily at capacity",
  "servers are at capacity",
  "server is at capacity",
  "retry in a few seconds",
  "try again in a few seconds",
]
const DAILY_QUOTA_429_PATTERNS = [
  "daily limit",
  "daily quota",
  "daily token",
  "daily rpd",
  "daily cap",
  "daily usage",
  "daily budget",
  "requests per day",
  "per day",
  "free-models-per-day",
  "tokens a day",
  "tokens per day",
  "rpd limit",
  "5m tokens",
  "free usage limit reached",
  "daily token limit reached",
  "groq-daily-limit",
  "http_429_daily",
]
const CONCURRENCY_429_PATTERNS = [
  "at a time",
  "at most",
  "concurrent",
  "concurrency_limit",
  "in-flight",
  "too many concurrent",
]

export function isConcurrency429(text: string): boolean {
  const low = (text || "").toLowerCase()
  return CONCURRENCY_429_PATTERNS.some((pat) => low.includes(pat))
}

export function isTransientCapacity429(text: string): boolean {
  const low = (text || "").toLowerCase()
  return TRANSIENT_CAPACITY_429_PATTERNS.some((pat) => low.includes(pat))
}

export function isDailyQuotaText(text: string): boolean {
  const low = (text || "").toLowerCase()
  if (!low || isTransientCapacity429(low)) return false
  if (DAILY_QUOTA_429_PATTERNS.some((pat) => low.includes(pat)) || /\b(?:rpd|tpd)\b/.test(low)) return true
  if (isConcurrency429(low)) return false
  return false
}

export const NORMAL_PACING: QuotaPacing = Object.freeze({
  mode: "normal",
  unlockReviewer: false,
  unlockHeavy: false,
  rateLimited: false,
  paceLimited: false,
  monthlyPaceCap: null,
  weeklyPaceCap: null,
  openrouterPaidBlocked: false,
  tokenWindows: Object.freeze({}),
  reason: "",
  stale: true,
  goActive: false,
  goResets: Object.freeze({ rolling: 0, weekly: 0, monthly: 0 }),
  headers: Object.freeze({}),
  openrouterDailyResetAt: 0,
})

function nextUtcMidnightSec(nowSec: number): number {
  const d = new Date(nowSec * 1000)
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1) / 1000
}

function parseIsoTs(raw: unknown): number {
  if (typeof raw === "number" && Number.isFinite(raw) && raw > 0) return raw > 1e12 ? raw / 1000 : raw
  if (typeof raw !== "string" || !raw.trim()) return 0
  const ms = Date.parse(raw)
  return Number.isFinite(ms) ? ms / 1000 : 0
}

function windowResetTs(win: any): number {
  if (!win || typeof win !== "object") return 0
  const direct = Number(win.reset_ts || 0)
  if (direct > 0) return direct
  return parseIsoTs(win.resets_at || win.resetsAt)
}

function tokenWindowHardBlocked(used: number, limit: number): boolean {
  if (!(limit > 0)) return false
  const remaining = Math.max(0, limit - used)
  const pct = (used * 100) / limit
  return pct >= TOKEN_WINDOW_HARD_BLOCK_PCT || remaining < TOKEN_WINDOW_MIN_REMAINING
}

function rolling5hFreeUpSec(buckets: any, nowSec: number, lim5h: number): number {
  const cutoff5h = nowSec - TOKEN_WINDOW_ROLLING_SEC
  const active: Array<{ minute: number; tok: number }> = []
  let used = 0
  if (buckets && typeof buckets === "object") {
    for (const [k, v] of Object.entries<any>(buckets)) {
      const minute = Number(k)
      const tok = Math.max(0, Number(v || 0))
      if (!Number.isFinite(minute) || tok <= 0) continue
      const bSec = minute * 60
      if (bSec > cutoff5h && bSec <= nowSec + 120) {
        active.push({ minute, tok })
        used += tok
      }
    }
  }
  active.sort((a, b) => a.minute - b.minute)
  if (active.length === 0) return 0
  const oldestExpiry = active[0].minute * 60 + TOKEN_WINDOW_ROLLING_SEC
  if (!(lim5h > 0) || !tokenWindowHardBlocked(used, lim5h)) return oldestExpiry
  let remainingUsed = used
  for (const bucket of active) {
    remainingUsed -= bucket.tok
    const expireAt = bucket.minute * 60 + TOKEN_WINDOW_ROLLING_SEC
    if (!tokenWindowHardBlocked(remainingUsed, lim5h)) return expireAt
  }
  return active[active.length - 1].minute * 60 + TOKEN_WINDOW_ROLLING_SEC
}

function computeTokenWindows(rawWindows: any, nowMs: number): Record<string, TokenWindowPacing> {
  const out: Record<string, TokenWindowPacing> = {}
  if (!rawWindows || typeof rawWindows !== "object") return out
  const nowSec = nowMs / 1000
  const cutoff5h = nowSec - TOKEN_WINDOW_ROLLING_SEC
  const todayUtc = new Date(nowMs).toISOString().slice(0, 10)

  for (const [prov, entry] of Object.entries<any>(rawWindows)) {
    if (!entry || typeof entry !== "object") continue
    const lim5h = Number(entry.rolling_5h_limit || 0)
    const limDay = Number(entry.daily_limit || 0)
    let used5h = 0
    let usedDay = 0
    if (entry.buckets && typeof entry.buckets === "object") {
      for (const [k, v] of Object.entries<any>(entry.buckets)) {
        const m = Number(k)
        const tok = Math.max(0, Number(v || 0))
        if (!Number.isFinite(m) || tok <= 0) continue
        const bSec = m * 60
        if (bSec > cutoff5h && bSec <= nowSec + 120) used5h += tok
        if (new Date(bSec * 1000).toISOString().slice(0, 10) === todayUtc) usedDay += tok
      }
    } else {
      used5h = Math.max(0, Number(entry.rolling_5h_used || 0))
      usedDay = Math.max(0, Number(entry.daily_used || 0))
    }
    const rem5h = lim5h > 0 ? Math.max(0, lim5h - used5h) : 0
    const remDay = limDay > 0 ? Math.max(0, limDay - usedDay) : 0
    const pct5h = lim5h > 0 ? Math.round((used5h * 10000) / lim5h) / 100 : 0
    const pctDay = limDay > 0 ? Math.round((usedDay * 10000) / limDay) / 100 : 0
    const rawBlockedUntil = Number(entry.blocked_until || 0)
    const bReason = typeof entry.blocked_reason === "string" ? entry.blocked_reason : ""
    const staleTransientBlock =
      (rawBlockedUntil > nowSec + 60 && isConcurrency429(bReason)) ||
      (rawBlockedUntil > nowSec + 120 && isTransientCapacity429(bReason))
    const blockedUntil = staleTransientBlock ? 0 : rawBlockedUntil
    const persistedRolling = Number(entry.rolling_5h_reset_at || 0)
    const rolling5hResetAt =
      persistedRolling > nowSec ? persistedRolling : rolling5hFreeUpSec(entry.buckets, nowSec, lim5h)
    const persistedDaily = Number(entry.daily_reset_at || 0)
    const dailyResetAt = persistedDaily > nowSec ? persistedDaily : nextUtcMidnightSec(nowSec)
    let deferUntil = staleTransientBlock ? 0 : normalizeEpochSec(entry.defer_until)

    if (blockedUntil > nowSec) {
      deferUntil = Math.max(deferUntil, blockedUntil)
      out[prov] = {
        mode: "blocked",
        hardBlock: true,
        demotePrimary: true,
        reason: typeof entry.blocked_reason === "string" && entry.blocked_reason ? entry.blocked_reason : "upstream 429 cooldown",
        rolling5hPct: pct5h,
        dailyPct: pctDay,
        deferUntil,
        rolling5hResetAt,
        dailyResetAt,
        blockedUntil,
      }
    } else if (lim5h > 0 && (pct5h >= TOKEN_WINDOW_HARD_BLOCK_PCT || rem5h < tokenWindowMinRemaining(lim5h))) {
      deferUntil = rolling5hResetAt > nowSec ? rolling5hResetAt : nowSec + 300
      out[prov] = {
        mode: "blocked",
        hardBlock: true,
        demotePrimary: true,
        reason: `5h token cap (${pct5h.toFixed(1)}%)`,
        rolling5hPct: pct5h,
        dailyPct: pctDay,
        deferUntil,
        rolling5hResetAt,
        dailyResetAt,
        blockedUntil,
      }
    } else if (limDay > 0 && (pctDay >= TOKEN_WINDOW_HARD_BLOCK_PCT || remDay < tokenWindowMinRemaining(limDay))) {
      deferUntil = dailyResetAt
      out[prov] = {
        mode: "blocked",
        hardBlock: true,
        demotePrimary: true,
        reason: `daily token cap (${pctDay.toFixed(1)}%)`,
        rolling5hPct: pct5h,
        dailyPct: pctDay,
        deferUntil,
        rolling5hResetAt,
        dailyResetAt,
        blockedUntil,
      }
    } else if ((lim5h > 0 && pct5h >= TOKEN_WINDOW_CONSERVE_PCT) || (limDay > 0 && pctDay >= TOKEN_WINDOW_CONSERVE_PCT)) {
      out[prov] = {
        mode: "conserve",
        hardBlock: false,
        demotePrimary: true,
        reason: `token budget high (5h ${pct5h.toFixed(0)}%, day ${pctDay.toFixed(0)}%)`,
        rolling5hPct: pct5h,
        dailyPct: pctDay,
        deferUntil: 0,
        rolling5hResetAt,
        dailyResetAt,
        blockedUntil,
      }
    } else {
      out[prov] = {
        mode: "normal",
        hardBlock: false,
        demotePrimary: false,
        reason: "ok",
        rolling5hPct: pct5h,
        dailyPct: pctDay,
        deferUntil: 0,
        rolling5hResetAt,
        dailyResetAt,
        blockedUntil,
      }
    }
  }
  return out
}

let cachePath = ""
let cacheMtimeMs = -1
let cacheSize = -1
let cacheIno = -1
let cacheLoadedAt = 0
let cacheRaw: any = null

function loadQuotaJson(filePath: string): any {
  try {
    const now = Date.now()
    const st = statSync(filePath)
    if (
      filePath === cachePath &&
      st.mtimeMs === cacheMtimeMs &&
      st.size === cacheSize &&
      st.ino === cacheIno &&
      cacheRaw !== null &&
      now - cacheLoadedAt < QUOTA_CACHE_MAX_TTL_MS
    ) {
      return cacheRaw
    }
    const rawText = readFileSync(filePath, "utf8")
    const parsed = JSON.parse(rawText)
    let stAfter = st
    try {
      stAfter = statSync(filePath)
    } catch {
      /* keep pre-read stat if file vanished mid-read */
    }
    if (stAfter.mtimeMs === st.mtimeMs && stAfter.size === st.size && stAfter.ino === st.ino) {
      cachePath = filePath
      cacheMtimeMs = stAfter.mtimeMs
      cacheSize = stAfter.size
      cacheIno = stAfter.ino
      cacheLoadedAt = now
      cacheRaw = parsed
    } else {
      cachePath = ""
      cacheRaw = null
      cacheLoadedAt = 0
    }
    return parsed
  } catch {
    return null
  }
}

export function knownResetMsForProvider(
  pacing: QuotaPacing,
  provider: string,
  nowMs: number = Date.now(),
  hint = "",
): number {
  const nowSec = nowMs / 1000
  const hintLow = hint.trim().toLowerCase()
  if (
    /^(?:http_404|http_401|http_403|http_413|http_5\d\d|timeout|empty|degenerate|network)\b/.test(hintLow) ||
    hintLow.includes("provider.go-active") ||
    hintLow.includes("freelimitgoactiveerror")
  ) {
    return 0
  }
  const low = `${provider} ${hint}`.toLowerCase()
  if (isConcurrency429(low) || isTransientCapacity429(low)) {
    const hdrCap = pacing.headers?.[provider]
    const retryAt = Number((hdrCap as any)?.retry_after_at || 0)
    return retryAt > nowSec && retryAt <= nowSec + 120 ? Math.round((retryAt - nowSec) * 1000) : 0
  }
  const candidates: number[] = []
  const dailyLike = isDailyQuotaText(low)
  const shortLike =
    !dailyLike &&
    (low.includes("tpm") ||
      low.includes("rpm") ||
      low.includes("per minute") ||
      low.includes("tokens per min") ||
      low.includes("requests per min"))
  const rollingLike = low.includes("5h") || low.includes("5-hour") || low.includes("5 hour") || low.includes("rolling")
  const budgetLike =
    low.includes("http_402") ||
    low.includes("budget") ||
    low.includes("spending limit") ||
    low.includes("insufficient credits") ||
    low.includes("out of credits") ||
    low.includes("credit balance") ||
    low.includes("account balance") ||
    low.includes("top up") ||
    low.includes("top-up")
  const tw = pacing.tokenWindows?.[provider]
  if (tw) {
    if (tw.deferUntil > nowSec) candidates.push(tw.deferUntil)
    if (tw.blockedUntil > nowSec) candidates.push(tw.blockedUntil)
    if (tw.rolling5hResetAt > nowSec && (rollingLike || (tw.hardBlock && tw.reason.includes("5h")))) {
      candidates.push(tw.rolling5hResetAt)
    }
    if (tw.dailyResetAt > nowSec && (dailyLike || (tw.hardBlock && isDailyQuotaText(tw.reason)))) {
      candidates.push(tw.dailyResetAt)
    }
  }
  const hdr = pacing.headers?.[provider]
  if (hdr && typeof hdr === "object") {
    const numOrNaN = (v: unknown): number => (v == null ? Number.NaN : Number(v))
    const retryAt = Number((hdr as any).retry_after_at || 0)
    if (retryAt > nowSec) candidates.push(retryAt)

    const remDay = numOrNaN((hdr as any).remaining_day)
    const resetDay = Number((hdr as any).reset_day_at || 0)
    if (resetDay > nowSec && (dailyLike || (Number.isFinite(remDay) && remDay <= 0))) {
      candidates.push(resetDay)
    }

    const remReq = numOrNaN((hdr as any).remaining_requests)
    const resetReq = Number((hdr as any).reset_requests_at || 0)
    if (
      resetReq > nowSec &&
      (!Number.isFinite(remReq) || remReq <= 0 || resetReq - nowSec <= 300 || (dailyLike && !shortLike))
    ) {
      candidates.push(resetReq)
    }

    const remTok = numOrNaN((hdr as any).remaining_tokens)
    const resetTok = Number((hdr as any).reset_tokens_at || 0)
    if (
      resetTok > nowSec &&
      (!Number.isFinite(remTok) ||
        remTok <= 0 ||
        resetTok - nowSec <= 300 ||
        (dailyLike && !shortLike && (low.includes("token") || low.includes("tpd"))))
    ) {
      candidates.push(resetTok)
    }

    const budgetReset = Number((hdr as any).budget_reset_at || 0)
    const budgetRem = numOrNaN((hdr as any).budget_remaining_usd)
    const budgetLim = Number((hdr as any).budget_limit_usd || 0)
    const budgetExhausted = Number.isFinite(budgetRem) && budgetRem <= Math.max(0.15, 0.03 * budgetLim)
    if (budgetReset > nowSec && (budgetLike || budgetExhausted)) {
      candidates.push(budgetReset)
    }
  }
  if (provider === "opencode-go") {
    const resets = pacing.goResets || { rolling: 0, weekly: 0, monthly: 0 }
    if (low.includes("week") && resets.weekly > nowSec) candidates.push(resets.weekly)
    else if (low.includes("month") && resets.monthly > nowSec) candidates.push(resets.monthly)
    else if ((low.includes("5h") || low.includes("rolling") || low.includes("5-hour")) && resets.rolling > nowSec) {
      candidates.push(resets.rolling)
    } else {
      for (const ts of [resets.rolling, resets.weekly, resets.monthly]) {
        if (ts > nowSec) candidates.push(ts)
      }
    }
  }
  if (OPENROUTER_SHARED_DAILY_RESET_PROVIDERS.has(provider) && pacing.openrouterDailyResetAt > nowSec) {
    if (provider !== "openrouter" || pacing.openrouterPaidBlocked || dailyLike) {
      candidates.push(pacing.openrouterDailyResetAt)
    }
  }
  if (candidates.length === 0) return 0
  const hard = dailyLike || rollingLike || budgetLike || low.includes("gousagelimit") || low.includes("go usage")
  const chosen = hard ? Math.max(...candidates) : Math.min(...candidates)
  return Math.max(0, Math.round((chosen - nowSec) * 1000))
}

export interface GoPaceEvaluation {
  mode: GoPacingMode
  paceLimited: boolean
  rateLimited: boolean
  monthlyPaceCap: number | null
  weeklyPaceCap: number | null
  monthlyElapsedPct: number | null
  earlyCycleSpike: boolean
  sustainableMonthly: boolean
  reason: string
}

function goWindowHoursLeft(win: any, nowSec: number): number | null {
  if (!win || typeof win !== "object") return null
  const direct = Number(win.hours_left)
  if (Number.isFinite(direct) && direct >= 0) return direct
  const resetTs = windowResetTs(win)
  if (resetTs > nowSec) return (resetTs - nowSec) / 3600
  if (resetTs > 0 && resetTs <= nowSec) return 0
  return null
}

function goWindowPercent(win: any): number | null {
  if (!win || typeof win !== "object") return null
  const pct = Number(win.percent)
  return Number.isFinite(pct) ? Math.max(0, Math.min(100, pct)) : null
}

export function opencode_go_pace_status(go: any, nowSec: number): GoPaceEvaluation {
  const rawMode = String(go?.mode || "normal")
  let paceLimited = go?.pace_limited === true
  let rateLimited = go?.rate_limited === true
  let reason = typeof go?.reason === "string" ? go.reason : ""
  let mode: GoPacingMode = paceLimited
    ? "conserve"
    : rawMode === "burn_heavy" || rawMode === "burn" || rawMode === "conserve"
      ? rawMode
      : "normal"

  let monthlyPaceCap =
    typeof go?.monthly_pace_cap === "number" && Number.isFinite(go.monthly_pace_cap) ? go.monthly_pace_cap : null
  let weeklyPaceCap =
    typeof go?.weekly_pace_cap === "number" && Number.isFinite(go.weekly_pace_cap) ? go.weekly_pace_cap : null

  const rolling = go?.rolling && typeof go.rolling === "object" ? go.rolling : null
  const weekly = go?.weekly && typeof go.weekly === "object" ? go.weekly : null
  const monthly = go?.monthly && typeof go.monthly === "object" ? go.monthly : null

  const mPct = goWindowPercent(monthly)
  const mHours = goWindowHoursLeft(monthly, nowSec)
  const wPct = goWindowPercent(weekly)
  const wHours = goWindowHoursLeft(weekly, nowSec)
  const rPct = goWindowPercent(rolling)
  const rHours = goWindowHoursLeft(rolling, nowSec)

  const monthlyElapsedPct =
    mHours !== null ? Math.max(0, Math.min(100, (1 - mHours / GO_MONTHLY_CYCLE_HOURS) * 100)) : null
  if (monthlyElapsedPct !== null) {
    monthlyPaceCap = Math.min(100, Math.round((monthlyElapsedPct + GO_MONTHLY_PACE_MARGIN_PCT) * 10) / 10)
  }
  const weeklyElapsedPct =
    wHours !== null ? Math.max(0, Math.min(100, (1 - wHours / GO_WEEKLY_CYCLE_HOURS) * 100)) : null
  if (weeklyElapsedPct !== null) {
    weeklyPaceCap = Math.min(100, Math.round((weeklyElapsedPct + GO_WEEKLY_PACE_MARGIN_PCT) * 10) / 10)
  }

  for (const win of [rolling, weekly, monthly]) {
    if (!win) continue
    const status = String(win.status || "").toLowerCase()
    const pct = goWindowPercent(win)
    const resetTs = windowResetTs(win)
    if ((status === "rate-limited" || (pct !== null && pct >= 98)) && !(resetTs > 0 && resetTs <= nowSec)) {
      rateLimited = true
      mode = "conserve"
    }
  }

  const hardConserve =
    rateLimited ||
    (rPct !== null && rPct >= GO_ROLLING_CONSERVE_PCT && (rHours === null || rHours > 1.0)) ||
    (wPct !== null && wPct >= GO_WEEKLY_HARD_CONSERVE_PCT && (wHours === null || wHours > 12.0)) ||
    (mPct !== null &&
      ((mPct >= GO_MONTHLY_HARD_CONSERVE_PCT && (mHours === null || mHours > 36.0)) ||
        (mPct >= 90 && (mHours === null || mHours > 72.0))))

  let earlyCycleSpike = false
  let sustainableMonthly = false

  if (!hardConserve && mPct !== null && mHours !== null) {
    const mDaysLeft = mHours / 24
    const mRem = 100 - mPct
    const wCapOk = weeklyPaceCap === null || wPct === null || wPct <= weeklyPaceCap
    const wOk = wPct === null || (wPct < GO_SUSTAINABLE_MAX_WEEKLY_PCT && wCapOk)
    const rOk = rPct === null || rPct < GO_SUSTAINABLE_MAX_ROLLING_PCT
    sustainableMonthly =
      mPct < GO_SUSTAINABLE_MAX_MONTHLY_PCT &&
      mDaysLeft >= GO_SUSTAINABLE_MIN_DAYS_LEFT &&
      mRem / mDaysLeft >= GO_SUSTAINABLE_MIN_DAILY_PCT &&
      wOk &&
      rOk

    if (sustainableMonthly) {
      if (monthlyElapsedPct !== null && monthlyElapsedPct < 10 && mPct > 20) {
        earlyCycleSpike = true
        mode = "conserve"
        paceLimited = false
        if (!reason) reason = `monthly pace ahead early-cycle spike (${mPct.toFixed(1)}% used)`
      } else if (paceLimited || mode === "conserve") {
        mode = "normal"
        paceLimited = false
        reason = "balanced (sustainable monthly rate)"
      }
    }
  }

  return {
    mode,
    paceLimited,
    rateLimited,
    monthlyPaceCap,
    weeklyPaceCap,
    monthlyElapsedPct,
    earlyCycleSpike,
    sustainableMonthly,
    reason,
  }
}

export function effectiveGoEcoStatus(pacing: QuotaPacing): {
  usable: boolean
  mode: GoPacingMode
  softConserve: boolean
  hardConserve: boolean
} {
  const hardConserve = pacing.rateLimited || pacing.paceLimited
  const softConserve = pacing.mode === "conserve" && !hardConserve
  return {
    usable: !hardConserve,
    mode: pacing.mode,
    softConserve,
    hardConserve,
  }
}

export function computeGoScoreAdjustment(
  pacing: QuotaPacing,
  tier: "off_quota" | "eco" | "pro" = "eco",
): number {
  if (tier === "off_quota") return 0
  const status = effectiveGoEcoStatus(pacing)
  if (tier === "eco") {
    if (status.hardConserve) return 6
    if (status.softConserve) return 2
    if (pacing.mode === "burn" || pacing.mode === "burn_heavy") return -1
    return 0
  }
  if (status.hardConserve) return 8
  if (status.softConserve) return 4
  if (pacing.mode === "burn_heavy") return -1
  return 0
}

export function readQuotaPacing(quotaPath?: string, nowMs: number = Date.now()): QuotaPacing {
  const target = quotaPath || DEFAULT_QUOTA_STATE_PATH
  const raw = loadQuotaJson(target)
  if (!raw || typeof raw !== "object") return NORMAL_PACING

  const nowSec = nowMs / 1000
  const go = raw.opencode_go && typeof raw.opencode_go === "object" ? raw.opencode_go : null
  const orr = raw.openrouter && typeof raw.openrouter === "object" ? raw.openrouter : null
  const tokenWindows = computeTokenWindows(raw.token_windows, nowMs)
  const headers = raw.headers && typeof raw.headers === "object" ? raw.headers : {}

  let openrouterPaidBlocked = false
  let openrouterDailyResetAt = 0
  if (orr) {
    const orrFetched = Number(orr.fetched_at || 0)
    if (orrFetched > 0 && nowSec - orrFetched <= MAX_STATE_AGE_SEC) {
      openrouterPaidBlocked = orr.paid_blocked === true
      const remaining = Number(orr.free_daily_remaining)
      if (Number.isFinite(remaining) && remaining <= 0) openrouterDailyResetAt = nextUtcMidnightSec(nowSec)
    }
  }

  const goResets = {
    rolling: windowResetTs(go?.rolling),
    weekly: windowResetTs(go?.weekly),
    monthly: windowResetTs(go?.monthly),
  }
  const goFetched = Number(go?.fetched_at || 0)
  const goActive = Boolean(go && goFetched > 0 && nowSec - goFetched <= MAX_STATE_AGE_SEC)

  if (!go) {
    return {
      ...NORMAL_PACING,
      openrouterPaidBlocked,
      tokenWindows,
      headers,
      goActive,
      goResets,
      openrouterDailyResetAt,
    }
  }
  const fetchedAt = Number(go.fetched_at || 0)
  if (!(fetchedAt > 0) || nowSec - fetchedAt > MAX_STATE_AGE_SEC) {
    return {
      ...NORMAL_PACING,
      openrouterPaidBlocked,
      tokenWindows,
      headers,
      goActive: false,
      goResets,
      openrouterDailyResetAt,
    }
  }

  const pace = opencode_go_pace_status(go, nowSec)

  return {
    mode: pace.mode,
    unlockReviewer: !pace.paceLimited && pace.mode !== "conserve" && (pace.mode === "burn" || pace.mode === "burn_heavy" || go.unlock_reviewer === true),
    unlockHeavy: !pace.paceLimited && pace.mode !== "conserve" && (pace.mode === "burn_heavy" || go.unlock_heavy === true),
    rateLimited: pace.rateLimited,
    paceLimited: pace.paceLimited,
    monthlyPaceCap: pace.monthlyPaceCap,
    weeklyPaceCap: pace.weeklyPaceCap,
    openrouterPaidBlocked,
    tokenWindows,
    reason: pace.reason,
    stale: false,
    goActive,
    goResets,
    headers,
    openrouterDailyResetAt,
  }
}
