// Dynamic quota pacing reader for subagent-model-guard.
// Reads ~/.gemini/config/free-router/quota-state.json written by free-router's
// quota.py. Always fails open to `normal` when missing, stale (> 2h), or corrupt.

import { readFileSync, statSync } from "node:fs"

export type GoPacingMode = "burn_heavy" | "burn" | "normal" | "conserve"

export interface TokenWindowPacing {
  mode: "normal" | "conserve" | "blocked"
  hardBlock: boolean
  demotePrimary: boolean
  reason: string
  rolling5hPct: number
  dailyPct: number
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
}

export const DEFAULT_QUOTA_STATE_PATH = `${process.env.HOME ?? ""}/.gemini/config/free-router/quota-state.json`
const MAX_STATE_AGE_SEC = 7200
const TOKEN_WINDOW_ROLLING_SEC = 5 * 3600
const TOKEN_WINDOW_CONSERVE_PCT = 85
const TOKEN_WINDOW_HARD_BLOCK_PCT = 97
const TOKEN_WINDOW_MIN_REMAINING = 32_000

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
})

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
    const blockedUntil = Number(entry.blocked_until || 0)

    if (blockedUntil > nowSec) {
      out[prov] = {
        mode: "blocked",
        hardBlock: true,
        demotePrimary: true,
        reason: typeof entry.blocked_reason === "string" && entry.blocked_reason ? entry.blocked_reason : "upstream 429 cooldown",
        rolling5hPct: pct5h,
        dailyPct: pctDay,
      }
    } else if (lim5h > 0 && (pct5h >= TOKEN_WINDOW_HARD_BLOCK_PCT || rem5h < TOKEN_WINDOW_MIN_REMAINING)) {
      out[prov] = {
        mode: "blocked",
        hardBlock: true,
        demotePrimary: true,
        reason: `5h token cap (${pct5h.toFixed(1)}%)`,
        rolling5hPct: pct5h,
        dailyPct: pctDay,
      }
    } else if (limDay > 0 && (pctDay >= TOKEN_WINDOW_HARD_BLOCK_PCT || remDay < TOKEN_WINDOW_MIN_REMAINING)) {
      out[prov] = {
        mode: "blocked",
        hardBlock: true,
        demotePrimary: true,
        reason: `daily token cap (${pctDay.toFixed(1)}%)`,
        rolling5hPct: pct5h,
        dailyPct: pctDay,
      }
    } else if ((lim5h > 0 && pct5h >= TOKEN_WINDOW_CONSERVE_PCT) || (limDay > 0 && pctDay >= TOKEN_WINDOW_CONSERVE_PCT)) {
      out[prov] = {
        mode: "conserve",
        hardBlock: false,
        demotePrimary: true,
        reason: `token budget high (5h ${pct5h.toFixed(0)}%, day ${pctDay.toFixed(0)}%)`,
        rolling5hPct: pct5h,
        dailyPct: pctDay,
      }
    } else {
      out[prov] = {
        mode: "normal",
        hardBlock: false,
        demotePrimary: false,
        reason: "ok",
        rolling5hPct: pct5h,
        dailyPct: pctDay,
      }
    }
  }
  return out
}

let cachePath = ""
let cacheMtimeMs = -1
let cacheRaw: any = null

function loadQuotaJson(filePath: string): any {
  try {
    const st = statSync(filePath)
    if (filePath === cachePath && st.mtimeMs === cacheMtimeMs && cacheRaw !== null) {
      return cacheRaw
    }
    const parsed = JSON.parse(readFileSync(filePath, "utf8"))
    cachePath = filePath
    cacheMtimeMs = st.mtimeMs
    cacheRaw = parsed
    return parsed
  } catch {
    return null
  }
}

export function readQuotaPacing(quotaPath?: string, nowMs: number = Date.now()): QuotaPacing {
  const target = quotaPath || DEFAULT_QUOTA_STATE_PATH
  const raw = loadQuotaJson(target)
  if (!raw || typeof raw !== "object") return NORMAL_PACING

  const nowSec = nowMs / 1000
  const go = raw.opencode_go && typeof raw.opencode_go === "object" ? raw.opencode_go : null
  const orr = raw.openrouter && typeof raw.openrouter === "object" ? raw.openrouter : null
  const tokenWindows = computeTokenWindows(raw.token_windows, nowMs)

  let openrouterPaidBlocked = false
  if (orr) {
    const orrFetched = Number(orr.fetched_at || 0)
    if (orrFetched > 0 && nowSec - orrFetched <= MAX_STATE_AGE_SEC) {
      openrouterPaidBlocked = orr.paid_blocked === true
    }
  }

  if (!go) {
    return { ...NORMAL_PACING, openrouterPaidBlocked, tokenWindows }
  }
  const fetchedAt = Number(go.fetched_at || 0)
  if (!(fetchedAt > 0) || nowSec - fetchedAt > MAX_STATE_AGE_SEC) {
    return { ...NORMAL_PACING, openrouterPaidBlocked, tokenWindows }
  }

  const paceLimited = go.pace_limited === true
  const rawMode = String(go.mode || "normal")
  const mode: GoPacingMode = paceLimited
    ? "conserve"
    : rawMode === "burn_heavy" || rawMode === "burn" || rawMode === "conserve"
      ? rawMode
      : "normal"

  const monthlyPaceCap = typeof go.monthly_pace_cap === "number" && Number.isFinite(go.monthly_pace_cap)
    ? go.monthly_pace_cap
    : null
  const weeklyPaceCap = typeof go.weekly_pace_cap === "number" && Number.isFinite(go.weekly_pace_cap)
    ? go.weekly_pace_cap
    : null

  return {
    mode,
    unlockReviewer: !paceLimited && mode !== "conserve" && (mode === "burn" || mode === "burn_heavy" || go.unlock_reviewer === true),
    unlockHeavy: !paceLimited && mode !== "conserve" && (mode === "burn_heavy" || go.unlock_heavy === true),
    rateLimited: go.rate_limited === true,
    paceLimited,
    monthlyPaceCap,
    weeklyPaceCap,
    openrouterPaidBlocked,
    tokenWindows,
    reason: typeof go.reason === "string" ? go.reason : "",
    stale: false,
  }
}
