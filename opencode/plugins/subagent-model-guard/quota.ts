// Dynamic quota pacing reader for subagent-model-guard.
// Reads ~/.gemini/config/free-router/quota-state.json written by free-router's
// quota.py. Always fails open to `normal` when missing, stale (> 2h), or corrupt.

import { readFileSync, statSync } from "node:fs"

export type GoPacingMode = "burn_heavy" | "burn" | "normal" | "conserve"

export interface QuotaPacing {
  mode: GoPacingMode
  unlockReviewer: boolean
  unlockHeavy: boolean
  rateLimited: boolean
  openrouterPaidBlocked: boolean
  reason: string
  stale: boolean
}

export const DEFAULT_QUOTA_STATE_PATH = `${process.env.HOME ?? ""}/.gemini/config/free-router/quota-state.json`
const MAX_STATE_AGE_SEC = 7200

export const NORMAL_PACING: QuotaPacing = Object.freeze({
  mode: "normal",
  unlockReviewer: false,
  unlockHeavy: false,
  rateLimited: false,
  openrouterPaidBlocked: false,
  reason: "",
  stale: true,
})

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

  let openrouterPaidBlocked = false
  if (orr) {
    const orrFetched = Number(orr.fetched_at || 0)
    if (orrFetched > 0 && nowSec - orrFetched <= MAX_STATE_AGE_SEC) {
      openrouterPaidBlocked = orr.paid_blocked === true
    }
  }

  if (!go) {
    return { ...NORMAL_PACING, openrouterPaidBlocked }
  }
  const fetchedAt = Number(go.fetched_at || 0)
  if (!(fetchedAt > 0) || nowSec - fetchedAt > MAX_STATE_AGE_SEC) {
    return { ...NORMAL_PACING, openrouterPaidBlocked }
  }

  const rawMode = String(go.mode || "normal")
  const mode: GoPacingMode =
    rawMode === "burn_heavy" || rawMode === "burn" || rawMode === "conserve" ? rawMode : "normal"

  return {
    mode,
    unlockReviewer: mode === "burn" || mode === "burn_heavy" || go.unlock_reviewer === true,
    unlockHeavy: mode === "burn_heavy" || go.unlock_heavy === true,
    rateLimited: go.rate_limited === true,
    openrouterPaidBlocked,
    reason: typeof go.reason === "string" ? go.reason : "",
    stale: false,
  }
}
