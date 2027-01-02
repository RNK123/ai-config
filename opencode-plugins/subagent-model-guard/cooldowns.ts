// Cooldown snapshot parsing, in-memory/disk merging, and atomic persistence
// for subagent-model-guard. Lock acquisition & file reading are injected from
// index.ts so the O_EXCL reclaim mutex stays co-located with the plugin entry.

import { chmodSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs"
import { dirname } from "node:path"
import type { DynamicRouteOverlay } from "./dynamic-routes.ts"
import { cooldownUntilMs, errorMessage, logInfo, logWarn, overloadCooldownMs } from "./errors.ts"

export type DiskCooldown = { until: number; reason: string; streak?: number }

export type SharedCooldownSnapshot = {
  checkedAt: number
  mtimeMs: number
  zenUntil: number
  zenReason: string
  modelCooldowns: Record<string, DiskCooldown>
  providerCooldowns: Record<string, DiskCooldown>
}

export type CooldownRegistryView = {
  zenCooldownUntil: number
  zenCooldownReason: string
  modelCooldowns: Map<string, { until: number; reason: string; streak: number }>
  providerCooldowns: Map<string, { until: number; reason: string }>
}

export function emptyCooldownSnapshot(now: number): SharedCooldownSnapshot {
  return { checkedAt: now, mtimeMs: -1, zenUntil: 0, zenReason: "", modelCooldowns: {}, providerCooldowns: {} }
}

function parseDiskCooldowns(raw: any, fallbackReason: string): Record<string, DiskCooldown> {
  const out: Record<string, DiskCooldown> = {}
  if (!raw || typeof raw !== "object") return out
  for (const [label, entry] of Object.entries(raw)) {
    if (!entry || typeof entry !== "object") continue
    const until = cooldownUntilMs((entry as any).until)
    const key = String(label || "").trim().toLowerCase()
    if (until <= 0 || !key) continue
    const rawReason = (entry as any).reason
    const rawStreak = (entry as any).streak
    out[key] = {
      until,
      reason: typeof rawReason === "string" && rawReason ? rawReason : fallbackReason,
      streak: typeof rawStreak === "number" && Number.isFinite(rawStreak) ? rawStreak : 1,
    }
  }
  return out
}

export function snapshotFromParsed(parsed: any, now: number, mtimeMs: number): SharedCooldownSnapshot {
  const providerCooldowns = parseDiskCooldowns(parsed?.provider_cooldowns, "router-state-cooldown")
  const oc = providerCooldowns.opencode
  return {
    checkedAt: now,
    mtimeMs,
    zenUntil: oc?.until ?? 0,
    zenReason: oc?.reason || "router-state-cooldown",
    modelCooldowns: parseDiskCooldowns(parsed?.model_cooldowns, "router-state-model-cooldown"),
    providerCooldowns,
  }
}

const pickLater = <T extends { until: number }>(a: T | undefined, b: T | undefined): T | undefined =>
  a && b ? (a.until >= b.until ? a : b) : a ?? b

const normalizeKeySet = (items?: Iterable<string>) => {
  const out = new Set<string>()
  for (const item of items ?? []) {
    const k = String(item || "").trim().toLowerCase()
    if (k) out.add(k)
  }
  return out
}

export interface CooldownManagerDeps {
  reg: CooldownRegistryView
  routerStatePath?: string
  opencodeCooldownsPath?: string
  currentOverlay: () => DynamicRouteOverlay
  withFileLock: <T>(targetPath: string, fn: () => T) => { acquired: boolean; value?: T }
  readJsonFile: (
    filePath: string | undefined,
    cache: SharedCooldownSnapshot | undefined,
    now: number,
  ) => { snapshot: SharedCooldownSnapshot; cache: SharedCooldownSnapshot }
}

export function createCooldownManager(deps: CooldownManagerDeps) {
  const { reg, routerStatePath, opencodeCooldownsPath, currentOverlay, withFileLock, readJsonFile } = deps
  let routerStateCache: SharedCooldownSnapshot | undefined
  let opencodeCooldownsCache: SharedCooldownSnapshot | undefined
  let retryTimer: ReturnType<typeof setTimeout> | undefined
  const pendingClearedModels = new Set<string>()
  const pendingClearedProviders = new Set<string>()

  const readRouterState = (now: number) => {
    const loaded = readJsonFile(routerStatePath, routerStateCache, now)
    routerStateCache = loaded.cache
    return loaded.snapshot
  }

  const readOpenCodeCooldowns = (now: number) => {
    const loaded = readJsonFile(opencodeCooldownsPath, opencodeCooldownsCache, now)
    opencodeCooldownsCache = loaded.cache
    return loaded.snapshot
  }

  const scheduleRetry = () => {
    if (retryTimer !== undefined) return
    retryTimer = setTimeout(() => {
      retryTimer = undefined
      const models = [...pendingClearedModels]
      const providers = [...pendingClearedProviders]
      pendingClearedModels.clear()
      pendingClearedProviders.clear()
      persistOpenCodeCooldowns(Date.now(), { models, providers })
    }, 100)
    ;(retryTimer as any)?.unref?.()
  }

  function persistOpenCodeCooldowns(now = Date.now(), cleared?: { models?: Iterable<string>; providers?: Iterable<string> }) {
    if (!opencodeCooldownsPath) return
    const nowSec = now / 1000
    const clearedModels = normalizeKeySet(cleared?.models)
    const clearedProviders = normalizeKeySet(cleared?.providers)
    try {
      const result = withFileLock(opencodeCooldownsPath, () => {
        const provider_cooldowns: Record<string, { until: number; reason: string }> = {}
        const model_cooldowns: Record<string, { until: number; reason: string; streak: number }> = {}
        const putProvider = (key: string, untilSec: number, reason: string) => {
          if (!key || clearedProviders.has(key) || !Number.isFinite(untilSec) || untilSec <= nowSec) return
          const rounded = Math.round(untilSec)
          if (!provider_cooldowns[key] || rounded >= provider_cooldowns[key].until) {
            provider_cooldowns[key] = { until: rounded, reason }
          }
        }
        const putModel = (key: string, untilSec: number, reason: string, streak: number) => {
          if (!key || clearedModels.has(key) || !Number.isFinite(untilSec) || untilSec <= nowSec) return
          const rounded = Math.round(untilSec)
          if (!model_cooldowns[key] || rounded >= model_cooldowns[key].until) {
            model_cooldowns[key] = { until: rounded, reason, streak: Number.isFinite(streak) && streak > 0 ? Math.floor(streak) : 1 }
          }
        }

        try {
          const rawDisk = JSON.parse(readFileSync(opencodeCooldownsPath, "utf8"))
          if (rawDisk && typeof rawDisk === "object") {
            for (const [prov, entry] of Object.entries((rawDisk as any).provider_cooldowns ?? {})) {
              putProvider(prov.trim().toLowerCase(), Number((entry as any)?.until ?? 0), typeof (entry as any)?.reason === "string" ? (entry as any).reason : "")
            }
            for (const [rk, entry] of Object.entries((rawDisk as any).model_cooldowns ?? {})) {
              putModel(rk.trim().toLowerCase(), Number((entry as any)?.until ?? 0), typeof (entry as any)?.reason === "string" ? (entry as any).reason : "", Number((entry as any)?.streak ?? 1))
            }
          }
        } catch {
          /* missing or unreadable disk file — start from in-memory state */
        }

        if (reg.zenCooldownUntil > now) putProvider("opencode", reg.zenCooldownUntil / 1000, reg.zenCooldownReason || "opencode-zen-429")
        for (const [p, entry] of reg.providerCooldowns) if (entry && entry.until > now) putProvider(p.trim().toLowerCase(), entry.until / 1000, entry.reason)
        for (const [rk, entry] of reg.modelCooldowns) if (entry && entry.until > now) putModel(rk.trim().toLowerCase(), entry.until / 1000, entry.reason, entry.streak)

        mkdirSync(dirname(opencodeCooldownsPath), { recursive: true })
        const tmpPath = `${opencodeCooldownsPath}.${process.pid}.${now}.${Math.random().toString(36).slice(2, 8)}.tmp`
        writeFileSync(tmpPath, `${JSON.stringify({ provider_cooldowns, model_cooldowns }, null, 2)}\n`, { encoding: "utf8", mode: 0o600 })
        try {
          chmodSync(tmpPath, 0o600)
        } catch {
          /* best effort */
        }
        renameSync(tmpPath, opencodeCooldownsPath)
        opencodeCooldownsCache = undefined
      })
      if (!result.acquired) {
        for (const m of clearedModels) pendingClearedModels.add(m)
        for (const p of clearedProviders) pendingClearedProviders.add(p)
        scheduleRetry()
      }
    } catch (error) {
      logWarn("cannot persist opencode-cooldowns.json", errorMessage(error))
    }
  }

  function hydratePersistedCooldowns(now = Date.now()) {
    const disk = readOpenCodeCooldowns(now)
    for (const [provider, entry] of Object.entries(disk.providerCooldowns)) {
      if (!entry || entry.until <= now) continue
      const prev = reg.providerCooldowns.get(provider)
      if (!prev || entry.until >= prev.until) reg.providerCooldowns.set(provider, { until: entry.until, reason: entry.reason })
      if (provider === "opencode" && entry.until > reg.zenCooldownUntil) {
        reg.zenCooldownUntil = entry.until
        reg.zenCooldownReason = entry.reason
      }
    }
    for (const [rk, entry] of Object.entries(disk.modelCooldowns)) {
      if (!entry || entry.until <= now) continue
      const prev = reg.modelCooldowns.get(rk)
      if (!prev || entry.until >= prev.until) reg.modelCooldowns.set(rk, { until: entry.until, reason: entry.reason, streak: entry.streak ?? 1 })
    }
  }

  function activeZenCooldown(now: number): { until: number; reason: string } | null {
    const mem = reg.zenCooldownUntil > now ? { until: reg.zenCooldownUntil, reason: reg.zenCooldownReason || "opencode-zen-429" } : null
    const disk = pickLater(readRouterState(now).providerCooldowns.opencode, readOpenCodeCooldowns(now).providerCooldowns.opencode)
    return pickLater(mem ?? undefined, disk && disk.until > now ? { until: disk.until, reason: disk.reason } : undefined) ?? null
  }

  function activeProviderCooldown(provider: string, now: number): { until: number; reason: string } | null {
    if (!provider) return null
    const mem = reg.providerCooldowns.get(provider)
    const disk = pickLater(readRouterState(now).providerCooldowns[provider], readOpenCodeCooldowns(now).providerCooldowns[provider])
    let best = pickLater(mem && mem.until > now ? mem : undefined, disk && disk.until > now ? { until: disk.until, reason: disk.reason } : undefined)
    if (provider === "opencode") best = pickLater(best, activeZenCooldown(now) ?? undefined)
    return best ?? null
  }

  function activeModelCooldown(routeKey: string, now: number): { until: number; reason: string; streak: number } | null {
    if (!routeKey) return null
    const mem = reg.modelCooldowns.get(routeKey)
    const disk = pickLater(readRouterState(now).modelCooldowns[routeKey], readOpenCodeCooldowns(now).modelCooldowns[routeKey])
    return pickLater(
      mem && mem.until > now ? mem : undefined,
      disk && disk.until > now ? { until: disk.until, reason: disk.reason, streak: disk.streak ?? 1 } : undefined,
    ) ?? null
  }

  function recordProviderCooldown(provider: string, cooldownMs: number, reason: string, now = Date.now()) {
    if (!provider || !(cooldownMs > 0)) return
    const until = now + cooldownMs
    const prev = reg.providerCooldowns.get(provider)
    if (!prev || until >= prev.until) reg.providerCooldowns.set(provider, { until, reason })
    if (provider === "opencode" && until > reg.zenCooldownUntil) {
      reg.zenCooldownUntil = until
      reg.zenCooldownReason = reason
    }
    persistOpenCodeCooldowns(now)
    logWarn("provider-cooldown", `provider=${provider}`, `reason=${reason}`, `seconds=${Math.ceil(cooldownMs / 1000)}`)
  }

  function recordZenCooldown(retryAfterMs: number, reason: string, now = Date.now()) {
    recordProviderCooldown("opencode", retryAfterMs, reason, now)
    logWarn("zen-cooldown-activated", `reason=${reason}`, `minutes=${Math.ceil(retryAfterMs / 60_000)}`)
  }

  function recordModelCooldown(routeKey: string, cooldownMs: number, reason: string, now = Date.now(), escalate = false) {
    if (!routeKey || !(cooldownMs > 0)) return
    const prev = reg.modelCooldowns.get(routeKey)
    const streak = escalate ? (prev && prev.until > now ? prev.streak + 1 : 1) : prev && prev.until > now ? prev.streak : 1
    const until = now + cooldownMs
    reg.modelCooldowns.set(routeKey, !prev || until >= prev.until ? { until, reason, streak } : { ...prev, streak })
    persistOpenCodeCooldowns(now)
    logWarn("model-cooldown", `route=${routeKey}`, `reason=${reason}`, `streak=${streak}`, `seconds=${Math.ceil(cooldownMs / 1000)}`)
  }

  function recordModelOverloadCooldown(routeKey: string, retryAfterMs: number, now = Date.now()) {
    if (!routeKey) return
    const prev = reg.modelCooldowns.get(routeKey)
    const streak = prev && prev.until > now ? prev.streak + 1 : 1
    recordModelCooldown(routeKey, overloadCooldownMs(streak, retryAfterMs), "opencode-go-overloaded", now, true)
  }

  function coolMeteredGoModels(cooldownMs: number, reason: string, now = Date.now()) {
    const overlay = currentOverlay()
    const keys = new Set<string>([...overlay.freeKeys, ...overlay.goProKeys, ...overlay.paidP1Keys, ...overlay.paidP2Keys])
    for (const key of keys) {
      if (key.startsWith("opencode-go/") && !overlay.goOffQuotaKeys.has(key)) {
        recordModelCooldown(key, cooldownMs, reason, now, false)
      }
    }
  }

  function clearRouteCooldownOnSuccess(routeKey: string, provider: string, now = Date.now()) {
    const mKey = String(routeKey || "").trim().toLowerCase()
    const pKey = String(provider || "").trim().toLowerCase()
    if (!mKey) return
    const clearProvider = Boolean(pKey) && !(pKey === "opencode-go" && currentOverlay().goOffQuotaKeys.has(mKey))
    let changed = reg.modelCooldowns.delete(mKey)
    if (clearProvider) {
      if (reg.providerCooldowns.delete(pKey)) changed = true
      if (pKey === "opencode" && reg.zenCooldownUntil > 0) {
        reg.zenCooldownUntil = 0
        reg.zenCooldownReason = ""
        changed = true
      }
    }
    const disk = readOpenCodeCooldowns(now)
    const diskHasModel = Boolean(disk.modelCooldowns[mKey]?.until > now)
    const diskHasProvider = clearProvider && Boolean(disk.providerCooldowns[pKey]?.until > now)
    if (changed || diskHasModel || diskHasProvider) {
      persistOpenCodeCooldowns(now, { models: [mKey], providers: clearProvider ? [pKey] : [] })
      logInfo("cooldown-cleared-on-success", `route=${mKey}`, `providerCleared=${clearProvider && (diskHasProvider || changed)}`)
    }
  }

  function sweepExpired(now: number) {
    for (const [key, entry] of reg.modelCooldowns) if (!entry || entry.until <= now) reg.modelCooldowns.delete(key)
    for (const [provider, entry] of reg.providerCooldowns) if (!entry || entry.until <= now) reg.providerCooldowns.delete(provider)
    if (reg.zenCooldownUntil > 0 && reg.zenCooldownUntil <= now) {
      reg.zenCooldownUntil = 0
      reg.zenCooldownReason = ""
    }
  }

  function dispose() {
    if (retryTimer !== undefined) {
      clearTimeout(retryTimer)
      retryTimer = undefined
    }
  }

  return {
    hydratePersistedCooldowns,
    activeZenCooldown,
    activeProviderCooldown,
    activeModelCooldown,
    recordProviderCooldown,
    recordZenCooldown,
    recordModelCooldown,
    recordModelOverloadCooldown,
    coolMeteredGoModels,
    clearRouteCooldownOnSuccess,
    sweepExpired,
    dispose,
  }
}
